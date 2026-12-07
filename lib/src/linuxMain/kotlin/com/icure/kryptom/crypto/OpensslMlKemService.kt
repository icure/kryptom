package com.icure.kryptom.crypto

import com.icure.kryptom.utils.OpensslErrorHandling.ensureEvpSuccess
import com.icure.kryptom.utils.PlatformMethodException
import com.icure.kryptom.utils.pinning
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.ULongVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.cstr
import kotlinx.cinterop.get
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import libcrypto.ERR_clear_error
import libcrypto.EVP_KEYMGMT_fetch
import libcrypto.EVP_KEYMGMT_free
import libcrypto.EVP_PKEY
import libcrypto.EVP_PKEY_CTX_free
import libcrypto.EVP_PKEY_CTX_new_from_name
import libcrypto.EVP_PKEY_CTX_new_from_pkey
import libcrypto.EVP_PKEY_free
import libcrypto.EVP_PKEY_generate
import libcrypto.EVP_PKEY_get_octet_string_param
import libcrypto.EVP_PKEY_keygen_init
import libcrypto.EVP_PKEY_KEYPAIR
import libcrypto.EVP_PKEY_PUBLIC_KEY
import libcrypto.EVP_PKEY_decapsulate
import libcrypto.EVP_PKEY_decapsulate_init
import libcrypto.EVP_PKEY_encapsulate
import libcrypto.EVP_PKEY_encapsulate_init
import libcrypto.EVP_PKEY_fromdata
import libcrypto.EVP_PKEY_fromdata_init
import libcrypto.OSSL_PARAM
import libcrypto.OSSL_PARAM_construct_end
import libcrypto.OSSL_PARAM_construct_octet_string
import kotlin.check

/**
 * ML-KEM through the EVP api of OpenSSL, available from OpenSSL 3.5. OpenSSL names the ML-KEM algorithms after their
 * FIPS 203 parameter set, as the identifier does.
 */
@OptIn(ExperimentalForeignApi::class)
object OpensslMlKemService : MlKemService {
	private const val PARAM_PUB_KEY = "pub" // OSSL_PKEY_PARAM_PUB_KEY
	private const val PARAM_SEED = "seed" // OSSL_PKEY_PARAM_ML_KEM_SEED

	/**
	 * The parameter sets implemented by the platform.
	 */
	internal val supportedAlgorithms: Set<MlKemAlgorithm> by lazy {
		MlKemAlgorithm.all.filter { algorithm ->
			val keyManagement = EVP_KEYMGMT_fetch(null, algorithm.identifier, null)
			EVP_KEYMGMT_free(keyManagement)
			keyManagement != null
		}.toSet().also { ERR_clear_error() } // Failed fetches leave errors on the queue
	}

	override fun support(vararg algorithms: MlKemAlgorithm): Boolean =
		algorithms.all { it in supportedAlgorithms }

	override suspend fun <A : MlKemAlgorithm> generateKeyPair(algorithm: A): MlKemKeyPair<A> = memScoped {
		requireSupported(algorithm)
		val ctx = EVP_PKEY_CTX_new_from_name(null, algorithm.identifier, null)
			?: throw PlatformMethodException("Could not initialise context", null)
		val keyPtr = alloc<CPointerVar<EVP_PKEY>>()
		try {
			EVP_PKEY_keygen_init(ctx).ensureEvpSuccess("EVP_PKEY_keygen_init")
			EVP_PKEY_generate(ctx, keyPtr.ptr).ensureEvpSuccess("EVP_PKEY_generate")
			val key = checkNotNull(keyPtr.value) { "EVP_PKEY_generate succeeded without a key" }
			MlKemKeyPair(
				MlKemDecapsulationKey(key.octetStringParam(PARAM_SEED, MlKemAlgorithm.SEED_SIZE), algorithm),
				MlKemEncapsulationKey(key.octetStringParam(PARAM_PUB_KEY, algorithm.encapsulationKeySize), algorithm)
			)
		} finally {
			EVP_PKEY_free(keyPtr.value)
			EVP_PKEY_CTX_free(ctx)
		}
	}

	override suspend fun <A : MlKemAlgorithm> loadEncapsulationKey(
		algorithm: A,
		encapsulationKey: ByteArray
	): MlKemEncapsulationKey<A> {
		requireSupported(algorithm)
		algorithm.requireValidEncapsulationKey(encapsulationKey)
		return MlKemEncapsulationKey(encapsulationKey.copyOf(), algorithm)
	}

	override suspend fun <A : MlKemAlgorithm> loadKeyPairFromSeed(algorithm: A, seed: ByteArray): MlKemKeyPair<A> {
		requireSupported(algorithm)
		MlKemAlgorithm.requireValidSeed(seed)

		return withKey(
			algorithm = algorithm,
			data = seed,
			param = PARAM_SEED,
			selection = EVP_PKEY_KEYPAIR
		) { pKey ->
			MlKemKeyPair(
				MlKemDecapsulationKey(seed.copyOf(), algorithm),
				MlKemEncapsulationKey(pKey.octetStringParam(PARAM_PUB_KEY, algorithm.encapsulationKeySize), algorithm)
			)
		}
	}

	private inline fun <T> withKey(algorithm: MlKemAlgorithm, data: ByteArray, param: String, selection: Int, block: (CPointer<EVP_PKEY>) -> T): T = memScoped {
		// The raw private key of OpenSSL is the expanded decapsulation key: the seed is given as a parameter instead.
		val ctx = EVP_PKEY_CTX_new_from_name(null, algorithm.identifier, null)
			?: throw PlatformMethodException("Could not initialise context", null)

		val keyPtr: CPointerVar<EVP_PKEY> = alloc<CPointerVar<EVP_PKEY>>()

		try {
			data.usePinned { pinnedData ->
				val params = allocArray<OSSL_PARAM>(2)
					OSSL_PARAM_construct_octet_string(param.cstr.ptr, pinnedData.addressOf(0), data.size.toULong()).place(params[0].ptr)
				OSSL_PARAM_construct_end().place(params[1].ptr)
				EVP_PKEY_fromdata_init(ctx).ensureEvpSuccess("EVP_PKEY_fromdata_init")
				EVP_PKEY_fromdata(ctx, keyPtr.ptr, selection, params).ensureEvpSuccess("EVP_PKEY_fromdata")
			}

			block(
				checkNotNull(keyPtr.value) { "EVP_PKEY_fromdata succeeded without a key" }
			)
		} finally {
			EVP_PKEY_CTX_free(ctx)
			EVP_PKEY_free(keyPtr.value)
		}
	}

	override suspend fun encapsulate(encapsulationKey: MlKemEncapsulationKey<*>): MlKemEncapsulation = memScoped {
		withKey(
			algorithm = encapsulationKey.algorithm,
			data = encapsulationKey.rawKey,
			param = PARAM_PUB_KEY,
			selection = EVP_PKEY_PUBLIC_KEY
		) { pKey ->
			val ctx = EVP_PKEY_CTX_new_from_pkey(null, pKey, null)
				?: throw PlatformMethodException("Could not initialise context", null)
			try {
				EVP_PKEY_encapsulate_init(ctx, null)
					.ensureEvpSuccess("EVP_PKEY_encapsulate_init")

				val ciphertextLen = alloc<ULongVar> { value = encapsulationKey.algorithm.ciphertextSize.toULong() }
				val sharedSecretLen = alloc<ULongVar> { value = 32u }

				val ciphertext = UByteArray(encapsulationKey.algorithm.ciphertextSize)
				val sharedSecret = UByteArray(32)

				pinning(ciphertext, sharedSecret) { pinnedCiphertext, pinnedSharedSecret ->
					EVP_PKEY_encapsulate(
						ctx = ctx,
						wrappedkey = pinnedCiphertext.addressOf(0),
						wrappedkeylen = ciphertextLen.ptr,
						genkey = pinnedSharedSecret.addressOf(0),
						genkeylen = sharedSecretLen.ptr
					).ensureEvpSuccess("EVP_PKEY_encapsulate")
				}

				check(ciphertextLen.value.toInt() == ciphertext.size) { "Output (ciphertext) size is not the expected" }
				check(sharedSecretLen.value.toInt() == sharedSecret.size) { "Output (sharedSecret) size is not the expected" }

				MlKemEncapsulation(
					sharedSecret = sharedSecret.asByteArray(),
					ciphertext = ciphertext.asByteArray(),
				)
			} finally {
				EVP_PKEY_CTX_free(ctx)
			}
		}
	}

	override suspend fun decapsulate(
		decapsulationKey: MlKemDecapsulationKey<*>,
		ciphertext: ByteArray
	): ByteArray = memScoped {
		decapsulationKey.algorithm.requireValidCiphertext(ciphertext)

		withKey(
			algorithm = decapsulationKey.algorithm,
			data = decapsulationKey.seed,
			param = PARAM_SEED,
			selection = EVP_PKEY_KEYPAIR
		) { pKey ->
			val ctx = EVP_PKEY_CTX_new_from_pkey(null, pKey, null)
				?: throw PlatformMethodException("Could not initialise context", null)

			try {
				EVP_PKEY_decapsulate_init(ctx, null)
					.ensureEvpSuccess("EVP_PKEY_decapsulate_init")

				val sharedSecretLen = alloc<ULongVar> { value = 32u }
				val sharedSecret = UByteArray(32)

				pinning(sharedSecret, ciphertext.asUByteArray()) { pinnedSharedSecret, pinnedCiphertext ->
					EVP_PKEY_decapsulate(
						ctx = ctx,
						unwrapped = pinnedSharedSecret.addressOf(0),
						unwrappedlen = sharedSecretLen.ptr,
						wrapped = pinnedCiphertext.addressOf(0),
						wrappedlen = ciphertext.size.toULong(),
					).ensureEvpSuccess("EVP_PKEY_decapsulate")
				}

				check(sharedSecretLen.value.toInt() == sharedSecret.size) { "Output (sharedSecret) size is not the expected" }

				sharedSecret.toByteArray()
			} finally {
				EVP_PKEY_CTX_free(ctx)
			}
		}
	}

	override suspend fun exportEncapsulationKey(key: MlKemEncapsulationKey<*>): ByteArray =
		key.rawKey.copyOf()

	override suspend fun exportDecapsulationKeySeed(key: MlKemDecapsulationKey<*>): ByteArray =
		key.seed.copyOf()

	private fun CPointer<EVP_PKEY>.octetStringParam(name: String, size: Int): ByteArray = memScoped {
		val result = ByteArray(size)
		val written = alloc<ULongVar>()
		result.usePinned { pinned ->
			EVP_PKEY_get_octet_string_param(this@octetStringParam, name, pinned.addressOf(0).reinterpret(), size.toULong(), written.ptr)
				.ensureEvpSuccess("EVP_PKEY_get_octet_string_param($name)")
		}
		check(written.value == size.toULong()) { "Unexpected size for $name: ${written.value} instead of $size" }
		result
	}
}
