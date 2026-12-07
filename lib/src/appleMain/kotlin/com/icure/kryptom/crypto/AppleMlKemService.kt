package com.icure.kryptom.crypto

import com.icure.kryptom.apple.swift.KryptomMlKem
import com.icure.kryptom.apple.swift.KryptomMlKemParameterSet
import com.icure.kryptom.apple.swift.KryptomMlKemParameterSetMlKem1024
import com.icure.kryptom.apple.swift.KryptomMlKemParameterSetMlKem768
import com.icure.kryptom.apple.toByteArray
import com.icure.kryptom.apple.toNSData
import com.icure.kryptom.utils.PlatformMethodException
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ObjCObjectVar
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.value
import platform.Foundation.NSError

/**
 * ML-KEM of CryptoKit (iOS and macOS 26 and later), through the Swift bridge of src/appleMain/swift since CryptoKit has
 * no Objective-C api.
 */
object AppleMlKemService : MlKemService {

	/**
	 * The parameter sets implemented by the platform.
	 */
	internal val supportedAlgorithms: Set<MlKemAlgorithm> by lazy {
		if (KryptomMlKem.isAvailable()) setOf(MlKemAlgorithm.MlKem768, MlKemAlgorithm.MlKem1024) else emptySet()
	}

	override fun support(vararg algorithms: MlKemAlgorithm): Boolean =
		algorithms.all { it in supportedAlgorithms }

	override suspend fun <A : MlKemAlgorithm> generateKeyPair(algorithm: A): MlKemKeyPair<A> {
		requireSupported(algorithm)
		val pair = callingSwift("generateKeyPair") { error -> KryptomMlKem.generateKeyPair(algorithm.parameterSet, error) }
		return MlKemKeyPair(
			MlKemDecapsulationKey(pair.seed().toByteArray(), algorithm),
			MlKemEncapsulationKey(pair.encapsulationKey().toByteArray(), algorithm)
		)
	}

	override suspend fun exportEncapsulationKey(key: MlKemEncapsulationKey<*>): ByteArray =
		key.rawKey.copyOf()

	override suspend fun exportDecapsulationKeySeed(key: MlKemDecapsulationKey<*>): ByteArray =
		key.rawKey.copyOf()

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
		val encapsulationKey = callingSwift("encapsulationKeyFromSeed") { error ->
			KryptomMlKem.encapsulationKeyFromSeed(seed.toNSData(), algorithm.parameterSet, error)
		}
		return MlKemKeyPair(
			MlKemDecapsulationKey(seed.copyOf(), algorithm),
			MlKemEncapsulationKey(encapsulationKey.toByteArray(), algorithm)
		)
	}

	override suspend fun encapsulate(encapsulationKey: MlKemEncapsulationKey<*>): MlKemEncapsulation {
		val encapsulation = callingSwift("encapsulate") { error ->
			KryptomMlKem.encapsulate(
				encapsulationKey = encapsulationKey.rawKey.toNSData(),
				parameterSet = encapsulationKey.algorithm.parameterSet,
				error = error,
			)
		}
		return MlKemEncapsulation(
			sharedSecret = encapsulation.sharedSecret().toByteArray(),
			ciphertext = encapsulation.ciphertext().toByteArray(),
		)
	}

	override suspend fun decapsulate(
		decapsulationKey: MlKemDecapsulationKey<*>,
		ciphertext: ByteArray
	): ByteArray {
		decapsulationKey.algorithm.requireValidCiphertext(ciphertext)

		val sharedSecret = callingSwift("decapsulate") { error ->
			KryptomMlKem.decapsulateWithSeed(
				seed = decapsulationKey.rawKey.toNSData(),
				ciphertext = ciphertext.toNSData(),
				parameterSet = decapsulationKey.algorithm.parameterSet,
				error = error
			)
		}

		return sharedSecret.toByteArray()
	}

	private val MlKemAlgorithm.parameterSet: KryptomMlKemParameterSet get() = when (this) {
		MlKemAlgorithm.MlKem768 -> KryptomMlKemParameterSetMlKem768
		MlKemAlgorithm.MlKem1024 -> KryptomMlKemParameterSetMlKem1024
	}

	private fun <T : Any> callingSwift(operation: String, block: (CPointer<ObjCObjectVar<NSError?>>) -> T?): T = memScoped {
		val error = alloc<ObjCObjectVar<NSError?>>()
		block(error.ptr) ?: throw PlatformMethodException(
			"CryptoKit $operation failed: ${error.value?.localizedDescription}",
			error.value?.code?.toInt()
		)
	}
}
