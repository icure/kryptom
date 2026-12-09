package com.icure.kryptom.crypto

import com.icure.kryptom.js.asArrayBuffer
import com.icure.kryptom.js.asByteArray
import com.icure.kryptom.js.jsCrypto
import com.icure.kryptom.js.jsSupportsKeyGeneration
import com.icure.kryptom.utils.PlatformMethodException
import kotlinx.coroutines.await
import org.khronos.webgl.ArrayBuffer
import kotlin.js.json

object JsMlKemService : MlKemService {
	private val encapsulationKeyUsages = arrayOf("encapsulateKey", "encapsulateBits")
	private val decapsulationKeyUsages = arrayOf("decapsulateKey", "decapsulateBits")
	private val keyPairUsages = encapsulationKeyUsages + decapsulationKeyUsages

	/**
	 * The parameter sets implemented by the platform.
	 */
	// WebCrypto names the ML-KEM algorithms after their FIPS 203 parameter set, as the identifier does.
	internal val supportedAlgorithms: Set<MlKemAlgorithm> by lazy {
		MlKemAlgorithm.all.filter { jsSupportsKeyGeneration(it.identifier) }.toSet()
	}

	override fun support(vararg algorithms: MlKemAlgorithm): Boolean =
		algorithms.all { it in supportedAlgorithms }

	override suspend fun <A : MlKemAlgorithm> generateKeyPair(algorithm: A): MlKemKeyPair<A> {
		requireSupported(algorithm)
		val pair = jsCrypto.subtle.generateKey(json("name" to algorithm.identifier), true, keyPairUsages).await()
		return MlKemKeyPair(
			MlKemDecapsulationKey(
				pair["privateKey"] ?: throw PlatformMethodException("Pair returned by generator should have private key"),
				algorithm
			),
			MlKemEncapsulationKey(
				pair["publicKey"] ?: throw PlatformMethodException("Pair returned by generator should have public key"),
				algorithm
			)
		)
	}

	override suspend fun <A : MlKemAlgorithm> loadEncapsulationKey(
		algorithm: A,
		encapsulationKey: ByteArray
	): MlKemEncapsulationKey<A> {
		requireSupported(algorithm)
		algorithm.requireValidEncapsulationKey(encapsulationKey)
		return MlKemEncapsulationKey(importEncapsulationKey(algorithm, encapsulationKey), algorithm)
	}

	override suspend fun <A : MlKemAlgorithm> loadKeyPairFromSeed(algorithm: A, seed: ByteArray): MlKemKeyPair<A> {
		requireSupported(algorithm)
		MlKemAlgorithm.requireValidSeed(seed)
		val decapsulationKey = jsCrypto.subtle.importKey(
			"raw-seed",
			seed.asArrayBuffer(),
			json("name" to algorithm.identifier),
			true,
			decapsulationKeyUsages
		).await()
		return MlKemKeyPair(
			MlKemDecapsulationKey(decapsulationKey, algorithm),
			MlKemEncapsulationKey(jsCrypto.subtle.getPublicKey(decapsulationKey, encapsulationKeyUsages).await(), algorithm)
		)
	}

	override suspend fun encapsulate(encapsulationKey: MlKemEncapsulationKey<*>): MlKemEncapsulation =
		jsCrypto.subtle.encapsulateBits(
			algorithm = json("name" to encapsulationKey.algorithm.identifier),
			key = encapsulationKey.key,
		).await().let {
			MlKemEncapsulation(
				sharedSecret = it.sharedKey.asByteArray(),
				ciphertext = it.ciphertext.asByteArray()
			)
		}

	override suspend fun decapsulate(
		decapsulationKey: MlKemDecapsulationKey<*>,
		ciphertext: ByteArray
	): ByteArray {
		decapsulationKey.algorithm.requireValidCiphertext(ciphertext)

		return jsCrypto.subtle.decapsulateBits(
			algorithm = json("name" to decapsulationKey.algorithm.identifier),
			key = decapsulationKey.key,
			ciphertext = ciphertext.asArrayBuffer()
		).await().asByteArray()
	}

	private suspend fun importEncapsulationKey(algorithm: MlKemAlgorithm, encapsulationKey: ByteArray): dynamic =
		jsCrypto.subtle.importKey(
			"raw-public",
			encapsulationKey.asArrayBuffer(),
			json("name" to algorithm.identifier),
			true,
			encapsulationKeyUsages
		).await()

	override suspend fun exportEncapsulationKey(key: MlKemEncapsulationKey<*>): ByteArray =
		(jsCrypto.subtle.exportKey("raw-public", key.key).await() as ArrayBuffer).asByteArray()

	override suspend fun exportDecapsulationKeySeed(key: MlKemDecapsulationKey<*>): ByteArray =
		(jsCrypto.subtle.exportKey("raw-seed", key.key).await() as ArrayBuffer).asByteArray()
}
