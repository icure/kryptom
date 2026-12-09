package com.icure.kryptom.crypto

import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import java.security.SecureRandom

/**
 * ML-KEM through the lightweight api of BouncyCastle, which does not require the BouncyCastle provider to be
 * registered (not the case on Android).
 */
object JvmMlKemService : MlKemService {
	private val random = SecureRandom()

	/**
	 * The parameter sets implemented by the platform.
	 */
	internal val supportedAlgorithms: Set<MlKemAlgorithm> = MlKemAlgorithm.all

	override fun support(vararg algorithms: MlKemAlgorithm): Boolean =
		algorithms.all { it in supportedAlgorithms }

	override suspend fun <A : MlKemAlgorithm> generateKeyPair(algorithm: A): MlKemKeyPair<A> {
		val generator = MLKEMKeyPairGenerator()
		generator.init(MLKEMKeyGenerationParameters(random, algorithm.bcParameters))
		val pair = generator.generateKeyPair()
		return MlKemKeyPair(
			MlKemDecapsulationKey(pair.private as MLKEMPrivateKeyParameters, algorithm),
			MlKemEncapsulationKey(pair.public as MLKEMPublicKeyParameters, algorithm)
		)
	}

	override suspend fun <A : MlKemAlgorithm> loadEncapsulationKey(
		algorithm: A,
		encapsulationKey: ByteArray
	): MlKemEncapsulationKey<A> {
		algorithm.requireValidEncapsulationKey(encapsulationKey)
		return MlKemEncapsulationKey(MLKEMPublicKeyParameters(algorithm.bcParameters, encapsulationKey), algorithm)
	}

	override suspend fun <A : MlKemAlgorithm> loadKeyPairFromSeed(algorithm: A, seed: ByteArray): MlKemKeyPair<A> {
		MlKemAlgorithm.requireValidSeed(seed)
		// A 64 bytes encoding is read by BouncyCastle as the seed of the key pair
		val privateKey = MLKEMPrivateKeyParameters(algorithm.bcParameters, seed)
		return MlKemKeyPair(
			MlKemDecapsulationKey(privateKey, algorithm),
			MlKemEncapsulationKey(privateKey.publicKeyParameters, algorithm)
		)
	}

	override suspend fun exportEncapsulationKey(key: MlKemEncapsulationKey<*>): ByteArray =
		key.key.encoded

	override suspend fun exportDecapsulationKeySeed(key: MlKemDecapsulationKey<*>): ByteArray =
		key.key.seed

	private val MlKemAlgorithm.bcParameters: MLKEMParameters get() = when (this) {
		MlKemAlgorithm.MlKem768 -> MLKEMParameters.ml_kem_768
		MlKemAlgorithm.MlKem1024 -> MLKEMParameters.ml_kem_1024
	}

	override suspend fun encapsulate(encapsulationKey: MlKemEncapsulationKey<*>): MlKemEncapsulation {
		val encapsulated = MLKEMGenerator(random).generateEncapsulated(encapsulationKey.key)
		try {
			return MlKemEncapsulation(
				sharedSecret = encapsulated.secret,
				ciphertext = encapsulated.encapsulation
			)
		} finally {
			encapsulated.destroy()
		}
	}

	override suspend fun decapsulate(
		decapsulationKey: MlKemDecapsulationKey<*>,
		ciphertext: ByteArray
	): ByteArray {
		decapsulationKey.algorithm.requireValidCiphertext(ciphertext)
		return MLKEMExtractor(decapsulationKey.key)
			.extractSecret(ciphertext)
	}
}
