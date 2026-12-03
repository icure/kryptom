package com.icure.kryptom.crypto

import java.security.SecureRandom
import org.bouncycastle.crypto.generators.MLKEMKeyPairGenerator
import org.bouncycastle.crypto.params.MLKEMKeyGenerationParameters
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters

/**
 * ML-KEM through the lightweight api of BouncyCastle, which does not require the BouncyCastle provider to be
 * registered (not the case on Android).
 */
object JvmMlKemService : MlKemService {
	private val random = SecureRandom()

	override val supportedAlgorithms: Set<MlKemAlgorithm> = MlKemAlgorithm.all

	override suspend fun <A : MlKemAlgorithm> generateKeyPair(algorithm: A): MlKemKeyPair<A> {
		val generator = MLKEMKeyPairGenerator()
		generator.init(MLKEMKeyGenerationParameters(random, algorithm.bcParameters))
		val pair = generator.generateKeyPair()
		return MlKemKeyPair(
			MlKemDecapsulationKey(pair.private as MLKEMPrivateKeyParameters, algorithm),
			MlKemEncapsulationKey(pair.public as MLKEMPublicKeyParameters, algorithm)
		)
	}

	override suspend fun exportEncapsulationKey(key: MlKemEncapsulationKey<*>): ByteArray =
		key.key.encoded

	override suspend fun exportDecapsulationKeySeed(key: MlKemDecapsulationKey<*>): ByteArray =
		key.key.seed

	private val MlKemAlgorithm.bcParameters: MLKEMParameters get() = when (this) {
		MlKemAlgorithm.MlKem512 -> MLKEMParameters.ml_kem_512
		MlKemAlgorithm.MlKem768 -> MLKEMParameters.ml_kem_768
		MlKemAlgorithm.MlKem1024 -> MLKEMParameters.ml_kem_1024
	}
}
