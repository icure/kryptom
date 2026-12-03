package com.icure.kryptom.crypto

import com.icure.kryptom.js.asByteArray
import com.icure.kryptom.js.jsCrypto
import com.icure.kryptom.js.jsSupportsKeyGeneration
import com.icure.kryptom.utils.PlatformMethodException
import kotlinx.coroutines.await
import org.khronos.webgl.ArrayBuffer
import kotlin.js.json

object JsMlKemService : MlKemService {
	private val keyPairUsages = arrayOf("encapsulateKey", "encapsulateBits", "decapsulateKey", "decapsulateBits")

	// WebCrypto names the ML-KEM algorithms after their FIPS 203 parameter set, as the identifier does.
	override val supportedAlgorithms: Set<MlKemAlgorithm> by lazy {
		MlKemAlgorithm.all.filter { jsSupportsKeyGeneration(it.identifier) }.toSet()
	}

	override suspend fun <A : MlKemAlgorithm> generateKeyPair(algorithm: A): MlKemKeyPair<A> {
		require(algorithm in supportedAlgorithms) { "$algorithm is not supported by this javascript runtime" }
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

	override suspend fun exportEncapsulationKey(key: MlKemEncapsulationKey<*>): ByteArray =
		(jsCrypto.subtle.exportKey("raw-public", key.key).await() as ArrayBuffer).asByteArray()

	override suspend fun exportDecapsulationKeySeed(key: MlKemDecapsulationKey<*>): ByteArray =
		(jsCrypto.subtle.exportKey("raw-seed", key.key).await() as ArrayBuffer).asByteArray()
}
