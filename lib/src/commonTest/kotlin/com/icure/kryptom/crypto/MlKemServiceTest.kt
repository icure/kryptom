package com.icure.kryptom.crypto

import io.kotest.assertions.throwables.shouldThrow
import io.kotest.core.spec.style.StringSpec
import io.kotest.matchers.collections.shouldNotBeEmpty
import io.kotest.matchers.collections.shouldContainExactly
import io.kotest.matchers.shouldBe
import io.kotest.matchers.shouldNotBe

private const val ML_KEM_Q = 3329

/**
 * Decodes the 12-bit coefficients of the polynomial vector at the start of an encoded encapsulation key
 * (ByteDecode12 of FIPS 203).
 */
private fun encapsulationKeyCoefficients(ek: ByteArray, algorithm: MlKemAlgorithm): List<Int> {
	val vectorBytes = ek.size - 32
	return (0 until vectorBytes step 3).flatMap { i ->
		val b0 = ek[i].toInt() and 0xFF
		val b1 = ek[i + 1].toInt() and 0xFF
		val b2 = ek[i + 2].toInt() and 0xFF
		listOf(b0 or ((b1 and 0x0F) shl 8), (b1 shr 4) or (b2 shl 4))
	}.also { it.size shouldBe 256 * algorithm.k }
}

class MlKemServiceTest : StringSpec({
	val mlKem = defaultCryptoService.mlKem
	val algorithms = listOf(MlKemAlgorithm.MlKem512, MlKemAlgorithm.MlKem768, MlKemAlgorithm.MlKem1024)

	"Algorithms should have the sizes of FIPS 203" {
		algorithms.map { Triple(it.identifier, it.encapsulationKeySize, it.decapsulationKeySize) } shouldContainExactly listOf(
			Triple("ML-KEM-512", 800, 1632),
			Triple("ML-KEM-768", 1184, 2400),
			Triple("ML-KEM-1024", 1568, 3168),
		)
	}

	"Algorithms should be retrievable from their identifier" {
		algorithms.forEach { MlKemAlgorithm.fromIdentifier(it.identifier) shouldBe it }
	}

	"An available service should support at least one algorithm".config(enabled = mlKem != null) {
		mlKem!!.supportedAlgorithms.shouldNotBeEmpty()
	}

	algorithms.forEach { algorithm ->
		val supported = mlKem?.supportedAlgorithms?.contains(algorithm) == true

		"$algorithm - generation should be refused when the platform does not support it".config(enabled = mlKem != null && !supported) {
			shouldThrow<IllegalArgumentException> { mlKem!!.generateKeyPair(algorithm) }
		}

		"$algorithm - generated encapsulation key should be a valid FIPS 203 encapsulation key".config(enabled = supported) {
			val keyPair = mlKem!!.generateKeyPair(algorithm)
			keyPair.algorithm shouldBe algorithm
			val ek = mlKem.exportEncapsulationKey(keyPair.encapsulationKey)
			ek.size shouldBe algorithm.encapsulationKeySize
			encapsulationKeyCoefficients(ek, algorithm).filter { it >= ML_KEM_Q } shouldBe emptyList()
		}

		"$algorithm - generated decapsulation key should export as a 64 bytes seed".config(enabled = supported) {
			val keyPair = mlKem!!.generateKeyPair(algorithm)
			mlKem.exportDecapsulationKeySeed(keyPair.decapsulationKey).size shouldBe MlKemAlgorithm.SEED_SIZE
		}

		"$algorithm - each generation should produce a new key pair".config(enabled = supported) {
			val first = mlKem!!.generateKeyPair(algorithm)
			val second = mlKem.generateKeyPair(algorithm)
			mlKem.exportEncapsulationKey(first.encapsulationKey).toList() shouldNotBe
				mlKem.exportEncapsulationKey(second.encapsulationKey).toList()
			mlKem.exportDecapsulationKeySeed(first.decapsulationKey).toList() shouldNotBe
				mlKem.exportDecapsulationKeySeed(second.decapsulationKey).toList()
		}
	}
})
