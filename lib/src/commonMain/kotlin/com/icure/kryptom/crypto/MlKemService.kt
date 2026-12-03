package com.icure.kryptom.crypto

/**
 * Provides access to ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) functions.
 */
interface MlKemService {
	/**
	 * The parameter sets implemented by the platform, never empty. Some platforms implement only some of them (for
	 * example browsers without ML-KEM-512).
	 */
	val supportedAlgorithms: Set<MlKemAlgorithm>

	/**
	 * Generates a new ML-KEM key pair for the provided parameter set.
	 * @throws IllegalArgumentException if the parameter set is not in [supportedAlgorithms].
	 */
	suspend fun <A : MlKemAlgorithm> generateKeyPair(algorithm: A): MlKemKeyPair<A>

	/**
	 * Exports the encapsulation key in its raw FIPS 203 encoding (ByteEncode12(t̂) || ρ), of size
	 * [MlKemAlgorithm.encapsulationKeySize].
	 */
	suspend fun exportEncapsulationKey(key: MlKemEncapsulationKey<*>): ByteArray

	/**
	 * Exports the decapsulation key as the [MlKemAlgorithm.SEED_SIZE] bytes seed (d || z) it was derived from.
	 * The seed is the most compact and portable representation of the key: the full key pair can be derived from it.
	 */
	suspend fun exportDecapsulationKeySeed(key: MlKemDecapsulationKey<*>): ByteArray

	/**
	 * Loads an encapsulation key from its raw FIPS 203 encoding, as given by [exportEncapsulationKey].
	 * @throws IllegalArgumentException if the bytes are not a valid encapsulation key for the parameter set (FIPS 203
	 * encapsulation key check), or if the parameter set is not in [supportedAlgorithms].
	 */
	suspend fun <A : MlKemAlgorithm> loadEncapsulationKey(algorithm: A, encapsulationKey: ByteArray): MlKemEncapsulationKey<A>

	/**
	 * Loads the key pair derived from a seed, as given by [exportDecapsulationKeySeed]. The derivation is
	 * deterministic: the same seed gives the same key pair on all platforms.
	 * @throws IllegalArgumentException if the seed is not [MlKemAlgorithm.SEED_SIZE] bytes, or if the parameter set
	 * is not in [supportedAlgorithms].
	 */
	suspend fun <A : MlKemAlgorithm> loadKeyPairFromSeed(algorithm: A, seed: ByteArray): MlKemKeyPair<A>

	suspend fun encapsulate(): Unit = TODO("ML-KEM encapsulation is not implemented yet")
	suspend fun decapsulate(): Unit = TODO("ML-KEM decapsulation is not implemented yet")
}

internal fun MlKemService.requireSupported(algorithm: MlKemAlgorithm) {
	require(algorithm in supportedAlgorithms) { "$algorithm is not supported on this platform" }
}
