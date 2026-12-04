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

	/**
	 * Generate a secret and ciphertext.
	 *
	 * The shared secret is 32 bytes drawn at random by the platform: two calls with the same key give a different
	 * secret and ciphertext. Keep the secret, as a symmetric key or as the input of a key derivation function, and
	 * send the ciphertext to the owner of the decapsulation key, who retrieves the secret with [decapsulate].
	 * The ciphertext is [MlKemAlgorithm.ciphertextSize] bytes: 768, 1088 or 1568 for ML-KEM-512, ML-KEM-768 or
	 * ML-KEM-1024.
	 */
	suspend fun encapsulate(encapsulationKey: MlKemEncapsulationKey<*>): MlKemEncapsulation

	/**
	 * Retrieve the secret by providing the decapsulation key and the ciphertext.
	 *
	 * A ciphertext of the right size is never refused, even when it was altered or made for another key: FIPS 203
	 * (implicit rejection) then gives a pseudorandom secret unrelated to the one of [encapsulate], so that an attacker
	 * learns nothing from the outcome. Only an authenticated use of the secret detects it, for example an HMAC
	 * ([HmacService]) over the data encrypted with it.
	 * @return the 32 bytes shared secret.
	 * @throws IllegalArgumentException if the ciphertext does not have the size of the parameter set of the key.
	 */
	suspend fun decapsulate(decapsulationKey: MlKemDecapsulationKey<*>, ciphertext: ByteArray): ByteArray
}

internal fun MlKemService.requireSupported(algorithm: MlKemAlgorithm) {
	require(algorithm in supportedAlgorithms) { "$algorithm is not supported on this platform" }
}

/**
 * Result of [MlKemService.encapsulate].
 * @property sharedSecret the 32 bytes secret.
 * @property ciphertext the encapsulation of the secret, to send to the owner of the decapsulation key.
 */
class MlKemEncapsulation(
	val sharedSecret: ByteArray,
	val ciphertext: ByteArray
)
