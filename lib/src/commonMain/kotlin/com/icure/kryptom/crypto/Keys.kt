package com.icure.kryptom.crypto

/**
 * Represents an RSA algorithm. Only encryption and signature algorithms defined here are supported.
 */
sealed interface RsaAlgorithm {
	/**
	 * Unique identifier for the algorithm
	 */
	val identifier: String

	/**
	 * Identifier for the algorithm in JWK format
	 */
	val jwkIdentifier: String

	/**
	 * Represents an RSA encryption algorithm.
	 */
	sealed interface RsaEncryptionAlgorithm : RsaAlgorithm {

		companion object {
			/**
			 * Get an encryption algorithm from its identifier.
			 * @param identifier the identifier of the algorithm.
			 * @return the algorithm.
			 * @throws IllegalArgumentException if the identifier is unknown.
			 */
			@Throws(IllegalArgumentException::class)
			fun fromIdentifier(identifier: String): RsaEncryptionAlgorithm = when (identifier) {
				Identifiers.Encryption.RSA_OAEP_SHA1 -> OaepWithSha1
				Identifiers.Encryption.RSA_OAEP_SHA256 -> OaepWithSha256
				else -> throw IllegalArgumentException("Unknown rsa encryption algorithm $identifier")
			}
		}

		/**
		 * RSA-OAEP public-key as specified in RFC 3447, using sha-1 for the padding
		 */
		data object OaepWithSha1 : RsaEncryptionAlgorithm {
			override val identifier: String = Identifiers.Encryption.RSA_OAEP_SHA1
			override val jwkIdentifier: String = Identifiers.Jwk.Encryption.RSA_OAEP_SHA1
		}
		data object OaepWithSha256 : RsaEncryptionAlgorithm {
			override val identifier: String = Identifiers.Encryption.RSA_OAEP_SHA256
			override val jwkIdentifier: String = Identifiers.Jwk.Encryption.RSA_OAEP_SHA256
		}
	}

	/**
	 * Represents an RSA signature algorithm.
	 */
	sealed interface RsaSignatureAlgorithm : RsaAlgorithm {
		companion object {
			/**
			 * Get a signature algorithm from its identifier.
			 * @param identifier the identifier of the algorithm.
			 * @return the algorithm.
			 * @throws IllegalArgumentException if the identifier is unknown.
			 */
			@Throws(IllegalArgumentException::class)
			fun fromIdentifier(identifier: String): RsaSignatureAlgorithm = when (identifier) {
				Identifiers.Signature.RSA_PSS_SHA256 -> PssWithSha256
				else -> throw IllegalArgumentException("Unknown rsa signature algorithm $identifier")
			}
		}
		data object PssWithSha256 : RsaSignatureAlgorithm {
			override val identifier: String = Identifiers.Signature.RSA_PSS_SHA256
			override val jwkIdentifier: String = Identifiers.Jwk.Decryption.RSA_PSS_SHA256
		}
	}

	companion object {
		private object Identifiers {
			object Encryption {
				const val RSA_OAEP_SHA1 = "OaepWithSha1"
				const val RSA_OAEP_SHA256 = "OaepWithSha256"
			}
			object Signature {
				const val RSA_PSS_SHA256 = "PssWithSha256"
			}
			object Jwk {
				object Encryption {
					const val RSA_OAEP_SHA1 = "RSA-OAEP"
					const val RSA_OAEP_SHA256 = "RSA-OAEP-256"
				}
				object Decryption {
					const val RSA_PSS_SHA256 = "PS256"
				}
			}
		}

		/**
		 * Get an algorithm from its identifier.
		 * @param identifier the identifier of the algorithm.
		 * @return the algorithm.
		 * @throws IllegalArgumentException if the identifier is unknown.
		 */
		@Throws(IllegalArgumentException::class)
		fun fromIdentifier(identifier: String): RsaAlgorithm = when (identifier) {
			Identifiers.Encryption.RSA_OAEP_SHA1 -> RsaEncryptionAlgorithm.OaepWithSha1
			Identifiers.Encryption.RSA_OAEP_SHA256 -> RsaEncryptionAlgorithm.OaepWithSha256
			Identifiers.Signature.RSA_PSS_SHA256 -> RsaSignatureAlgorithm.PssWithSha256
			else -> throw IllegalArgumentException("Unknown rsa algorithm $identifier")
		}

		/**
		 * Get an algorithm from its JWK identifier.
		 * @param jwkIdentifier the JWK identifier of the algorithm (from [PublicRsaKeyJwk.alg] or
		 * [PrivateRsaKeyJwk.alg]).
		 * @return the algorithm.
		 */
		@Throws(IllegalArgumentException::class)
		fun fromJwkIdentifier(jwkIdentifier: String): RsaAlgorithm = when (jwkIdentifier) {
			Identifiers.Jwk.Encryption.RSA_OAEP_SHA1 -> RsaEncryptionAlgorithm.OaepWithSha1
			Identifiers.Jwk.Encryption.RSA_OAEP_SHA256 -> RsaEncryptionAlgorithm.OaepWithSha256
			Identifiers.Jwk.Decryption.RSA_PSS_SHA256 -> RsaSignatureAlgorithm.PssWithSha256
			else -> throw IllegalArgumentException("Unknown/unsupported rsa jwk algorithm $jwkIdentifier")
		}
	}
}

/**
 * Marker interface for a rsa key or key pair.
 */
interface RsaKey

/**
 * Represents a private rsa key. Each key should be used only for a specific algorithm, which is represented by [A].
 */
expect class PrivateRsaKey<out A : RsaAlgorithm> : RsaKey {
	val algorithm: A
}

/**
 * Represents a public rsa key. Each key should be used only for a specific algorithm, which is represented by [A].
 */
expect class PublicRsaKey<out A : RsaAlgorithm> : RsaKey {
	val algorithm: A
}

/**
 * Represents an rsa key pair.
 * @param private a private rsa key.
 * @param public the public rsa key corresponding to the private key.
 */
data class RsaKeypair<out A : RsaAlgorithm>(val private: PrivateRsaKey<A>, val public: PublicRsaKey<A>) : RsaKey {
	init {
		require(private.algorithm == public.algorithm) { "Private and public keys must have the same algorithm" }
	}

	val algorithm: A get() = private.algorithm
}

/**
 * Represents an aes algorithm.
 */
sealed interface AesAlgorithm {
	val identifier: String

	/**
	 * Aes cbc encryption algorithm with pkcs7 padding.
	 */
	data object CbcWithPkcs7Padding : AesAlgorithm {
		override val identifier: String = Identifiers.CBC_PKCS7
	}

	companion object {
		private object Identifiers {
			const val CBC_PKCS7 = "AesCbcPkcs7"
		}

		/**
		 * Get an algorithm from its identifier.
		 * @param identifier the identifier of the algorithm.
		 * @return the algorithm.
		 * @throws IllegalArgumentException if the identifier is unknown.
		 */
		@Throws(IllegalArgumentException::class)
		fun fromIdentifier(identifier: String): AesAlgorithm = when (identifier) {
			Identifiers.CBC_PKCS7 -> CbcWithPkcs7Padding
			else -> throw IllegalArgumentException("Unknown aes algorithm $identifier")
		}
	}
}

/**
 * Represents an aes key.
 */
expect class AesKey<out A : AesAlgorithm> {
	val algorithm: A
}

sealed interface HmacAlgorithm {
	/**
	 * The recommended key size for this algorithm in bytes. Since some platform implementations of cryptographic
	 * libraries only allow key of the recommended size this will always be the actual key size used.
	 */
	val recommendedKeySize: Int

	/**
	 * The minimum key size for this algorithm in bytes, as specified in the [HMAC RFC](https://www.rfc-editor.org/rfc/rfc2104#section-3).
	 * A key which size is under this length decrease the security strength of the function.
	 */
	val minimumKeySize: Int

	/**
	 * The size of the digest produced by this algorithm in bytes.
	 */
	val digestSize: Int

	/**
	 * Unique identifier for the algorithm
	 */
	val identifier: String

	/**
	 * Hmac with sha 512.
	 */
	data object HmacSha512 : HmacAlgorithm {
		override val recommendedKeySize: Int = 128
		override val minimumKeySize: Int = 64
		override val digestSize: Int = 64
		override val identifier: String = Identifiers.HMAC_SHA_512
	}

	/**
	 * Hmac with sha 256.
	 */
	data object HmacSha256 : HmacAlgorithm {
		override val recommendedKeySize: Int = 64
		override val minimumKeySize: Int = 32
		override val digestSize: Int = 32
		override val identifier: String = Identifiers.HMAC_SHA_256
	}

	/**
	 * Hmac with sha 1.
	 */
	data object HmacSha1 : HmacAlgorithm {
		override val recommendedKeySize: Int = 64
		override val minimumKeySize: Int = 20
		override val digestSize: Int = 20
		override val identifier: String = Identifiers.HMAC_SHA_1
	}

	companion object {
		private object Identifiers {
			const val HMAC_SHA_512 = "HmacSha512"
			const val HMAC_SHA_256 = "HmacSha256"
			const val HMAC_SHA_1 = "HmacSha1"
		}

		/**
		 * Get an algorithm from its identifier.
		 * @param identifier the identifier of the algorithm.
		 * @return the algorithm.
		 * @throws IllegalArgumentException if the identifier is unknown.
		 */
		@Throws(IllegalArgumentException::class)
		fun fromIdentifier(identifier: String): HmacAlgorithm = when (identifier) {
			Identifiers.HMAC_SHA_512 -> HmacSha512
			Identifiers.HMAC_SHA_256 -> HmacSha256
			Identifiers.HMAC_SHA_1 -> HmacSha1
			else -> throw IllegalArgumentException("Unknown hmac algorithm $identifier")
		}
	}
}

expect class HmacKey<out A : HmacAlgorithm> {
	val algorithm: A
}

/**
 * Represents an ML-KEM parameter set, as specified in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
 * @param k the rank of the module: number of polynomials in the vectors of the scheme.
 * @param du the number of bits each coefficient of the vector u is compressed to in the ciphertext.
 * @param dv the number of bits each coefficient of the polynomial v is compressed to in the ciphertext.
 */
sealed class MlKemAlgorithm(
	val k: Int,
	val du: Int,
	val dv: Int
) {
	/**
	 * Unique identifier for the algorithm: the name of the parameter set in FIPS 203.
	 */
	abstract val identifier: String

	/**
	 * Size in bytes of the encapsulation (public) key: ByteEncode12 of t̂ followed by the 32 bytes seed ρ.
	 */
	val encapsulationKeySize: Int
		get() = 384 * k + 32

	/**
	 * Size in bytes of the expanded decapsulation (private) key: ByteEncode12 of ŝ, the encapsulation key, its
	 * SHA3-256 hash and the 32 bytes implicit rejection value z.
	 */
	val decapsulationKeySize: Int
		get() = 768 * k + 96

	/**
	 * Size in bytes of the ciphertext: the vector u (k polynomials of 256 coefficients of [du] bits) followed by the
	 * polynomial v (256 coefficients of [dv] bits).
	 */
	val ciphertextSize: Int
		get() = 32 * (du * k + dv)

	/**
	 * Encapsulation key check of FIPS 203 (7.2): the key has the size of the parameter set, and each 12-bit
	 * coefficient of its encoded vector is reduced modulo q.
	 */
	internal fun requireValidEncapsulationKey(encapsulationKey: ByteArray) {
		require(encapsulationKey.size == encapsulationKeySize) {
			"$identifier encapsulation key should be $encapsulationKeySize bytes, got ${encapsulationKey.size}"
		}
		for (i in 0 until 384 * k step 3) {
			val b0 = encapsulationKey[i].toInt() and 0xFF
			val b1 = encapsulationKey[i + 1].toInt() and 0xFF
			val b2 = encapsulationKey[i + 2].toInt() and 0xFF
			require((b0 or ((b1 and 0x0F) shl 8)) < Q && ((b1 shr 4) or (b2 shl 4)) < Q) {
				"$identifier encapsulation key has a coefficient not reduced modulo $Q"
			}
		}
	}

	/**
	 * Ciphertext type check of FIPS 203 (7.3): the ciphertext has the size of the parameter set.
	 */
	internal fun requireValidCiphertext(ciphertext: ByteArray) {
		require(ciphertext.size == ciphertextSize) {
			"$identifier ciphertext should be $ciphertextSize bytes, got ${ciphertext.size}"
		}
	}

	/**
	 * ML-KEM-512, security category 1.
	 */
	data object MlKem512 : MlKemAlgorithm(2, 10, 4) {
		override val identifier: String = Identifiers.ML_KEM_512
	}

	/**
	 * ML-KEM-768, security category 3. Default parameter set recommended by NIST.
	 */
	data object MlKem768 : MlKemAlgorithm(3, 10, 4) {
		override val identifier: String = Identifiers.ML_KEM_768
	}

	/**
	 * ML-KEM-1024, security category 5.
	 */
	data object MlKem1024 : MlKemAlgorithm(4, 11, 5) {
		override val identifier: String = Identifiers.ML_KEM_1024
	}

	companion object {
		private object Identifiers {
			const val ML_KEM_512 = "ML-KEM-512"
			const val ML_KEM_768 = "ML-KEM-768"
			const val ML_KEM_1024 = "ML-KEM-1024"
		}

		/**
		 * Size in bytes of the seed (d || z) from which a key pair is deterministically derived. It is the same for
		 * all parameter sets.
		 */
		const val SEED_SIZE = 64

		private const val Q = 3329

		internal fun requireValidSeed(seed: ByteArray) {
			require(seed.size == SEED_SIZE) { "ML-KEM seed should be $SEED_SIZE bytes, got ${seed.size}" }
		}

		/**
		 * All the ML-KEM parameter sets.
		 */
		val all: Set<MlKemAlgorithm> get() = setOf(MlKem512, MlKem768, MlKem1024)

		/**
		 * Get an algorithm from its identifier.
		 * @param identifier the identifier of the algorithm.
		 * @return the algorithm.
		 * @throws IllegalArgumentException if the identifier is unknown.
		 */
		@Throws(IllegalArgumentException::class)
		fun fromIdentifier(identifier: String): MlKemAlgorithm = when (identifier) {
			Identifiers.ML_KEM_512 -> MlKem512
			Identifiers.ML_KEM_768 -> MlKem768
			Identifiers.ML_KEM_1024 -> MlKem1024
			else -> throw IllegalArgumentException("Unknown ml-kem algorithm $identifier")
		}
	}
}

/**
 * Represents an ML-KEM encapsulation (public) key, for the parameter set [A].
 */
expect class MlKemEncapsulationKey<out A : MlKemAlgorithm> {
	val algorithm: A
}

/**
 * Represents an ML-KEM decapsulation (private) key, for the parameter set [A].
 */
expect class MlKemDecapsulationKey<out A : MlKemAlgorithm> {
	val algorithm: A
}

/**
 * Represents an ML-KEM key pair.
 * @param decapsulationKey the decapsulation (private) key.
 * @param encapsulationKey the encapsulation (public) key corresponding to the decapsulation key.
 */
data class MlKemKeyPair<out A : MlKemAlgorithm>(
	val decapsulationKey: MlKemDecapsulationKey<A>,
	val encapsulationKey: MlKemEncapsulationKey<A>
) {
	init {
		require(decapsulationKey.algorithm == encapsulationKey.algorithm) {
			"Decapsulation and encapsulation keys must have the same algorithm"
		}
	}

	val algorithm: A get() = decapsulationKey.algorithm
}
