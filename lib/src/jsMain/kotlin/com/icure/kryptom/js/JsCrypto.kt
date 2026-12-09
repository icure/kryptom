package com.icure.kryptom.js

import org.khronos.webgl.ArrayBuffer
import kotlin.js.Json
import kotlin.js.Promise

// https://raw.githubusercontent.com/ktorio/ktor/810b8134963820d634e4d4e852854afc6b7de417/ktor-utils/jsAndWasmShared/src/io/ktor/util/PlatformUtilsJs.kt
//language=JavaScript
private fun hasNodeApi(): Boolean = js(
	"""
(typeof process !== 'undefined' 
    && process.versions != null 
    && process.versions.node != null) ||
(typeof window !== 'undefined' 
    && typeof window.process !== 'undefined' 
    && window.process.versions != null 
    && window.process.versions.node != null)
"""
)

internal val jsCrypto: Crypto get() = checkNotNull(jsCryptoOrNull) {
	"""
	Js crypto or crypto.subtle is not available.
	To use kryptom with node and ES modules you need to use node 19 or later.
	To use kryptom in expo / react native use the @icure/nitro-kryptom npm package.
	""".trimIndent()
}


private val jsCryptoOrNull: Crypto? by lazy {
	val c = js("typeof globalThis !== 'undefined' ? globalThis.crypto : undefined")
	if (c?.subtle != null) c.unsafeCast<Crypto>() else null
}

fun defaultJsCryptoAvailable(): Boolean =
	jsCryptoOrNull != null

/**
 * Whether the runtime can generate keys for the algorithm, through the synchronous `SubtleCrypto.supports` of the
 * "Modern Algorithms in WebCrypto" extension (which also brings ML-KEM). Runtimes without it are considered to
 * not support the algorithm.
 */
internal fun jsSupportsKeyGeneration(algorithmName: String): Boolean =
	jsCryptoOrNull != null && SubtleCrypto.supports?.invoke("generateKey", algorithmName, undefined) == true

/**
 * https://developer.mozilla.org/en-US/docs/Web/API/Crypto
 */
internal external class Crypto {
	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/Crypto/subtle
	 */
	val subtle: SubtleCrypto

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/Crypto/getRandomValues
	 */
	fun getRandomValues(array: ByteArray): ByteArray

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/Crypto/randomUUID
	 */
	fun randomUUID(): String
}

/**
 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto
 */
internal external class SubtleCrypto {

	companion object {
		// null on runtimes that don't implement it (Firefox, Safari, older Node)
		//TODO: Once stable, we can move the dynamic to something meaningful
		val supports: ((
			operation: String,
			algorithm: dynamic,
			lengthOrAdditionalAlgorithm: dynamic
		) -> Boolean)?
	}

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/generateKey#syntax
	 */
	fun generateKey(algorithm: Json, extractable: Boolean, keyUsages: Array<String>): Promise<dynamic>

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/exportKey
	 */
	fun exportKey(format: String, key: dynamic): Promise<dynamic>

	// From the "Modern Algorithms in WebCrypto" extension
	fun getPublicKey(key: dynamic, keyUsages: Array<String>): Promise<dynamic>

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/importKey
	 */
	fun importKey(
		format: String,
		keyData: dynamic,
		algorithm: Json,
		extractable: Boolean,
		keyUsages: Array<String>
	): Promise<dynamic>

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/encrypt
	 */
	fun encrypt(algorithm: Json, key: dynamic, data: ArrayBuffer): Promise<ArrayBuffer>

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/decrypt
	 */
	fun decrypt(algorithm: Json, key: dynamic, data: ArrayBuffer): Promise<ArrayBuffer>

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/sign
	 */
	fun sign(algorithm: Json, key: dynamic, data: ArrayBuffer): Promise<ArrayBuffer>

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/verify
	 */
	fun verify(algorithm: Json, key: dynamic, signature: ArrayBuffer, data: ArrayBuffer): Promise<Boolean>

	/**
	 * https://developer.mozilla.org/en-US/docs/Web/API/SubtleCrypto/digest
	 */
	fun digest(algorithm: String, data: ArrayBuffer): Promise<ArrayBuffer>

	/**
	 * From the "Modern Algorithms in WebCrypto" extension, still a draft (experimental in Node):
	 * https://wicg.github.io/webcrypto-modern-algos/#dfn-SubtleCrypto-method-encapsulateBits
	 * The key needs the "encapsulateBits" usage.
	 */
	fun encapsulateBits(algorithm: Json, key: dynamic): Promise<EncapsulatedBits>

	/**
	 * From the "Modern Algorithms in WebCrypto" extension, still a draft (experimental in Node):
	 * https://wicg.github.io/webcrypto-modern-algos/#dfn-SubtleCrypto-method-decapsulateBits
	 * The key needs the "decapsulateBits" usage. Rejects a ciphertext of the wrong size with an OperationError, but
	 * never an altered one of the right size (implicit rejection of ML-KEM).
	 */
	fun decapsulateBits(algorithm: Json, key: dynamic, ciphertext: ArrayBuffer): Promise<ArrayBuffer>

}

internal external interface EncapsulatedBits{
	val sharedKey: ArrayBuffer
	val ciphertext: ArrayBuffer
}