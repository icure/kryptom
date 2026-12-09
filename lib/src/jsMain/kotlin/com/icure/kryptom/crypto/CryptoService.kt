package com.icure.kryptom.crypto

import com.icure.kryptom.js.defaultJsCryptoAvailable

/**
 * Gives access to cryptographic functions.
 */
actual val defaultCryptoService: CryptoService = object : CryptoService {
	override val aes: AesService = JsAesService

	override val rsa: RsaService = JsRsaService

	override val strongRandom: StrongRandom = JsStrongRandom

	override val digest: DigestService = JsDigestService

	override val hmac: HmacService = JsHmacService

	override val mlKem: MlKemService? by lazy {
		JsMlKemService.takeIf {
			it.supportedAlgorithms == MlKemAlgorithm.all
		}
	}
}

actual val defaultCryptoServiceAvailable get() = defaultJsCryptoAvailable()
