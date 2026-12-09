package com.icure.kryptom.crypto

import com.icure.kryptom.utils.ensureSuccess
import com.icure.kryptom.utils.pinning
import kotlinx.cinterop.CFunction
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UIntVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
import kotlinx.cinterop.invoke
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.usePinned
import kotlinx.cinterop.value
import platform.windows.BCRYPT_ALG_HANDLEVar
import platform.windows.BCRYPT_KEY_HANDLE
import platform.windows.BCRYPT_KEY_HANDLEVar
import platform.windows.BCryptCloseAlgorithmProvider
import platform.windows.BCryptDestroyKey
import platform.windows.BCryptExportKey
import platform.windows.BCryptFinalizeKeyPair
import platform.windows.BCryptGenerateKeyPair
import platform.windows.BCryptImportKeyPair
import platform.windows.BCryptOpenAlgorithmProvider
import platform.windows.GetModuleHandleW
import platform.windows.GetProcAddress
import platform.windows.NTSTATUS
import platform.windows.PUCHAR
import platform.windows.PULONG
import platform.windows.ULONG

/**
 * ML-KEM through CNG, available on recent Windows versions (Windows 11 24H2 and Windows Server 2025 with the
 * November 2025 updates). The mingw headers do not declare ML-KEM yet: the identifiers below come from bcrypt.h of
 * the Windows SDK.
 */
@OptIn(ExperimentalForeignApi::class)
class BCryptMlKemService private constructor (
    private val bcryptEncapsulate: CPointer<CFunction<(BCRYPT_KEY_HANDLE?, PUCHAR?, ULONG, PULONG?, PUCHAR?, ULONG, PULONG?, ULONG) -> NTSTATUS>>,
    private val bcryptDecapsulate: CPointer<CFunction<(BCRYPT_KEY_HANDLE?, PUCHAR?, ULONG, PUCHAR?, ULONG, PULONG?, ULONG) -> NTSTATUS>>
) : MlKemService {
    companion object {
        private const val BCRYPT_MLKEM_ENCAPSULATION_BLOB = "MLKEMEncapsulationBlob"
        private const val BCRYPT_MLKEM_PRIVATE_SEED_BLOB = "MLKEMPrivateSeedBlob"

        // dwMagic values of BCRYPT_MLKEM_KEY_BLOB: https://learn.microsoft.com/en-us/windows/win32/seccng/bcrypt/ns-bcrypt-bcrypt_mlkem_key_blob
        private val BCRYPT_MLKEM_PUBLIC_MAGIC = 0x504B4C4D.toUInt() // "MLKP"
        private val BCRYPT_MLKEM_PRIVATE_SEED_MAGIC = 0x534B4C4D.toUInt() // "MLKS"

        /**
         * Part of the verification is in **supportedAlgorithms**
         * @see BCryptMlKemService.supportedAlgorithms
         */
        private val instance: BCryptMlKemService? by lazy {
            val bcryptModule = GetModuleHandleW("bcrypt.dll")

            if (bcryptModule == null) {
                null
            } else {
                val encapsulate = GetProcAddress(bcryptModule, "BCryptEncapsulate")
                    ?.reinterpret<CFunction<(BCRYPT_KEY_HANDLE?, PUCHAR?, ULONG, PULONG?, PUCHAR?, ULONG, PULONG?, ULONG) -> NTSTATUS>>()
                    ?: return@lazy null

                val decapsulate = GetProcAddress(bcryptModule, "BCryptDecapsulate")
                    ?.reinterpret<CFunction<(BCRYPT_KEY_HANDLE?, PUCHAR?, ULONG, PUCHAR?, ULONG, PULONG?, ULONG) -> NTSTATUS>>()
                    ?: return@lazy null

                BCryptMlKemService(encapsulate, decapsulate)
            }
        }

        operator fun invoke(): BCryptMlKemService? {
            return instance
        }
    }

    /**
     * The parameter sets implemented by the platform.
     */
    // When CNG has ML-KEM it implements all the parameter sets.
    internal val supportedAlgorithms: Set<MlKemAlgorithm> by lazy {
        memScoped {
            val handle = alloc<BCRYPT_ALG_HANDLEVar>()
            if (BCryptOpenAlgorithmProvider(handle.ptr, BCryptAlgorithm.BCRYPT_MLKEM_ALGORITHM.identifier, null, 0.toUInt()) == 0) {
                BCryptCloseAlgorithmProvider(handle.value, 0.toUInt())
                setOf(
                    MlKemAlgorithm.MlKem768,
                    MlKemAlgorithm.MlKem1024
                )
            } else emptySet()
        }
    }

    override fun support(vararg algorithms: MlKemAlgorithm): Boolean =
        algorithms.all { it in supportedAlgorithms }

    override suspend fun <A : MlKemAlgorithm> generateKeyPair(algorithm: A): MlKemKeyPair<A> {
        requireSupported(algorithm)
        return withAlgorithmHandle(BCryptAlgorithm.BCRYPT_MLKEM_ALGORITHM) { algorithmHandle ->
            memScoped {
                val keyHandle = alloc<BCRYPT_KEY_HANDLEVar>()
                try {
                    BCryptGenerateKeyPair(algorithmHandle, keyHandle.ptr, 0.toUInt(), 0.toUInt())
                        .ensureSuccess("BCryptGenerateKeyPair")
                    val key = checkNotNull(keyHandle.value) { "BCryptGenerateKeyPair succeeded without a key" }
                    (BCryptProperty.ParameterSetNameProperty setTo algorithm.cngParameterSet).setIn(this, key)
                    BCryptFinalizeKeyPair(key, 0.toUInt()).ensureSuccess("BCryptFinalizeKeyPair")
                    MlKemKeyPair(
                        MlKemDecapsulationKey(
                            key.exportMlKemBlob(BCRYPT_MLKEM_PRIVATE_SEED_BLOB, algorithm, MlKemAlgorithm.SEED_SIZE),
                            algorithm
                        ),
                        MlKemEncapsulationKey(
                            key.exportMlKemBlob(BCRYPT_MLKEM_ENCAPSULATION_BLOB, algorithm, algorithm.encapsulationKeySize),
                            algorithm
                        )
                    )
                } finally {
                    keyHandle.value?.also { BCryptDestroyKey(it) }
                }
            }
        }
    }

    override suspend fun <A : MlKemAlgorithm> loadEncapsulationKey(
        algorithm: A,
        encapsulationKey: ByteArray
    ): MlKemEncapsulationKey<A> {
        requireSupported(algorithm)
        algorithm.requireValidEncapsulationKey(encapsulationKey)
        return MlKemEncapsulationKey(encapsulationKey.copyOf(), algorithm)
    }

    private fun <T> withImportedKey(blobType: String, blob: ByteArray, block: (BCRYPT_KEY_HANDLE) -> T): T =
        withAlgorithmHandle(BCryptAlgorithm.BCRYPT_MLKEM_ALGORITHM) { algorithmHandle ->
            memScoped {
                val keyHandle = alloc<BCRYPT_KEY_HANDLEVar>()
                try {
                    blob.usePinned { pinned ->
                        BCryptImportKeyPair(
                            algorithmHandle,
                            null,
                            blobType,
                            keyHandle.ptr,
                            pinned.addressOf(0).reinterpret(),
                            blob.size.toUInt(),
                            0.toUInt()
                        ).ensureSuccess("BCryptImportKeyPair")
                    }

                    block(
                        checkNotNull(keyHandle.value) {
                            "BCryptImportKeyPair succeeded without a key"
                        }
                    )
                } finally {
                    keyHandle.value?.also { BCryptDestroyKey(it) }
                }
            }
        }

    override suspend fun <A : MlKemAlgorithm> loadKeyPairFromSeed(algorithm: A, seed: ByteArray): MlKemKeyPair<A> {
        requireSupported(algorithm)
        MlKemAlgorithm.requireValidSeed(seed)
        val blob = BCryptMlKemKeyBlob.of(BCRYPT_MLKEM_PRIVATE_SEED_MAGIC, algorithm.cngParameterSet, seed)

        return withImportedKey(
            BCRYPT_MLKEM_PRIVATE_SEED_BLOB,
            blob
        ) { keyHandle ->
            MlKemKeyPair(
                MlKemDecapsulationKey(seed.copyOf(), algorithm),
                MlKemEncapsulationKey(
                    keyHandle.exportMlKemBlob(BCRYPT_MLKEM_ENCAPSULATION_BLOB, algorithm, algorithm.encapsulationKeySize),
                    algorithm
                )
            )
        }
    }

    override suspend fun encapsulate(encapsulationKey: MlKemEncapsulationKey<*>): MlKemEncapsulation {
        val blob = BCryptMlKemKeyBlob.of(BCRYPT_MLKEM_PUBLIC_MAGIC, encapsulationKey.algorithm.cngParameterSet, encapsulationKey.rawKey)

        return withImportedKey(
            BCRYPT_MLKEM_ENCAPSULATION_BLOB,
            blob
        ) { keyHandle ->
            memScoped {
                val sharedSecret = ByteArray(32)
                val sharedSecretLen = alloc<UIntVar>()
                val ciphertext = ByteArray(encapsulationKey.algorithm.ciphertextSize)
                val ciphertextLen = alloc<UIntVar>()

                pinning(sharedSecret, ciphertext) { pinnedSharedSecret, pinnedCiphertext ->
                    bcryptEncapsulate(
                        keyHandle,
                        pinnedSharedSecret.addressOf(0).reinterpret(),
                        sharedSecret.size.toUInt(),
                        sharedSecretLen.ptr,
                        pinnedCiphertext.addressOf(0).reinterpret(),
                        ciphertext.size.toUInt(),
                        ciphertextLen.ptr,
                        0u
                    ).ensureSuccess("BCryptEncapsulate")
                }

                check(ciphertextLen.value.toInt() == ciphertext.size) { "Output (ciphertext) size is not the expected" }
                check(sharedSecretLen.value.toInt() == sharedSecret.size) { "Output (sharedSecret) size is not the expected" }

                MlKemEncapsulation(
                    sharedSecret = sharedSecret,
                    ciphertext = ciphertext
                )
            }
        }
    }

    override suspend fun decapsulate(
        decapsulationKey: MlKemDecapsulationKey<*>,
        ciphertext: ByteArray
    ): ByteArray {
        decapsulationKey.algorithm.requireValidCiphertext(ciphertext)

        val blob = BCryptMlKemKeyBlob.of(BCRYPT_MLKEM_PRIVATE_SEED_MAGIC, decapsulationKey.algorithm.cngParameterSet, decapsulationKey.rawKey)
        return withImportedKey(
            BCRYPT_MLKEM_PRIVATE_SEED_BLOB,
            blob
        ) { keyHandle ->
            memScoped {
                val sharedSecret = ByteArray(32)
                val sharedSecretLen = alloc<UIntVar>()

                pinning(sharedSecret, ciphertext) { pinnedSharedSecret, pinnedCiphertext ->
                    bcryptDecapsulate(
                        keyHandle,
                        pinnedCiphertext.addressOf(0).reinterpret(),
                        ciphertext.size.toUInt(),
                        pinnedSharedSecret.addressOf(0).reinterpret(),
                        sharedSecret.size.toUInt(),
                        sharedSecretLen.ptr,
                        0u
                    ).ensureSuccess("BCryptDecapsulate")
                }

                check(sharedSecretLen.value.toInt() == sharedSecret.size) { "Output (sharedSecret) size is not the expected" }

                sharedSecret
            }
        }
    }

    override suspend fun exportEncapsulationKey(key: MlKemEncapsulationKey<*>): ByteArray =
        key.rawKey.copyOf()

    override suspend fun exportDecapsulationKeySeed(key: MlKemDecapsulationKey<*>): ByteArray =
        key.rawKey.copyOf()

    private val MlKemAlgorithm.cngParameterSet: String get() = when (this) {
        MlKemAlgorithm.MlKem768 -> "768"
        MlKemAlgorithm.MlKem1024 -> "1024"
    }

    private fun BCRYPT_KEY_HANDLE.exportMlKemBlob(blobType: String, algorithm: MlKemAlgorithm, keySize: Int): ByteArray = memScoped {
        val blobSize = alloc<UIntVar>()
        BCryptExportKey(this@exportMlKemBlob, null, blobType, null, 0.toUInt(), blobSize.ptr, 0.toUInt())
            .ensureSuccess("BCryptExportKey $blobType get buffer size")
        val blob = ByteArray(blobSize.value.toInt())
        blob.usePinned { pinned ->
            BCryptExportKey(this@exportMlKemBlob, null, blobType, pinned.addressOf(0).reinterpret(), blob.size.toUInt(), blobSize.ptr, 0.toUInt())
                .ensureSuccess("BCryptExportKey $blobType do export")
        }
        BCryptMlKemKeyBlob.keyOf(blob.sliceArray(0 until blobSize.value.toInt()), algorithm.cngParameterSet, keySize)
    }
}

/**
 * Layout of BCRYPT_MLKEM_KEY_BLOB: three little endian ULONG (dwMagic, cbParameterSet, cbKey), the parameter set name
 * as a null terminated wide string of cbParameterSet bytes, then the cbKey bytes of the key.
 */
internal object BCryptMlKemKeyBlob {
    private const val HEADER_SIZE = 12

    fun of(magic: UInt, parameterSet: String, key: ByteArray): ByteArray {
        val parameterSetBytes = (parameterSet + '\u0000').flatMap { listOf((it.code and 0xFF).toByte(), (it.code shr 8).toByte()) }
        return uLongLe(magic.toInt()) + uLongLe(parameterSetBytes.size) + uLongLe(key.size) + parameterSetBytes.toByteArray() + key
    }

    private fun uLongLe(value: Int): ByteArray = ByteArray(4) { (value shr (8 * it)).toByte() }

    fun keyOf(blob: ByteArray, expectedParameterSet: String, expectedKeySize: Int): ByteArray {
        require(blob.size >= HEADER_SIZE) { "ML-KEM key blob too short: ${blob.size} bytes" }
        val parameterSetSize = blob.uLongLe(4)
        val keySize = blob.uLongLe(8)
        require(blob.size == HEADER_SIZE + parameterSetSize + keySize) {
            "ML-KEM key blob of ${blob.size} bytes does not match its header ($parameterSetSize + $keySize)"
        }
        val parameterSet = (0 until parameterSetSize / 2 - 1).map { i ->
            ((blob[HEADER_SIZE + 2 * i].toInt() and 0xFF) or ((blob[HEADER_SIZE + 2 * i + 1].toInt() and 0xFF) shl 8)).toChar()
        }.joinToString("")
        require(parameterSet == expectedParameterSet) { "ML-KEM key blob for parameter set $parameterSet instead of $expectedParameterSet" }
        require(keySize == expectedKeySize) { "ML-KEM key of $keySize bytes instead of $expectedKeySize" }
        return blob.sliceArray(HEADER_SIZE + parameterSetSize until blob.size)
    }

    private fun ByteArray.uLongLe(offset: Int): Int =
        (0 until 4).sumOf { (this[offset + it].toInt() and 0xFF) shl (8 * it) }
}
