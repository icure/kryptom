package com.icure.kryptom.crypto

import com.icure.kryptom.utils.ensureSuccess
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.UIntVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.alloc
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

/**
 * ML-KEM through CNG, available on recent Windows versions (Windows 11 24H2 and Windows Server 2025 with the
 * November 2025 updates). The mingw headers do not declare ML-KEM yet: the identifiers below come from bcrypt.h of
 * the Windows SDK.
 */
@OptIn(ExperimentalForeignApi::class)
object BCryptMlKemService : MlKemService {
    private const val BCRYPT_MLKEM_ENCAPSULATION_BLOB = "MLKEMEncapsulationBlob"
    private const val BCRYPT_MLKEM_PRIVATE_SEED_BLOB = "MLKEMPrivateSeedBlob"
    private val BCRYPT_MLKEM_PRIVATE_SEED_MAGIC = 0x534B4C4D.toUInt() // "MLKS"

    /**
     * The parameter sets implemented by the platform.
     */
    // When CNG has ML-KEM it implements all the parameter sets.
    internal val supportedAlgorithms: Set<MlKemAlgorithm> by lazy {
        memScoped {
            val handle = alloc<BCRYPT_ALG_HANDLEVar>()
            if (BCryptOpenAlgorithmProvider(handle.ptr, BCryptAlgorithm.BCRYPT_MLKEM_ALGORITHM.identifier, null, 0.toUInt()) == 0) {
                BCryptCloseAlgorithmProvider(handle.value, 0.toUInt())
                MlKemAlgorithm.all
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

    override suspend fun <A : MlKemAlgorithm> loadKeyPairFromSeed(algorithm: A, seed: ByteArray): MlKemKeyPair<A> {
        requireSupported(algorithm)
        MlKemAlgorithm.requireValidSeed(seed)
        val blob = BCryptMlKemKeyBlob.of(BCRYPT_MLKEM_PRIVATE_SEED_MAGIC, algorithm.cngParameterSet, seed)
        return withAlgorithmHandle(BCryptAlgorithm.BCRYPT_MLKEM_ALGORITHM) { algorithmHandle ->
            memScoped {
                val keyHandle = alloc<BCRYPT_KEY_HANDLEVar>()
                try {
                    blob.usePinned { pinned ->
                        BCryptImportKeyPair(
                            algorithmHandle,
                            null,
                            BCRYPT_MLKEM_PRIVATE_SEED_BLOB,
                            keyHandle.ptr,
                            pinned.addressOf(0).reinterpret(),
                            blob.size.toUInt(),
                            0.toUInt()
                        ).ensureSuccess("BCryptImportKeyPair")
                    }
                    val key = checkNotNull(keyHandle.value) { "BCryptImportKeyPair succeeded without a key" }
                    MlKemKeyPair(
                        MlKemDecapsulationKey(seed.copyOf(), algorithm),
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

    override suspend fun encapsulate(encapsulationKey: MlKemEncapsulationKey<*>): MlKemEncapsulation {
        TODO("Not yet implemented")
    }

    override suspend fun decapsulate(
        decapsulationKey: MlKemDecapsulationKey<*>,
        ciphertext: ByteArray
    ): ByteArray {
        TODO("Not yet implemented")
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
