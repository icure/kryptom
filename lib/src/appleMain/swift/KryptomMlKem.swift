import CryptoKit
import Foundation

/// ML-KEM parameter sets implemented by CryptoKit.
@objc(KryptomMlKemParameterSet)
public enum KryptomMlKemParameterSet: Int {
    case mlKem768
    case mlKem1024
}

/// An ML-KEM key pair, as the seed (d || z) of the decapsulation key and the raw encapsulation key.
@objc(KryptomMlKemKeyPair)
public final class KryptomMlKemKeyPair: NSObject {
    @objc public let seed: Data
    @objc public let encapsulationKey: Data

    init(seed: Data, encapsulationKey: Data) {
        self.seed = seed
        self.encapsulationKey = encapsulationKey
    }
}

/// Bridge to the ML-KEM of CryptoKit, which has no Objective-C or C api, for Kotlin/Native.
/// Built for older systems than CryptoKit's ML-KEM: check [isAvailable] before any other call.
@objc(KryptomMlKem)
public final class KryptomMlKem: NSObject {
    /// Whether CryptoKit implements ML-KEM on this system (iOS and macOS 26 and later).
    @objc public static var isAvailable: Bool {
        if #available(iOS 26, macOS 26, *) { return true } else { return false }
    }

    @objc public static func generateKeyPair(_ parameterSet: KryptomMlKemParameterSet) throws -> KryptomMlKemKeyPair {
        guard #available(iOS 26, macOS 26, *) else { throw unavailable() }
        switch parameterSet {
        case .mlKem768:
            let key = try MLKEM768.PrivateKey()
            return KryptomMlKemKeyPair(seed: key.seedRepresentation, encapsulationKey: key.publicKey.rawRepresentation)
        case .mlKem1024:
            let key = try MLKEM1024.PrivateKey()
            return KryptomMlKemKeyPair(seed: key.seedRepresentation, encapsulationKey: key.publicKey.rawRepresentation)
        }
    }

    /// Derives the encapsulation key of the key pair of a seed.
    @objc public static func encapsulationKey(fromSeed seed: Data, parameterSet: KryptomMlKemParameterSet) throws -> Data {
        guard #available(iOS 26, macOS 26, *) else { throw unavailable() }
        switch parameterSet {
        case .mlKem768:
            return try MLKEM768.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
        case .mlKem1024:
            return try MLKEM1024.PrivateKey(seedRepresentation: seed, publicKey: nil).publicKey.rawRepresentation
        }
    }

    private static func unavailable() -> NSError {
        NSError(domain: "KryptomMlKem", code: 1, userInfo: [NSLocalizedDescriptionKey: "ML-KEM requires iOS or macOS 26"])
    }
}
