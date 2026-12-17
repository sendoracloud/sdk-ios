import Foundation
import CryptoKit
import Security

// ADR-039 (5.11.0) — the device key a session is bound to.
//
// A refresh token is a string: a copy is as good as the original. A bound session adds something the holder cannot
// copy — a P-256 key that lives in the Secure Enclave and never leaves it. The SDK signs a short proof with it on
// every refresh (`DeviceProofs`); the server keeps only the key's thumbprint.
//
// What is stored is NOT the key. For a Secure Enclave key `material.blob` is the enclave's own wrapped handle
// (`dataRepresentation`): it can only be used by the enclave of the device that made it, so a copy of the Keychain —
// a backup, a device image — carries nothing usable. The software fallback (simulators, a Mac running the tests) keeps
// a raw key, in a `ThisDeviceOnly` Keychain item; it gives the wire format, not the hardware guarantee.

/// One device key, as stored.
struct DeviceKeyMaterial: Equatable {
    enum Kind: String { case secureEnclave = "se", software = "soft" }
    let kind: Kind
    let blob: Data
}

/// The seam between the proof builder and the platform's key store. Every call may fail (a locked device, a keystore
/// fault): `nil` always means "not now", never "sign with something else".
protocol SendoraDeviceKeyProvider {
    /// A new, non-exportable P-256 signing key. `nil` = could not be made; the session is then simply not bound.
    func create() -> DeviceKeyMaterial?
    /// The public point, as the two 32-byte coordinates a JWK carries.
    func publicCoordinates(_ key: DeviceKeyMaterial) -> (x: Data, y: Data)?
    /// ES256 over `message`, as raw `r ‖ s` (64 bytes) — the form a JWS carries. Never DER.
    func sign(_ key: DeviceKeyMaterial, _ message: Data) -> Data?
}

/// Production: the Secure Enclave where there is one, a software key where there is not.
struct SystemDeviceKeyProvider: SendoraDeviceKeyProvider {
    func create() -> DeviceKeyMaterial? {
        if SecureEnclave.isAvailable {
            // Usable in the background after the first unlock (a refresh runs there), never on another device.
            guard let access = SecAccessControlCreateWithFlags(
                nil, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, [.privateKeyUsage], nil
            ) else { return nil }
            // ⚠ No software fallback when the enclave EXISTS but refuses: a device that has one must never be handed a
            // weaker key silently. The session is created unbound instead (the server's ADR-038 rules).
            guard let key = try? SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: false, accessControl: access) else {
                return nil
            }
            return DeviceKeyMaterial(kind: .secureEnclave, blob: key.dataRepresentation)
        }
        return DeviceKeyMaterial(kind: .software, blob: P256.Signing.PrivateKey(compactRepresentable: false).rawRepresentation)
    }

    func publicCoordinates(_ key: DeviceKeyMaterial) -> (x: Data, y: Data)? {
        let raw: Data
        switch key.kind {
        case .secureEnclave:
            guard let k = try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: key.blob) else { return nil }
            raw = k.publicKey.rawRepresentation
        case .software:
            guard let k = try? P256.Signing.PrivateKey(rawRepresentation: key.blob) else { return nil }
            raw = k.publicKey.rawRepresentation
        }
        guard raw.count == 64 else { return nil }
        return (raw.prefix(32), raw.suffix(32))
    }

    func sign(_ key: DeviceKeyMaterial, _ message: Data) -> Data? {
        let signature: P256.Signing.ECDSASignature?
        switch key.kind {
        case .secureEnclave:
            signature = (try? SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: key.blob))
                .flatMap { try? $0.signature(for: message) }
        case .software:
            signature = (try? P256.Signing.PrivateKey(rawRepresentation: key.blob))
                .flatMap { try? $0.signature(for: message) }
        }
        // `rawRepresentation` IS r ‖ s. The classic silent failure is handing a JWS the DER form instead.
        guard let raw = signature?.rawRepresentation, raw.count == 64 else { return nil }
        return raw
    }
}

/// Software keys only — what the test suites and the live run use (no enclave entitlement on a Mac CLI).
struct SoftwareDeviceKeyProvider: SendoraDeviceKeyProvider {
    func create() -> DeviceKeyMaterial? {
        DeviceKeyMaterial(kind: .software, blob: P256.Signing.PrivateKey(compactRepresentable: false).rawRepresentation)
    }
    func publicCoordinates(_ key: DeviceKeyMaterial) -> (x: Data, y: Data)? {
        guard key.kind == .software else { return nil }
        return SystemDeviceKeyProvider().publicCoordinates(key)
    }
    func sign(_ key: DeviceKeyMaterial, _ message: Data) -> Data? {
        guard key.kind == .software else { return nil }
        return SystemDeviceKeyProvider().sign(key, message)
    }
}
