import CryptoKit
import Foundation
import Shared

/// Ed25519 per il protocollo E2E v2 (Ed25519Primitives in
/// shared/src/nonAndroidMain/.../security/v2/PortablePrimitiveV2.kt).
///
/// Serve solo a firmare e verificare le prekey dei dispositivi. CryptoKit
/// firma con un nonce casuale: la firma e' valida ma non coincide byte per
/// byte con quella dei vettori (Tink e Python sono deterministici), e i test
/// ne tengono conto. Verificata da iosAppTests/CryptoV2VectorsTests.swift.
final class CentralEd25519: Ed25519Primitives {

    func publicKey(seed: KotlinByteArray) throws -> KotlinByteArray {
        try Curve25519.Signing.PrivateKey(rawRepresentation: seed.data).publicKey.rawRepresentation.kotlin
    }

    func sign(seed: KotlinByteArray, message: KotlinByteArray) throws -> KotlinByteArray {
        try Curve25519.Signing.PrivateKey(rawRepresentation: seed.data).signature(for: message.data).kotlin
    }

    func verify(publicKey: KotlinByteArray, message: KotlinByteArray, signature: KotlinByteArray) -> Bool {
        guard let chiave = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey.data) else { return false }
        return chiave.isValidSignature(signature.data, for: message.data)
    }
}
