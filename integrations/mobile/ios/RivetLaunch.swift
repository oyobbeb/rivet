import CryptoKit
import Foundation

public enum RivetLaunch {
    public enum InputError: Error { case invalidScope, invalidNonce }

    /// Use locally configured identifiers and a fresh server nonce. The signing
    /// closure may call SecureEnclave.P256.Signing.PrivateKey.signature(for:).
    public static func sign(
        audience: String, tenant: String, device: String, nonce: Data,
        using signer: (Data) throws -> P256.Signing.ECDSASignature
    ) throws -> Data {
        guard nonce.count == 32 else { throw InputError.invalidNonce }
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
        var message = Data("Rivet/device/v1\0".utf8)
        for field in [audience, tenant, device] {
            guard (1...64).contains(field.utf8.count),
                  field.unicodeScalars.allSatisfy(allowed.contains) else {
                throw InputError.invalidScope
            }
            message.append(contentsOf: field.utf8)
            message.append(0)
        }
        message.append(contentsOf: "launch\0".utf8)
        message.append(nonce)
        return try signer(message).derRepresentation
    }
}
