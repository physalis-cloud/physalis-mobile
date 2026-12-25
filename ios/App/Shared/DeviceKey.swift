import CryptoKit
import Foundation
import Security

/// Clé de l'APPAREIL (P-256, Secure Enclave), liée au jeton d'app par
/// `/api/plugin/bind`. Les routes des passkeys exigent une preuve signée par
/// elle à chaque appel : un jeton volé seul ne signe rien.
///
/// La clé privée ne peut pas sortir de la puce. Elle est rangée dans le groupe
/// de trousseau partagé : l'app la crée et la lie, l'extension s'en sert.
/// Contrat côté serveur : physalis-vault, lib/passkeys/binding.ts.
enum DeviceKey {
    private static let tag = Data("cloud.physalis.app.device-key".utf8)
    private static let boundKey = "PhysalisBoundTokenIssuedAt"

    enum KeyError: Error {
        /// Pas de clé sur l'appareil : jeton jamais lié.
        case missing
        case failed
    }

    /// En-tête `X-Physalis-Proof` : `<charge>.<signature>`, sur les octets
    /// EXACTS du corps envoyé.
    static func proof(method: String, path: String, body: Data) throws -> String {
        guard let key = load() else { throw KeyError.missing }
        let payload = try JSONSerialization.data(withJSONObject: [
            "htm": method,
            "htu": path,
            "iat": Int(Date().timeIntervalSince1970),
            "jti": UUID().uuidString,
            "bh": Data(SHA256.hash(data: body)).base64url,
        ] as [String: Any]).base64url
        guard let der = SecKeyCreateSignature(
            key, .ecdsaSignatureMessageX962SHA256, Data(payload.utf8) as CFData, nil
        ) as Data? else { throw KeyError.failed }
        // Le serveur attend r‖s (format WebCrypto), la puce rend du DER.
        let signature = try P256.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        return "\(payload).\(signature.base64url)"
    }

    /// Clé publique au format JWK, en créant la paire au besoin.
    static func publicJWK() throws -> [String: String] {
        guard let key = try load() ?? create(),
              let publicKey = SecKeyCopyPublicKey(key),
              let raw = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
              raw.count == 65 // 0x04 ‖ x ‖ y
        else { throw KeyError.failed }
        let bytes = [UInt8](raw)
        return [
            "kty": "EC",
            "crv": "P-256",
            "x": Data(bytes[1..<33]).base64url,
            "y": Data(bytes[33..<65]).base64url,
        ]
    }

    static func clear() {
        SecItemDelete(baseQuery() as CFDictionary)
        UserDefaults.standard.removeObject(forKey: boundKey)
    }

    // MARK: - Jeton lié (app seulement)

    /// Date d'émission du jeton que le serveur a lié à cette clé.
    static var boundTokenIssuedAt: Int? {
        get { UserDefaults.standard.object(forKey: boundKey) as? Int }
        set { UserDefaults.standard.set(newValue, forKey: boundKey) }
    }

    // MARK: - Trousseau

    private static func load() -> SecKey? {
        var query = baseQuery()
        query[kSecReturnRef as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let found = result else {
            return nil
        }
        return (found as! SecKey)
    }

    private static func create() throws -> SecKey? {
        guard let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil
        ) else { throw KeyError.failed }
        var attributes: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag,
            kSecAttrAccessControl as String: access,
        ]
        if let group = PhysalisConfig.keychainAccessGroup {
            attributes[kSecAttrAccessGroup as String] = group
        }
        return SecKeyCreateRandomKey([
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: attributes,
        ] as [String: Any] as CFDictionary, nil)
    }

    private static func baseQuery() -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrApplicationTag as String: tag,
        ]
        if let group = PhysalisConfig.keychainAccessGroup {
            query[kSecAttrAccessGroup as String] = group
        }
        return query
    }
}
