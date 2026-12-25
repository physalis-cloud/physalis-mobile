import Foundation

/// Passkeys des sites (`/api/plugin/passkeys/*`). La clé privée d'une passkey
/// ne quitte pas le serveur : c'est lui qui signe.
///
/// iOS vérifie que le site ou l'app a droit au `rpId` et ne nous donne que
/// l'empreinte de la demande (`clientDataHash`). Le serveur ne l'accepte que
/// d'un jeton iOS lié à la Secure Enclave : chaque appel porte une preuve
/// (DeviceKey).
extension PhysalisAPI {
    /// ES256, le seul algorithme produit par Physalis.
    static let passkeyAlgorithm = -7

    struct Passkey {
        let credentialId: Data
        let rpId: String
        let userHandle: Data
        let userName: String
        let entryName: String
    }

    struct Assertion {
        let userHandle: Data
        let authenticatorData: Data
        let signature: Data
    }

    struct Registration {
        let credentialId: Data
        let attestationObject: Data
    }

    /// Lie le jeton fraîchement émis à la clé de l'appareil (le serveur ne
    /// l'accepte que dans les 2 minutes, une seule fois).
    static func bind(token: String) async throws {
        let body = try JSONSerialization.data(withJSONObject: ["jwk": try DeviceKey.publicJWK()])
        _ = try await post("api/plugin/bind", body: body, proof: nil, token: token)
    }

    static func passkeys(token: String) async throws -> [Passkey] {
        let json = try await proven("inventory", [:], token: token)
        return (json["passkeys"] as? [[String: Any]] ?? []).compactMap { entry in
            guard let credentialId = data(entry, "credentialId"),
                  let userHandle = data(entry, "userHandle"),
                  let rpId = entry["rpId"] as? String else { return nil }
            let entryName = entry["entryName"] as? String ?? rpId
            let userName = entry["userName"] as? String ?? ""
            return Passkey(
                credentialId: credentialId,
                rpId: rpId,
                userHandle: userHandle,
                userName: userName.isEmpty ? entryName : userName,
                entryName: entryName
            )
        }
    }

    /// `userVerified` vaut toujours vrai ici : le jeton n'a pu être lu
    /// qu'après Face ID (SessionStore.readToken).
    static func assertPasskey(
        credentialId: Data, rpId: String, clientDataHash: Data, token: String
    ) async throws -> Assertion {
        let json = try await proven("assert", [
            "credentialId": credentialId.base64url,
            "rpId": rpId,
            "clientDataHash": clientDataHash.base64url,
            "userVerified": true,
        ], token: token)
        guard let userHandle = data(json, "userHandle"),
              let authenticatorData = data(json, "authenticatorData"),
              let signature = data(json, "signature") else { throw APIError.invalidResponse }
        return Assertion(userHandle: userHandle, authenticatorData: authenticatorData, signature: signature)
    }

    /// `entryId` nil : le serveur crée une entrée au nom du site.
    static func createPasskey(
        rpId: String, userName: String, userHandle: Data, clientDataHash: Data,
        excluded: [Data], entryId: String?, token: String
    ) async throws -> Registration {
        var body: [String: Any] = [
            "rpId": rpId,
            "user": ["id": userHandle.base64url, "name": userName],
            "algorithms": [passkeyAlgorithm],
            "clientDataHash": clientDataHash.base64url,
            "excludeCredentials": excluded.prefix(64).map(\.base64url),
            "userVerified": true,
        ]
        if let entryId = entryId { body["entryId"] = entryId }
        let json = try await proven("create", body, token: token)
        guard let credentialId = data(json, "credentialId"),
              let attestationObject = data(json, "attestationObject") else { throw APIError.invalidResponse }
        return Registration(credentialId: credentialId, attestationObject: attestationObject)
    }

    private static func proven(_ route: String, _ json: [String: Any], token: String) async throws -> [String: Any] {
        let path = "api/plugin/passkeys/\(route)"
        let body = try JSONSerialization.data(withJSONObject: json)
        let proof: String
        do {
            proof = try DeviceKey.proof(method: "POST", path: "/" + path, body: body)
        } catch DeviceKey.KeyError.missing {
            throw APIError.refused("not_bound")
        }
        return try await post(path, body: body, proof: proof, token: token)
    }

    private static func post(_ path: String, body: Data, proof: String?, token: String) async throws -> [String: Any] {
        var request = URLRequest(url: PhysalisConfig.baseURL.appendingPathComponent(path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        if let proof = proof { request.setValue(proof, forHTTPHeaderField: "X-Physalis-Proof") }
        request.httpBody = body
        return try await send(request, token: token)
    }

    private static func data(_ json: [String: Any], _ key: String) -> Data? {
        (json[key] as? String).flatMap { Data(base64url: $0) }
    }
}
