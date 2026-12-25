import Foundation

/// Lien de configuration d'une 2FA : otpauth://totp/Site:compte?secret=…
/// Mêmes règles que physalis-vault/lib/otpauth-parse.ts ; le vault refait
/// l'analyse et a le dernier mot.
struct OtpauthLink {
    /// Adresse complète, SECRET compris : ni affichée, ni journalisée.
    let uri: String
    let issuer: String
    let account: String
    let totp: TOTP

    /// nil si le lien n'est pas une 2FA que Physalis sait reproduire (hotp,
    /// secret absent, réglage inconnu).
    init?(url: URL) {
        guard let parts = URLComponents(url: url, resolvingAgainstBaseURL: false),
              parts.scheme?.lowercased() == "otpauth",
              parts.host?.lowercased() == "totp"
        else { return nil }

        // Paramètre absent ou vide = réglage par défaut ; illisible = refus.
        func value(_ name: String) -> String? {
            let raw = parts.queryItems?.first { $0.name == name }?.value?.trimmingCharacters(in: .whitespaces)
            return (raw?.isEmpty ?? true) ? nil : raw
        }
        guard let secret = value("secret") else { return nil }
        let digits = value("digits").map { Int($0) ?? -1 }
        let period = value("period").map { Int($0) ?? -1 }
        let algorithm = value("algorithm")?.uppercased().replacingOccurrences(of: "-", with: "")
        guard let totp = TOTP(secret: secret, algorithm: algorithm, digits: digits, period: period) else {
            return nil
        }

        let label = String(parts.path.drop { $0 == "/" })
        let pieces = label.split(separator: ":", maxSplits: 1).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        self.uri = url.absoluteString
        self.totp = totp
        self.account = pieces.last ?? ""
        self.issuer = value("issuer") ?? (pieces.count > 1 ? pieces[0] : "")
    }

    /// 2FA du compte Physalis lui-même (`APP_NAME`, physalis-vault/lib/totp.ts).
    /// La ranger dans Physalis enfermerait la personne dehors.
    var isPhysalisAccount: Bool {
        issuer.lowercased() == "physalis"
    }
}
