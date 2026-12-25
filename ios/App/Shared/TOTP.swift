import CryptoKit
import Foundation

/// Codes à usage unique (TOTP, RFC 6238) des sites : jumeau de
/// physalis-vault/lib/totp-code.ts et de physalis-extension/src/lib/totp.ts.
/// Même calcul, à garder aligné.
struct TOTP {
    enum Algorithm: String {
        case sha1 = "SHA1"
        case sha256 = "SHA256"
        case sha512 = "SHA512"
    }

    let key: Data
    let algorithm: Algorithm
    let digits: Int
    let period: Int

    /// nil plutôt qu'un code faux : secret illisible ou réglage inconnu. Mêmes
    /// bornes que lib/otpauth-parse.ts.
    init?(secret: String, algorithm: String? = nil, digits: Int? = nil, period: Int? = nil) {
        guard let key = Self.base32Decode(secret), !key.isEmpty,
              let algorithm = Algorithm(rawValue: algorithm ?? "SHA1")
        else { return nil }
        let digits = digits ?? 6
        let period = period ?? 30
        guard (6...8).contains(digits), (10...300).contains(period) else { return nil }
        self.key = key
        self.algorithm = algorithm
        self.digits = digits
        self.period = period
    }

    func code(at date: Date = Date()) -> String {
        let counter = UInt64(date.timeIntervalSince1970) / UInt64(period)
        let message = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
        let symmetricKey = SymmetricKey(data: key)
        let mac: [UInt8]
        switch algorithm {
        case .sha1: mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: symmetricKey))
        case .sha256: mac = Array(HMAC<SHA256>.authenticationCode(for: message, using: symmetricKey))
        case .sha512: mac = Array(HMAC<SHA512>.authenticationCode(for: message, using: symmetricKey))
        }
        // Troncature dynamique (RFC 4226 §5.3).
        let offset = Int(mac[mac.count - 1] & 0x0f)
        let value = (UInt64(mac[offset] & 0x7f) << 24)
            | (UInt64(mac[offset + 1]) << 16)
            | (UInt64(mac[offset + 2]) << 8)
            | UInt64(mac[offset + 3])
        let modulo = (0..<digits).reduce(UInt64(1)) { result, _ in result * 10 }
        let code = String(value % modulo)
        return String(repeating: "0", count: digits - code.count) + code
    }

    func secondsRemaining(at date: Date = Date()) -> Int {
        period - Int(date.timeIntervalSince1970) % period
    }

    private static func base32Decode(_ text: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var out = Data()
        var bits = 0
        var value = 0
        for character in text.uppercased() where !" -=".contains(character) {
            guard let index = alphabet.firstIndex(of: character) else { return nil }
            value = ((value << 5) | index) & 0xffff
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8((value >> bits) & 0xff))
            }
        }
        return out
    }
}
