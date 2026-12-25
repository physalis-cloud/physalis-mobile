import AuthenticationServices
import Capacitor
import Foundation

/// Plugin `PhysalisAuth` : reçoit le jeton d'app frappé par la page web.
///
/// Contrat côté web : physalis-vault, lib/native-app.ts. Quatre méthodes :
/// getState, storeSession, signOut, signInWithBrowser. La page émet et révoque
/// le jeton, sous sa session web ; le natif ne fait que le lier à la clé de
/// l'appareil (DeviceKey) et rafraîchir les suggestions du clavier.
@objc(PhysalisAuthPlugin)
public class PhysalisAuthPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "PhysalisAuthPlugin"
    public let jsName = "PhysalisAuth"
    public let pluginMethods: [CAPPluginMethod] = [
        CAPPluginMethod(name: "getState", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "storeSession", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "signOut", returnType: CAPPluginReturnPromise),
        CAPPluginMethod(name: "signInWithBrowser", returnType: CAPPluginReturnPromise),
    ]

    /// Fenêtre de connexion en cours : iOS la ferme si elle n'est pas retenue.
    /// Lue et écrite sur le fil principal seulement.
    private var loginSession: ASWebAuthenticationSession?

    /// Le plugin n'écoute que les pages de physalis.cloud. La WebView n'en
    /// charge pas d'autre (allowNavigation), mais un jeton d'accès au coffre
    /// mérite une seconde garde.
    private func fromTrustedPage(_ call: CAPPluginCall) -> Bool {
        if PhysalisConfig.isTrusted(host: pageURL()?.host) { return true }
        call.reject("Untrusted origin", "UNTRUSTED")
        return false
    }

    /// URL de la page courante. `webView` est un objet UIKit : on le lit sur le
    /// fil principal, sans s'y bloquer si l'appel y arrive déjà.
    private func pageURL() -> URL? {
        var url: URL?
        if Thread.isMainThread {
            url = bridge?.webView?.url
        } else {
            DispatchQueue.main.sync { url = self.bridge?.webView?.url }
        }
        return url
    }

    @objc func getState(_ call: CAPPluginCall) {
        guard fromTrustedPage(call) else { return }
        // Appelé par CHAQUE page connectée de l'espace (NativeAppHandoff du
        // layout du dashboard), et pas seulement quand un jeton est remis — qui
        // n'arrive qu'une fois par 24 h. Retenir l'origine ICI : sinon un
        // utilisateur déjà muni d'un jeton n'est jamais rouvert sur son espace.
        LastOrigin.remember(pageURL())
        let meta = SessionStore.meta()
        call.resolve([
            "platform": "ios",
            "deviceId": SessionStore.deviceId(),
            // nil = « frappe un jeton neuf » (nativeTokenNeedsRenewal).
            "issuedAt": meta.flatMap { needsNewToken($0) ? nil : $0.issuedAt as Any } ?? NSNull(),
            "email": meta.map { $0.email as Any } ?? NSNull(),
            "tenantSlug": meta.map { $0.tenantSlug as Any } ?? NSNull(),
        ])
    }

    /// Jeton jamais lié à la clé de l'appareil (émis avant cette version, ou
    /// réseau coupé à ce moment-là) : il ne donne pas accès aux passkeys et ne
    /// peut plus être lié (2 minutes). On en demande un autre, sans attendre le
    /// renouvellement quotidien — au plus toutes les 10 minutes.
    private func needsNewToken(_ meta: SessionStore.Meta) -> Bool {
        guard #available(iOS 17.0, *), DeviceKey.boundTokenIssuedAt != meta.issuedAt else { return false }
        return Int(Date().timeIntervalSince1970) - meta.issuedAt > 600
    }

    @objc func storeSession(_ call: CAPPluginCall) {
        guard fromTrustedPage(call) else { return }
        guard let token = call.getString("sessionToken"),
              token.hasPrefix("sv_plugin_"),
              let email = call.getString("email"),
              let tenantSlug = call.getString("tenantSlug"),
              let expiresAt = call.getInt("expiresAt"),
              let issuedAt = call.getInt("issuedAt")
        else {
            call.reject("Invalid session", "INVALID")
            return
        }
        do {
            try SessionStore.store(
                token: token,
                meta: .init(email: email, tenantSlug: tenantSlug, issuedAt: issuedAt, expiresAt: expiresAt)
            )
            // La page qui remet le jeton est celle de l'espace où vit la session
            // web : l'app y rouvrira directement (cf. LastOrigin).
            LastOrigin.remember(pageURL())
            call.resolve()
            // Suggestions du clavier : le jeton est en clair ICI, sans Face ID
            // (il arrive de la page) — c'est le moment de rafraîchir la liste.
            // Avant elles, la liaison à la clé de l'appareil : sans elle, pas de
            // passkeys. Un échec n'empêche rien d'autre.
            Task {
                if #available(iOS 17.0, *), (try? await PhysalisAPI.bind(token: token)) != nil {
                    DeviceKey.boundTokenIssuedAt = issuedAt
                }
                await CredentialIdentities.sync(token: token)
            }
        } catch SessionStore.StoreError.passcodeNotSet {
            call.reject("A device passcode is required", "PASSCODE_NOT_SET")
        } catch {
            call.reject("Keychain error", "KEYCHAIN", error)
        }
    }

    @objc func signOut(_ call: CAPPluginCall) {
        // Pas de garde d'origine : effacer ne divulgue rien.
        SessionStore.clear()
        DeviceKey.clear()
        // Déconnexion : le prochain lancement repart du portail partagé.
        LastOrigin.forget()
        // Plus aucune suggestion Physalis au-dessus du clavier.
        CredentialIdentities.clear()
        call.resolve()
    }

    /// Connexion Google / GitHub / Microsoft / SSO. Google refuse les WebView :
    /// le parcours se joue dans la fenêtre de connexion d'iOS, qui rend un code
    /// à usage unique. La page l'échange contre sa session (physalis-vault,
    /// lib/native-login.ts) ; sans le secret PKCE gardé par la page, ce code ne
    /// vaut rien.
    @objc func signInWithBrowser(_ call: CAPPluginCall) {
        guard fromTrustedPage(call) else { return }
        // Même hôte que la page : la fenêtre ne sert pas à ouvrir autre chose.
        guard let raw = call.getString("url"), let url = URL(string: raw),
              url.scheme == "https", let host = url.host, host == pageURL()?.host
        else {
            call.reject("Invalid URL", "INVALID")
            return
        }
        DispatchQueue.main.async { self.openLogin(url, for: call) }
    }

    private func openLogin(_ url: URL, for call: CAPPluginCall) {
        guard loginSession == nil else {
            call.reject("Sign-in already in progress", "BUSY")
            return
        }
        let session = ASWebAuthenticationSession(
            url: url,
            callbackURLScheme: PhysalisConfig.loginCallbackScheme
        ) { [weak self] callbackURL, error in
            DispatchQueue.main.async {
                // Déjà conclu (échec de start() ci-dessous) : une seule réponse.
                guard let self = self, self.loginSession != nil else { return }
                self.loginSession = nil
                call.resolve(Self.loginResult(callbackURL, error))
            }
        }
        session.presentationContextProvider = self
        // Isolée de Safari : une session Physalis ou Google qui y serait ouverte
        // ne doit pas pouvoir servir à obtenir un code, et rien n'y reste après.
        session.prefersEphemeralWebBrowserSession = true
        loginSession = session
        if !session.start(), loginSession != nil {
            loginSession = nil
            call.reject("Cannot open the sign-in window", "UNAVAILABLE")
        }
    }

    /// `{ code }`, ou `{ error }` (« cancelled » : fenêtre fermée).
    private static func loginResult(_ url: URL?, _ error: Error?) -> [String: Any] {
        if let error = error as? ASWebAuthenticationSessionError, error.code == .canceledLogin {
            return ["error": "cancelled"]
        }
        let items = url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems } ?? []
        if let code = items.first(where: { $0.name == "code" })?.value {
            return ["code": code]
        }
        return ["error": items.first(where: { $0.name == "error" })?.value ?? "social_failed"]
    }
}

extension PhysalisAuthPlugin: ASWebAuthenticationPresentationContextProviding {
    public func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        bridge?.webView?.window ?? ASPresentationAnchor()
    }
}
