import UIKit
import Capacitor

class SceneDelegate: UIResponder, UIWindowSceneDelegate {

    var window: UIWindow?
    private var privacyLock: PrivacyLock?
    /// Lien otpauth:// reçu, en attente du déverrouillage.
    private var pendingCodeLink: URL?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }

        let window = UIWindow(windowScene: windowScene)
        // Contrôleur Physalis : enregistre le plugin local PhysalisAuth.
        window.rootViewController = PhysalisBridgeViewController()
        window.makeKeyAndVisible()
        self.window = window

        let lock = PrivacyLock(window: window)
        lock.lockAtLaunch()
        lock.onUnlocked = { [weak self] in self?.presentPendingCodeLink() }
        privacyLock = lock

        // Lancée par un lien otpauth:// : il porte le SECRET de la 2FA et ne
        // doit pas atteindre Capacitor, qui le remettrait à la page.
        if takeCodeLink(from: connectionOptions.urlContexts) { return }
        SceneDelegateProxy.shared.scene(scene, willConnectTo: session, options: connectionOptions)
    }

    func sceneDidBecomeActive(_ scene: UIScene) {
        privacyLock?.sceneDidBecomeActive()
    }

    func sceneWillResignActive(_ scene: UIScene) {
        privacyLock?.sceneWillResignActive()
    }

    func sceneDidEnterBackground(_ scene: UIScene) {
        privacyLock?.sceneDidEnterBackground()
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        if takeCodeLink(from: URLContexts) {
            // Au premier plan, aucun `sceneDidBecomeActive` ne suivra.
            if scene.activationState == .foregroundActive { privacyLock?.sceneDidBecomeActive() }
            return
        }
        SceneDelegateProxy.shared.scene(scene, openURLContexts: URLContexts)
    }

    // MARK: - Codes 2FA des sites (« Configurer les codes dans » Physalis)

    private func takeCodeLink(from contexts: Set<UIOpenURLContext>) -> Bool {
        guard let url = contexts.map(\.url).first(where: { $0.scheme?.lowercased() == "otpauth" }) else {
            return false
        }
        pendingCodeLink = url
        return true
    }

    private func presentPendingCodeLink() {
        guard let url = pendingCodeLink, let root = window?.rootViewController else { return }
        pendingCodeLink = nil
        let present = {
            let setup = CodeSetupViewController(link: OtpauthLink(url: url))
            root.present(UINavigationController(rootViewController: setup), animated: true)
        }
        // Un nouveau lien remplace l'écran déjà ouvert.
        if root.presentedViewController != nil {
            root.dismiss(animated: false, completion: present)
        } else {
            present()
        }
    }

    func scene(_ scene: UIScene, continue userActivity: NSUserActivity) {
        SceneDelegateProxy.shared.scene(scene, continue: userActivity)
    }
}
