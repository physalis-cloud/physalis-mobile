import UIKit

/// « À quelle entrée ajouter ce code ? » — ouvert par un lien otpauth:// quand
/// Physalis est choisi dans Réglages → Général → Remplissage auto et mots de
/// passe → Configurer les codes dans.
///
/// 1. Lit le jeton d'app (Face ID) et liste les entrées du coffre PERSONNEL
///    (`/api/plugin/items`, sans secret), celles du site d'abord.
/// 2. Ajoute la 2FA à l'entrée choisie (`/api/plugin/totp`), en demandant avant
///    d'en remplacer une.
/// 3. Affiche le code courant : le site le réclame pour finir l'activation.
///
/// Tout est natif : le secret ne passe jamais par la page web.
final class CodeSetupViewController: UIViewController,
    UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate {

    private let link: OtpauthLink?
    private var token: String?
    private var items: [PhysalisAPI.Item] = []
    private var visibleItems: [PhysalisAPI.Item] = []
    private var started = false
    private var saving = false
    private var timer: Timer?

    private let headerLabel = UILabel()
    private let searchBar = UISearchBar()
    private let statusLabel = UILabel()
    private let codeLabel = UILabel()
    private let actionButton = UIButton(type: .system)
    private let spinner = UIActivityIndicatorView(style: .medium)
    private let tableView = UITableView(frame: .zero, style: .insetGrouped)

    init(link: OtpauthLink?) {
        self.link = link
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    deinit { timer?.invalidate() }

    // MARK: - Déroulé

    override func viewDidLoad() {
        super.viewDidLoad()
        buildInterface()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        guard !started else { return }
        started = true
        guard let link = link else {
            setStatus(Text.unreadable, loading: false)
            return
        }
        guard !link.isPhysalisAccount else {
            setStatus(Text.ownAccount, loading: false)
            return
        }
        unlock()
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        if isBeingDismissed || navigationController?.isBeingDismissed == true {
            timer?.invalidate()
        }
    }

    @objc private func unlock() {
        actionButton.isHidden = true
        setStatus(nil, loading: true)
        Task {
            // Hors du fil principal : la lecture attend Face ID.
            let read = await Task.detached(priority: .userInitiated) {
                SessionStore.readToken(reason: Text.unlockReason)
            }.value
            switch read {
            case .token(let token):
                self.token = token
                await loadItems(token: token)
            case .missing:
                setStatus(Text.notConnected, loading: false)
            case .canceled:
                offerRetry(Text.canceled)
            case .failed(let status):
                offerRetry(Text.keychainError(status))
            }
        }
    }

    private func loadItems(token: String) async {
        do {
            let personal = try await PhysalisAPI.items(token: token).filter(\.isPersonal)
            // Entrées qui ressemblent au site d'abord ; ordre du vault (nom) sinon.
            items = personal.filter(looksLikeSite) + personal.filter { !looksLikeSite($0) }
            visibleItems = items
            searchBar.text = nil
            setStatus(items.isEmpty ? Text.noEntry : nil, loading: false)
            searchBar.isHidden = items.isEmpty
            tableView.isHidden = items.isEmpty
            tableView.reloadData()
        } catch {
            offerRetry(Text.describe(error))
        }
    }

    private func looksLikeSite(_ item: PhysalisAPI.Item) -> Bool {
        let site = Self.compact(link?.issuer ?? "")
        guard site.count >= 2 else { return false }
        return Self.compact(item.domain).contains(site) || Self.compact(item.title).contains(site)
    }

    private static func compact(_ text: String) -> String {
        String(text.lowercased().filter { $0.isLetter || $0.isNumber })
    }

    private func confirm(_ item: PhysalisAPI.Item) {
        let alert = UIAlertController(
            title: item.hasTotp ? Text.replaceTitle : Text.addTitle,
            message: item.hasTotp ? Text.replaceMessage(item.title) : Text.addMessage(item.title),
            preferredStyle: .alert
        )
        alert.addAction(UIAlertAction(title: Text.cancel, style: .cancel))
        alert.addAction(UIAlertAction(
            title: item.hasTotp ? Text.replace : Text.add,
            style: item.hasTotp ? .destructive : .default
        ) { [weak self] _ in
            self?.save(to: item, replace: item.hasTotp)
        })
        present(alert, animated: true)
    }

    private func save(to item: PhysalisAPI.Item, replace: Bool) {
        guard let link = link, let token = token, !saving else { return }
        saving = true
        setStatus(nil, loading: true)
        Task {
            defer { saving = false }
            do {
                switch try await PhysalisAPI.addTotp(otpauth: link.uri, to: item.id, replace: replace, token: token) {
                case .saved:
                    showCode(link.totp, entry: item.title)
                    // Le code devient proposable au-dessus du clavier.
                    Task.detached(priority: .utility) { await CredentialIdentities.sync(token: token) }
                case .alreadyExists:
                    // 2FA ajoutée ailleurs depuis le chargement de la liste.
                    await loadItems(token: token)
                    setStatus(Text.exists, loading: false)
                }
            } catch {
                // La liste reste affichée : toucher la ligne relance.
                setStatus(Text.describe(error), loading: false)
            }
        }
    }

    // MARK: - Code courant

    private func showCode(_ totp: TOTP, entry: String) {
        searchBar.isHidden = true
        searchBar.resignFirstResponder()
        tableView.isHidden = true
        navigationItem.leftBarButtonItem = nil
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .done, target: self, action: #selector(close)
        )
        codeLabel.isHidden = false
        actionButton.setTitle(Text.copy, for: .normal)
        actionButton.removeTarget(self, action: nil, for: .touchUpInside)
        actionButton.addTarget(self, action: #selector(copyCode), for: .touchUpInside)
        actionButton.isHidden = false

        let refresh = { [weak self] in
            guard let self = self else { return }
            let code = totp.code()
            // Nouveau code : celui qui a été copié n'est plus le bon.
            if self.codeLabel.text != code { self.actionButton.setTitle(Text.copy, for: .normal) }
            self.codeLabel.text = code
            self.setStatus(Text.saved(entry, seconds: totp.secondsRemaining()), loading: false)
        }
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { _ in refresh() }
    }

    @objc private func copyCode() {
        guard let totp = link?.totp else { return }
        // Reste sur cet iPhone et s'efface vite.
        UIPasteboard.general.setItems(
            [["public.utf8-plain-text": totp.code()]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(60)]
        )
        actionButton.setTitle(Text.copied, for: .normal)
    }

    @objc private func close() {
        dismiss(animated: true)
    }

    // MARK: - Liste

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        visibleItems.count
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell")
            ?? UITableViewCell(style: .subtitle, reuseIdentifier: "cell")
        let item = visibleItems[indexPath.row]
        cell.textLabel?.text = item.title
        cell.detailTextLabel?.text = item.hasTotp ? "\(item.subtitle) · \(Text.hasCode)" : item.subtitle
        cell.detailTextLabel?.textColor = .secondaryLabel
        cell.imageView?.image = UIImage(systemName: item.hasTotp ? "lock.shield.fill" : "key.fill")
        cell.imageView?.tintColor = .systemOrange
        return cell
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        confirm(visibleItems[indexPath.row])
    }

    func searchBar(_ searchBar: UISearchBar, textDidChange searchText: String) {
        let query = searchText.trimmingCharacters(in: .whitespaces).lowercased()
        visibleItems = query.isEmpty ? items : items.filter {
            $0.title.lowercased().contains(query)
                || $0.subtitle.lowercased().contains(query)
                || $0.domain.lowercased().contains(query)
        }
        setStatus(visibleItems.isEmpty ? Text.noResult : nil, loading: false)
        tableView.reloadData()
    }

    func searchBarSearchButtonClicked(_ searchBar: UISearchBar) {
        searchBar.resignFirstResponder()
    }

    // MARK: - Interface

    private func setStatus(_ text: String?, loading: Bool) {
        statusLabel.text = text
        statusLabel.isHidden = (text == nil)
        if loading { spinner.startAnimating() } else { spinner.stopAnimating() }
    }

    private func offerRetry(_ text: String) {
        setStatus(text, loading: false)
        actionButton.isHidden = false
    }

    private func buildInterface() {
        view.backgroundColor = .systemGroupedBackground
        title = Text.title
        navigationItem.leftBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .cancel, target: self, action: #selector(close)
        )

        headerLabel.text = [link?.issuer, link?.account]
            .compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
        headerLabel.font = .preferredFont(forTextStyle: .headline)
        headerLabel.textAlignment = .center
        headerLabel.numberOfLines = 0

        searchBar.placeholder = Text.search
        searchBar.searchBarStyle = .minimal
        searchBar.autocapitalizationType = .none
        searchBar.autocorrectionType = .no
        searchBar.delegate = self
        searchBar.isHidden = true

        codeLabel.font = .monospacedDigitSystemFont(ofSize: 44, weight: .semibold)
        codeLabel.textAlignment = .center
        codeLabel.isHidden = true

        statusLabel.numberOfLines = 0
        statusLabel.textAlignment = .center
        statusLabel.font = .preferredFont(forTextStyle: .callout)
        statusLabel.textColor = .secondaryLabel
        statusLabel.isHidden = true

        spinner.hidesWhenStopped = true

        actionButton.setTitle(Text.retry, for: .normal)
        actionButton.titleLabel?.font = .preferredFont(forTextStyle: .headline)
        actionButton.addTarget(self, action: #selector(unlock), for: .touchUpInside)
        actionButton.isHidden = true

        tableView.dataSource = self
        tableView.delegate = self
        tableView.keyboardDismissMode = .onDrag
        tableView.isHidden = true

        let stack = UIStackView(arrangedSubviews: [
            headerLabel, codeLabel, statusLabel, spinner, actionButton, searchBar, tableView,
        ])
        stack.axis = .vertical
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)

        let guide = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: guide.topAnchor, constant: 16),
            stack.leadingAnchor.constraint(equalTo: guide.leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: guide.trailingAnchor, constant: -16),
            // Sans la liste, le contenu reste en haut au lieu de s'étirer.
            stack.bottomAnchor.constraint(lessThanOrEqualTo: guide.bottomAnchor),
            {
                let fill = tableView.heightAnchor.constraint(equalTo: guide.heightAnchor)
                fill.priority = .defaultLow
                return fill
            }(),
        ])
    }
}

/// Textes de l'écran : français par défaut, anglais et espagnol.
private enum Text {
    private static func pick(_ fr: String, _ en: String, _ es: String) -> String {
        switch String((Locale.preferredLanguages.first ?? "fr").prefix(2)) {
        case "en": return en
        case "es": return es
        default: return fr
        }
    }

    static var title: String { pick("Ajouter un code", "Add a code", "Añadir un código") }
    static var search: String { pick("Rechercher une entrée", "Search entries", "Buscar una entrada") }
    static var noResult: String { pick("Aucun résultat.", "No results.", "Sin resultados.") }
    static var hasCode: String { pick("a déjà un code", "already has a code", "ya tiene un código") }
    static var cancel: String { pick("Annuler", "Cancel", "Cancelar") }
    static var retry: String { pick("Réessayer", "Try again", "Reintentar") }
    static var add: String { pick("Ajouter", "Add", "Añadir") }
    static var replace: String { pick("Remplacer", "Replace", "Reemplazar") }
    static var copy: String { pick("Copier le code", "Copy code", "Copiar el código") }
    static var copied: String { pick("Code copié", "Code copied", "Código copiado") }
    static var addTitle: String { pick("Ajouter le code ?", "Add the code?", "¿Añadir el código?") }
    static var replaceTitle: String { pick("Remplacer le code ?", "Replace the code?", "¿Reemplazar el código?") }

    static func addMessage(_ entry: String) -> String {
        pick("Physalis générera les codes de validation de « \(entry) ».",
             "Physalis will generate the verification codes for “\(entry)”.",
             "Physalis generará los códigos de verificación de «\(entry)».")
    }

    static func replaceMessage(_ entry: String) -> String {
        pick("« \(entry) » a déjà un code. L'ancien sera perdu.",
             "“\(entry)” already has a code. The old one will be lost.",
             "«\(entry)» ya tiene un código. El anterior se perderá.")
    }

    static func saved(_ entry: String, seconds: Int) -> String {
        pick("Ajouté à « \(entry) ». Saisissez ce code sur le site pour terminer. Nouveau code dans \(seconds) s.",
             "Added to “\(entry)”. Enter this code on the site to finish. New code in \(seconds) s.",
             "Añadido a «\(entry)». Introduzca este código en el sitio para terminar. Nuevo código en \(seconds) s.")
    }

    static var exists: String {
        pick("Cette entrée a déjà un code.", "This entry already has a code.", "Esta entrada ya tiene un código.")
    }

    static var noEntry: String {
        pick("Aucune entrée avec une adresse de site dans votre coffre personnel. Créez-la dans Physalis, puis rouvrez le lien ou le QR code.",
             "No entry with a site address in your personal vault. Create it in Physalis, then open the link or QR code again.",
             "Ninguna entrada con dirección de sitio en su bóveda personal. Créela en Physalis y vuelva a abrir el enlace o el código QR.")
    }

    static var unreadable: String {
        pick("Ce lien ne contient pas de code que Physalis sait générer.",
             "This link does not contain a code Physalis can generate.",
             "Este enlace no contiene un código que Physalis pueda generar.")
    }

    static var ownAccount: String {
        pick("Ce code protège votre compte Physalis. Rangé dans Physalis, il serait inaccessible au moment de vous connecter : utilisez une autre app de codes.",
             "This code protects your Physalis account. Stored in Physalis, it would be out of reach when you sign in: use another authenticator app.",
             "Este código protege su cuenta de Physalis. Guardado en Physalis, sería inaccesible al iniciar sesión: use otra app de códigos.")
    }

    static var unlockReason: String {
        pick("Ajouter un code à votre coffre Physalis", "Add a code to your Physalis vault", "Añadir un código a su bóveda de Physalis")
    }

    static var notConnected: String {
        pick("Connectez-vous à Physalis, puis rouvrez le lien ou le QR code.",
             "Sign in to Physalis, then open the link or QR code again.",
             "Inicie sesión en Physalis y vuelva a abrir el enlace o el código QR.")
    }

    static var canceled: String {
        pick("Déverrouillage annulé ou refusé.", "Unlock canceled or refused.", "Desbloqueo cancelado o rechazado.")
    }

    static func keychainError(_ status: OSStatus) -> String {
        pick("Lecture du trousseau impossible (code \(status)).",
             "Could not read the keychain (code \(status)).",
             "No se pudo leer el llavero (código \(status)).")
    }

    static func describe(_ error: Error) -> String {
        switch error {
        case PhysalisAPI.APIError.unauthorized:
            return pick("Session expirée : reconnectez-vous à Physalis, puis rouvrez le lien ou le QR code.",
                        "Session expired: sign in to Physalis again, then reopen the link or QR code.",
                        "Sesión caducada: vuelva a iniciar sesión en Physalis y abra de nuevo el enlace o el código QR.")
        case PhysalisAPI.APIError.http(let code):
            return pick("Erreur du serveur (\(code)).", "Server error (\(code)).", "Error del servidor (\(code)).")
        default:
            return pick("Physalis est injoignable. Vérifiez la connexion.",
                        "Physalis is unreachable. Check your connection.",
                        "Physalis no está disponible. Compruebe la conexión.")
        }
    }
}
