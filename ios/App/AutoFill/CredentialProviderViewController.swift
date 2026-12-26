import AuthenticationServices
import UIKit

/// Extension de remplissage automatique (plan mots-de-passe-quotidien §5 bis,
/// R4). iOS l'ouvre quand l'utilisateur choisit Physalis au-dessus du clavier,
/// sur un champ de connexion.
///
/// 1. Lit le jeton d'app rangé par l'app dans le trousseau partagé — Face ID
///    est demandé par le trousseau lui-même (`biometryCurrentSet`).
/// 2. Propose les identifiants du domaine demandé (`/api/plugin/match`).
/// 3. Recherche libre dans l'inventaire sans secret (`/api/plugin/items`) ;
///    le mot de passe n'est demandé qu'au choix d'une ligne.
///
/// Même déroulé pour les codes à usage unique (iOS 18) : `mode` décide de ce
/// qui est listé et de ce qui est rendu à iOS.
///
/// Passkeys (iOS 17) : proposées avec les mots de passe quand le site en
/// accepte (`passkeyRequest`), ou créées (`registration`). C'est le serveur qui
/// signe (Shared/PasskeyAPI.swift).
///
/// Pas de débogueur sans Mac : toute erreur est AFFICHÉE dans l'extension,
/// avec son code, pour être lue sur l'iPhone. Aucun mot de passe n'est
/// journalisé ni conservé après la réponse.
class CredentialProviderViewController: ASCredentialProviderViewController,
    UITableViewDataSource, UITableViewDelegate, UISearchBarDelegate {

    private enum Mode {
        case password
        case oneTimeCode
        case passkeyRegistration
    }

    /// Connexion par passkey demandée par le site.
    private struct PasskeyRequest {
        let rpId: String
        let clientDataHash: Data
        /// Passkeys que le site accepte ; vide = toutes celles du site.
        let allowed: [Data]
        /// Suggestion du clavier : passkey déjà choisie.
        let chosen: Data?
    }

    /// Création d'une passkey demandée par le site.
    private struct PasskeyRegistration {
        let rpId: String
        let userName: String
        let userHandle: Data
        let clientDataHash: Data
        let excluded: [Data]
        let supportsES256: Bool
    }

    private enum Section {
        case search, passkeys, logins, newEntry, existingEntries
    }

    private var passkeyRequest: PasskeyRequest?
    private var registration: PasskeyRegistration?
    private var passkeys: [PhysalisAPI.Passkey] = []
    /// Création : entrées du site auxquelles rattacher la passkey.
    private var siteEntries: [PhysalisAPI.Item] = []
    /// Création lancée : un second toucher en ferait une deuxième.
    private var creating = false
    /// Le site a exclu une passkey que Physalis a déjà : plus rien à créer, il
    /// ne reste qu'à fermer (et à le dire au site, cf. `cancelTapped`).
    private var alreadyRegistered = false
    private var mode = Mode.password
    private var domain: String?
    /// Autres domaines transmis par iOS pour la même page, après `domain`.
    private var otherDomains: [String] = []
    /// Au plus autant de domaines cherchés : une ligne d'audit par appel.
    private static let maxDomains = 5
    private var token: String?
    private var matches: [PhysalisAPI.Credential] = []
    private var inventory: [PhysalisAPI.Item]?
    private var searchResults: [PhysalisAPI.Item] = []
    /// Entrée choisie via une suggestion du clavier : remplie dès que `/match`
    /// répond, sans afficher la liste.
    private var pendingRecordId: String?
    private var hasAppeared = false
    private var unlockPending = false
    private let retryButton = UIButton(type: .system)
    private let cancelButton = UIButton(type: .system)

    private let domainLabel = UILabel()
    private let searchBar = UISearchBar()
    private let statusLabel = UILabel()
    private let spinner = UIActivityIndicatorView(style: .medium)
    private let tableView = UITableView(frame: .zero, style: .insetGrouped)

    private var isSearching: Bool {
        !(searchBar.text ?? "").trimmingCharacters(in: .whitespaces).isEmpty
    }

    // MARK: - Points d'entrée iOS

    override func viewDidLoad() {
        super.viewDidLoad()
        buildInterface()
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        openList(for: serviceIdentifiers, mode: .password)
    }

    /// Le site accepte aussi une passkey : listée avec les mots de passe.
    @available(iOS 17.0, *)
    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        passkeyRequest = PasskeyRequest(
            rpId: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowed: requestParameters.allowedCredentials,
            chosen: nil
        )
        openList(for: serviceIdentifiers, mode: .password)
    }

    /// Le site propose de créer une passkey et Physalis a été choisi.
    @available(iOS 17.0, *)
    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            // Dit à l'écran : fermer ici donnerait un bouton qui « ne fait rien ».
            loadViewIfNeeded()
            setStatus(Text.unreadableRegistration, loading: false)
            return
        }
        var excluded: [Data] = []
        if #available(iOS 18.0, *) {
            excluded = (request.excludedCredentials ?? []).map(\.credentialID)
        }
        registration = PasskeyRegistration(
            rpId: identity.relyingPartyIdentifier,
            userName: identity.userName,
            userHandle: identity.userHandle,
            clientDataHash: request.clientDataHash,
            excluded: excluded,
            supportsES256: request.supportedAlgorithms.isEmpty
                || request.supportedAlgorithms.contains { $0.rawValue == PhysalisAPI.passkeyAlgorithm }
        )
        mode = .passkeyRegistration
        loadViewIfNeeded()
        domain = identity.relyingPartyIdentifier
        domainLabel.text = Text.newPasskey(identity.userName, identity.relyingPartyIdentifier)
        // iOS a pu afficher la table avant cet appel, avec les sections de connexion.
        reloadTable()
        requestUnlock()
    }

    /// Champ de code à usage unique : liste des codes du site.
    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        openList(for: serviceIdentifiers, mode: .oneTimeCode)
    }

    private func openList(for serviceIdentifiers: [ASCredentialServiceIdentifier], mode: Mode) {
        self.mode = mode
        loadViewIfNeeded()
        var domains: [String] = []
        for host in serviceIdentifiers.compactMap(Self.host(of:)) where !domains.contains(host) {
            domains.append(host)
        }
        domain = domains.first
        otherDomains = Array(domains.dropFirst().prefix(Self.maxDomains - 1))
        domainLabel.text = domain == nil ? Text.noDomain : domainList
        requestUnlock()
    }

    /// Suggestion du clavier touchée. Le jeton est protégé par la biométrie :
    /// impossible de le lire sans interface, on demande donc à iOS de l'ouvrir
    /// (il rappelle alors `prepareInterfaceToProvideCredential`).
    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        requireInteraction()
    }

    /// iOS 17+ appelle cette variante, pour les mots de passe comme pour les codes.
    @available(iOS 17.0, *)
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        requireInteraction()
    }

    private func requireInteraction() {
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userInteractionRequired.rawValue
        ))
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        openSuggestion(
            recordIdentifier: credentialIdentity.recordIdentifier,
            service: credentialIdentity.serviceIdentifier,
            mode: .password
        )
    }

    @available(iOS 17.0, *)
    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if let request = credentialRequest as? ASPasskeyCredentialRequest,
           let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity {
            passkeyRequest = PasskeyRequest(
                rpId: identity.relyingPartyIdentifier,
                clientDataHash: request.clientDataHash,
                allowed: [identity.credentialID],
                chosen: identity.credentialID
            )
            loadViewIfNeeded()
            domain = identity.relyingPartyIdentifier
            domainLabel.text = domain
            requestUnlock()
            return
        }
        var mode = Mode.password
        if #available(iOS 18.0, *), credentialRequest.type == .oneTimeCode { mode = .oneTimeCode }
        let identity = credentialRequest.credentialIdentity
        openSuggestion(recordIdentifier: identity.recordIdentifier, service: identity.serviceIdentifier, mode: mode)
    }

    private func openSuggestion(recordIdentifier: String?, service: ASCredentialServiceIdentifier, mode: Mode) {
        self.mode = mode
        loadViewIfNeeded()
        if let record = CredentialIdentities.parse(recordIdentifier: recordIdentifier) {
            domain = record.domain
            pendingRecordId = record.id
        } else {
            domain = service.identifier.lowercased()
        }
        domainLabel.text = domain
        requestUnlock()
    }

    // MARK: - Déroulé

    /// Face ID ne peut s'afficher qu'une fois l'écran de l'extension présenté :
    /// demandé plus tôt (suggestions du clavier), la lecture du trousseau
    /// échouait. On attend donc `viewDidAppear`.
    private func requestUnlock() {
        if hasAppeared {
            unlock()
        } else {
            unlockPending = true
        }
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        hasAppeared = true
        if unlockPending {
            unlockPending = false
            unlock()
        }
    }

    @objc private func retryTapped() {
        unlock()
    }

    private func unlock() {
        retryButton.isHidden = true
        setStatus(Text.unlocking, loading: true)
        Task {
            // Lecture du trousseau HORS du fil principal : elle attend Face ID.
            let read = await Task.detached(priority: .userInitiated) {
                SessionStore.readToken(reason: Text.unlockReason)
            }.value
            switch read {
            case .token(let token):
                self.token = token
                // Rafraîchit les suggestions du clavier en tâche de fond.
                Task.detached(priority: .utility) {
                    await CredentialIdentities.sync(token: token)
                }
                if let chosen = passkeyRequest?.chosen {
                    await signIn(with: chosen)
                } else if mode == .passkeyRegistration {
                    await loadSiteEntries()
                } else {
                    await loadMatches()
                }
            case .missing:
                setStatus(Text.notConnected, loading: false)
            case .canceled:
                setStatus(Text.unlockCanceled, loading: false)
                retryButton.isHidden = false
            case .failed(let status):
                setStatus(Text.keychainError(status), loading: false)
                retryButton.isHidden = false
            }
        }
    }

    private func loadMatches() async {
        guard let token = token else { return }
        // Une panne des passkeys ne doit pas priver des mots de passe.
        var passkeyFailure: String?
        if let request = passkeyRequest {
            setStatus(Text.loading, loading: true)
            do {
                passkeys = try await PhysalisAPI.passkeys(token: token).filter {
                    $0.rpId == request.rpId
                        && (request.allowed.isEmpty || request.allowed.contains($0.credentialId))
                }
            } catch {
                passkeyFailure = Text.describe(error)
            }
            reloadTable()
        }
        guard let domain = domain ?? passkeyRequest?.rpId else {
            setStatus(Text.searchHint, loading: false)
            return
        }
        setStatus(Text.loading, loading: true)
        do {
            matches = try await findMatches(in: [domain] + otherDomains, token: token)
            if let wanted = pendingRecordId {
                pendingRecordId = nil
                if let credential = matches.first(where: { $0.id == wanted }) {
                    complete(with: credential)
                    return
                }
                // Suggestion périmée (entrée supprimée ou déplacée) : on
                // retombe sur la liste du site.
            }
            let empty = matches.isEmpty && passkeys.isEmpty
            setStatus(passkeyFailure ?? (empty ? noMatchText(domainList ?? domain) : nil), loading: false)
        } catch {
            setStatus(Text.describe(error), loading: false)
        }
        reloadTable()
    }

    /// Un site peut en couvrir plusieurs (amazon.es et amazon.fr) : tous sont
    /// cherchés, sans doublon. L'échec d'un domaine ne cache pas les autres.
    private func findMatches(in domains: [String], token: String) async throws -> [PhysalisAPI.Credential] {
        var found: [PhysalisAPI.Credential] = []
        var failure: Error?
        for domain in domains {
            do {
                for credential in try await PhysalisAPI.match(domain: domain, token: token)
                where isUsable(credential) && !found.contains(where: { $0.id == credential.id }) {
                    found.append(credential)
                }
            } catch {
                failure = failure ?? error
            }
        }
        if found.isEmpty, let failure = failure { throw failure }
        return found
    }

    private func loadInventoryIfNeeded() async {
        guard inventory == nil, let token = token else { return }
        setStatus(Text.loading, loading: true)
        do {
            let items = try await PhysalisAPI.items(token: token)
            switch mode {
            case .password: inventory = items
            case .oneTimeCode: inventory = items.filter(\.hasTotp)
            // Passkeys : coffre personnel seulement.
            case .passkeyRegistration: inventory = items.filter(\.isPersonal)
            }
            setStatus(nil, loading: false)
        } catch {
            setStatus(Text.describe(error), loading: false)
        }
    }

    private func filterInventory() {
        let query = (searchBar.text ?? "").trimmingCharacters(in: .whitespaces).lowercased()
        searchResults = (inventory ?? []).filter {
            $0.title.lowercased().contains(query)
                || $0.subtitle.lowercased().contains(query)
                || $0.domain.lowercased().contains(query)
        }
        if isSearching && inventory != nil {
            setStatus(searchResults.isEmpty ? Text.noSearchResult : nil, loading: false)
        }
        reloadTable()
    }

    private func choose(_ item: PhysalisAPI.Item) {
        guard let token = token else { return }
        setStatus(Text.loading, loading: true)
        Task {
            do {
                let found = try await PhysalisAPI.match(domain: item.domain, token: token)
                if let credential = found.first(where: { $0.id == item.id && isUsable($0) }) {
                    complete(with: credential)
                } else {
                    setStatus(Text.unavailable, loading: false)
                }
            } catch {
                setStatus(Text.describe(error), loading: false)
            }
        }
    }

    // MARK: - Passkeys

    private func signIn(with credentialId: Data) async {
        guard #available(iOS 17.0, *), let token = token, let request = passkeyRequest else { return }
        setStatus(Text.loading, loading: true)
        do {
            let result = try await PhysalisAPI.assertPasskey(
                credentialId: credentialId,
                rpId: request.rpId,
                clientDataHash: request.clientDataHash,
                token: token
            )
            await extensionContext.completeAssertionRequest(using: ASPasskeyAssertionCredential(
                userHandle: result.userHandle,
                relyingParty: request.rpId,
                signature: result.signature,
                clientDataHash: request.clientDataHash,
                authenticatorData: result.authenticatorData,
                credentialID: credentialId
            ))
        } catch PhysalisAPI.APIError.http(404) {
            setStatus(Text.passkeyGone, loading: false)
        } catch {
            setStatus(Text.describe(error), loading: false)
        }
    }

    private func loadSiteEntries() async {
        guard let registration = registration else { return }
        guard registration.supportsES256 else {
            setStatus(Text.unsupportedAlgorithm, loading: false)
            return
        }
        await loadInventoryIfNeeded()
        siteEntries = (inventory ?? []).filter {
            $0.domain == registration.rpId || $0.domain.hasSuffix("." + registration.rpId)
        }
        reloadTable()
    }

    /// `entry` nil : nouvelle entrée au nom du site.
    private func createPasskey(in entry: PhysalisAPI.Item?) {
        guard #available(iOS 17.0, *), let token = token, let registration = registration,
              registration.supportsES256, !creating else { return }
        creating = true
        setStatus(Text.loading, loading: true)
        Task {
            defer { creating = false }
            do {
                let created = try await PhysalisAPI.createPasskey(
                    rpId: registration.rpId,
                    userName: registration.userName,
                    userHandle: registration.userHandle,
                    clientDataHash: registration.clientDataHash,
                    excluded: registration.excluded,
                    entryId: entry?.id,
                    token: token
                )
                await CredentialIdentities.add(PhysalisAPI.Passkey(
                    credentialId: created.credentialId,
                    rpId: registration.rpId,
                    userHandle: registration.userHandle,
                    userName: registration.userName,
                    entryName: entry?.title ?? registration.rpId
                ))
                await extensionContext.completeRegistrationRequest(using: ASPasskeyRegistrationCredential(
                    relyingParty: registration.rpId,
                    clientDataHash: registration.clientDataHash,
                    credentialID: created.credentialId,
                    attestationObject: created.attestationObject
                ))
            } catch PhysalisAPI.APIError.refused("excluded_credential") {
                // Dit ici AVANT de fermer : beaucoup de sites n'affichent rien.
                alreadyRegistered = true
                searchBar.resignFirstResponder()
                searchBar.isHidden = true
                cancelButton.setTitle(Text.close, for: .normal)
                setStatus(Text.passkeyExists, loading: false)
                reloadTable()
            } catch {
                setStatus(Text.describe(error), loading: false)
            }
        }
    }

    private func isUsable(_ credential: PhysalisAPI.Credential) -> Bool {
        mode == .oneTimeCode ? credential.totp != nil : !credential.password.isEmpty
    }

    /// Tous les domaines cherchés, pour l'affichage.
    private var domainList: String? {
        domain.map { ([$0] + otherDomains).joined(separator: ", ") }
    }

    private func noMatchText(_ domain: String) -> String {
        mode == .oneTimeCode ? Text.noCode(domain) : Text.noMatch(domain)
    }

    private func complete(with credential: PhysalisAPI.Credential) {
        if mode == .oneTimeCode {
            // Calculé au dernier moment : un code ne vit que quelques secondes.
            if #available(iOS 18.0, *), let totp = credential.totp {
                extensionContext.completeOneTimeCodeRequest(
                    using: ASOneTimeCodeCredential(code: totp.code()),
                    completionHandler: nil
                )
            }
            return
        }
        let selected = ASPasswordCredential(user: credential.user, password: credential.password)
        extensionContext.completeRequest(withSelectedCredential: selected, completionHandler: nil)
    }

    @objc private func cancelTapped() {
        if alreadyRegistered, #available(iOS 18.0, *) {
            extensionContext.cancelRequest(withError: ASExtensionError(.matchedExcludedCredential))
            return
        }
        extensionContext.cancelRequest(withError: NSError(
            domain: ASExtensionErrorDomain,
            code: ASExtensionError.userCanceled.rawValue
        ))
    }

    // MARK: - Liste

    /// Sections AFFICHÉES. Changées par `reloadTable` seulement : la table garde
    /// leur nombre en mémoire jusqu'à `reloadData`. Calculées à la volée, elles
    /// passaient de deux à zéro au début d'une création de passkey, et l'en-tête
    /// d'une section disparue faisait planter l'extension dès l'ouverture.
    private var sections: [Section] = [.passkeys, .logins]

    private func reloadTable() {
        sections = currentSections
        tableView.reloadData()
    }

    private var currentSections: [Section] {
        if alreadyRegistered { return [] }
        if isSearching { return [.search] }
        if mode == .passkeyRegistration {
            // Rien à toucher tant que le jeton n'est pas lu.
            return token == nil || registration?.supportsES256 != true ? [] : [.newEntry, .existingEntries]
        }
        return [.passkeys, .logins]
    }

    func numberOfSections(in tableView: UITableView) -> Int { sections.count }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int {
        switch sections[section] {
        case .search: return searchResults.count
        case .passkeys: return passkeys.count
        case .logins: return matches.count
        case .newEntry: return 1
        case .existingEntries: return siteEntries.count
        }
    }

    func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        switch sections[section] {
        case .search: return searchResults.isEmpty ? nil : Text.searchSection
        case .passkeys: return passkeys.isEmpty ? nil : Text.passkeySection
        case .logins: return matches.isEmpty ? nil : Text.matchSection
        case .newEntry: return nil
        case .existingEntries: return siteEntries.isEmpty ? nil : Text.existingSection
        }
    }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "cell")
            ?? UITableViewCell(style: .subtitle, reuseIdentifier: "cell")
        let title: String
        let subtitle: String
        var icon = mode == .oneTimeCode ? "lock.shield.fill" : "key.fill"
        switch sections[indexPath.section] {
        case .search:
            title = searchResults[indexPath.row].title
            subtitle = searchResults[indexPath.row].subtitle
        case .passkeys:
            title = passkeys[indexPath.row].userName
            subtitle = "\(Text.passkey) · \(passkeys[indexPath.row].entryName)"
            icon = "person.badge.key.fill"
        case .logins:
            title = matches[indexPath.row].title
            subtitle = matches[indexPath.row].subtitle
        case .newEntry:
            title = Text.newEntry
            subtitle = registration?.rpId ?? ""
            icon = "plus.circle.fill"
        case .existingEntries:
            title = siteEntries[indexPath.row].title
            subtitle = siteEntries[indexPath.row].subtitle
        }
        cell.textLabel?.text = title
        cell.detailTextLabel?.text = subtitle
        cell.detailTextLabel?.textColor = .secondaryLabel
        cell.imageView?.image = UIImage(systemName: icon)
        cell.imageView?.tintColor = .systemOrange
        return cell
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        switch sections[indexPath.section] {
        case .search where mode == .passkeyRegistration:
            createPasskey(in: searchResults[indexPath.row])
        case .search:
            choose(searchResults[indexPath.row])
        case .passkeys:
            let credentialId = passkeys[indexPath.row].credentialId
            Task { await signIn(with: credentialId) }
        case .logins:
            complete(with: matches[indexPath.row])
        case .newEntry:
            createPasskey(in: nil)
        case .existingEntries:
            createPasskey(in: siteEntries[indexPath.row])
        }
    }

    // MARK: - Recherche

    func searchBar(_ searchBar: UISearchBar, textDidChange searchText: String) {
        guard token != nil else { return }
        if !isSearching {
            setStatus(mode != .passkeyRegistration && matches.isEmpty && passkeys.isEmpty && domain != nil ? noMatchText(domainList ?? "") : nil, loading: false)
            reloadTable()
            return
        }
        Task {
            await loadInventoryIfNeeded()
            filterInventory()
        }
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

    private func buildInterface() {
        view.backgroundColor = .systemGroupedBackground

        let titleLabel = UILabel()
        titleLabel.text = "Physalis"
        titleLabel.font = .preferredFont(forTextStyle: .headline)

        domainLabel.font = .preferredFont(forTextStyle: .subheadline)
        domainLabel.textColor = .secondaryLabel
        domainLabel.numberOfLines = 2

        cancelButton.setTitle(Text.cancel, for: .normal)
        cancelButton.addTarget(self, action: #selector(cancelTapped), for: .touchUpInside)

        let titles = UIStackView(arrangedSubviews: [titleLabel, domainLabel])
        titles.axis = .vertical
        titles.spacing = 2

        let header = UIStackView(arrangedSubviews: [titles, spinner, cancelButton])
        header.alignment = .center
        header.spacing = 12
        spinner.hidesWhenStopped = true

        searchBar.placeholder = Text.searchPlaceholder
        searchBar.searchBarStyle = .minimal
        searchBar.autocapitalizationType = .none
        searchBar.autocorrectionType = .no
        searchBar.delegate = self

        statusLabel.numberOfLines = 0
        statusLabel.textAlignment = .center
        statusLabel.font = .preferredFont(forTextStyle: .callout)
        statusLabel.textColor = .secondaryLabel
        statusLabel.isHidden = true

        retryButton.setTitle(Text.retry, for: .normal)
        retryButton.addTarget(self, action: #selector(retryTapped), for: .touchUpInside)
        retryButton.isHidden = true

        tableView.dataSource = self
        tableView.delegate = self
        tableView.keyboardDismissMode = .onDrag

        let stack = UIStackView(arrangedSubviews: [header, searchBar, statusLabel, retryButton, tableView])
        stack.axis = .vertical
        stack.spacing = 8
        stack.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(stack)

        let guide = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            stack.topAnchor.constraint(equalTo: guide.topAnchor, constant: 12),
            stack.leadingAnchor.constraint(equalTo: guide.leadingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: guide.trailingAnchor, constant: -16),
            stack.bottomAnchor.constraint(equalTo: guide.bottomAnchor),
        ])
    }

    /// Domaine demandé par iOS : hôte d'une URL (Safari) ou domaine associé
    /// (app native).
    private static func host(of identifier: ASCredentialServiceIdentifier) -> String? {
        switch identifier.type {
        case .URL:
            return URL(string: identifier.identifier)?.host?.lowercased()
        case .domain:
            let value = identifier.identifier.lowercased()
            return value.isEmpty ? nil : value
        @unknown default:
            return nil
        }
    }
}

/// Textes de l'extension : français par défaut, anglais et espagnol.
private enum Text {
    private static var lang: String {
        String((Locale.preferredLanguages.first ?? "fr").prefix(2))
    }

    private static func pick(_ fr: String, _ en: String, _ es: String) -> String {
        switch lang {
        case "en": return en
        case "es": return es
        default: return fr
        }
    }

    static var unlockReason: String { pick("Accéder à vos mots de passe Physalis", "Access your Physalis passwords", "Acceder a sus contraseñas de Physalis") }
    static var unlocking: String { pick("Déverrouillage…", "Unlocking…", "Desbloqueando…") }
    static var loading: String { pick("Chargement…", "Loading…", "Cargando…") }
    static var cancel: String { pick("Annuler", "Cancel", "Cancelar") }
    static var close: String { pick("Fermer", "Close", "Cerrar") }
    static var noDomain: String { pick("Aucun site indiqué", "No site provided", "Ningún sitio indicado") }
    static var searchPlaceholder: String { pick("Rechercher dans Physalis", "Search Physalis", "Buscar en Physalis") }
    static var searchHint: String { pick("Recherchez l'identifiant à utiliser.", "Search for the login to use.", "Busque el acceso que desea usar.") }
    static var matchSection: String { pick("Pour ce site", "For this site", "Para este sitio") }
    static var searchSection: String { pick("Résultats", "Results", "Resultados") }
    static var noSearchResult: String { pick("Aucun résultat.", "No results.", "Sin resultados.") }
    static var unavailable: String { pick("Cet identifiant n'est plus disponible.", "This login is no longer available.", "Este acceso ya no está disponible.") }
    static var retry: String { pick("Réessayer", "Try again", "Reintentar") }
    static var unlockCanceled: String {
        pick("Déverrouillage annulé ou refusé.", "Unlock canceled or refused.", "Desbloqueo cancelado o rechazado.")
    }

    static func keychainError(_ status: OSStatus) -> String {
        pick("Lecture du trousseau impossible (code \(status)).",
             "Could not read the keychain (code \(status)).",
             "No se pudo leer el llavero (código \(status)).")
    }

    static var notConnected: String {
        pick("Ouvrez l'app Physalis et connectez-vous : le remplissage automatique utilise la session de l'app.",
             "Open the Physalis app and sign in: AutoFill uses the app's session.",
             "Abra la app Physalis e inicie sesión: el autorrelleno usa la sesión de la app.")
    }

    static func noMatch(_ domain: String) -> String {
        pick("Aucun identifiant pour \(domain). Utilisez la recherche.",
             "No login for \(domain). Use search.",
             "Ningún acceso para \(domain). Use la búsqueda.")
    }

    static func noCode(_ domain: String) -> String {
        pick("Aucun code de validation pour \(domain). Utilisez la recherche.",
             "No verification code for \(domain). Use search.",
             "Ningún código de verificación para \(domain). Use la búsqueda.")
    }

    static var passkey: String { pick("Clé d'accès", "Passkey", "Clave de acceso") }
    static var passkeySection: String { pick("Clés d'accès", "Passkeys", "Claves de acceso") }
    static var newEntry: String { pick("Créer dans une nouvelle entrée", "Create in a new entry", "Crear en una entrada nueva") }
    static var existingSection: String { pick("Ou ajouter à une entrée", "Or add to an entry", "O añadir a una entrada") }

    static func newPasskey(_ user: String, _ site: String) -> String {
        pick("Nouvelle clé d'accès · \(user) · \(site)",
             "New passkey · \(user) · \(site)",
             "Nueva clave de acceso · \(user) · \(site)")
    }

    static var passkeyGone: String {
        pick("Cette clé d'accès n'est plus dans Physalis.",
             "This passkey is no longer in Physalis.",
             "Esta clave de acceso ya no está en Physalis.")
    }

    static var unreadableRegistration: String {
        pick("Physalis n'a pas pu lire la demande de clé d'accès envoyée par iOS.",
             "Physalis could not read the passkey request sent by iOS.",
             "Physalis no pudo leer la solicitud de clave de acceso enviada por iOS.")
    }

    static var passkeyExists: String {
        pick("Physalis a déjà une clé d'accès pour ce compte.",
             "Physalis already has a passkey for this account.",
             "Physalis ya tiene una clave de acceso para esta cuenta.")
    }

    static var unsupportedAlgorithm: String {
        pick("Ce site demande un type de clé d'accès que Physalis ne gère pas.",
             "This site requires a passkey type Physalis does not support.",
             "Este sitio exige un tipo de clave de acceso que Physalis no admite.")
    }

    static func describe(_ error: Error) -> String {
        switch error {
        case PhysalisAPI.APIError.refused("not_bound"):
            return pick("Clés d'accès pas encore activées sur cet iPhone : ouvrez l'app Physalis, puis réessayez.",
                        "Passkeys are not enabled on this iPhone yet: open the Physalis app, then try again.",
                        "Las claves de acceso aún no están activadas en este iPhone: abra la app Physalis e inténtelo de nuevo.")
        case PhysalisAPI.APIError.refused("proof_expired"):
            return pick("L'heure de l'iPhone est décalée. Réglez-la sur automatique, puis réessayez.",
                        "The iPhone clock is off. Set it to automatic, then try again.",
                        "La hora del iPhone no es correcta. Póngala en automático e inténtelo de nuevo.")
        case PhysalisAPI.APIError.refused(let code):
            return pick("Refusé par Physalis (\(code)).", "Refused by Physalis (\(code)).", "Rechazado por Physalis (\(code)).")
        case PhysalisAPI.APIError.unauthorized:
            return pick("Session expirée : ouvrez l'app Physalis pour la renouveler.",
                        "Session expired: open the Physalis app to renew it.",
                        "Sesión caducada: abra la app Physalis para renovarla.")
        case PhysalisAPI.APIError.http(let code):
            return pick("Erreur du serveur (\(code)).", "Server error (\(code)).", "Error del servidor (\(code)).")
        default:
            return pick("Physalis est injoignable. Vérifiez la connexion.",
                        "Physalis is unreachable. Check your connection.",
                        "Physalis no está disponible. Compruebe la conexión.")
        }
    }
}
