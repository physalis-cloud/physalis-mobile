# Physalis — app mobile

App iOS de [Physalis](https://physalis.cloud) : le coffre dans le téléphone, et
bientôt le remplissage automatique des mots de passe dans Safari et les apps.
Android suivra sur la même architecture.

## Architecture

- **Écrans** : l'app charge le Physalis web (`https://vault.physalis.cloud`)
  dans une WebView [Capacitor](https://capacitorjs.com). Aucune interface
  embarquée hormis la page hors ligne (`www/offline.html`). Réservée au
  service cloud.
- **Natif (Swift)** :
  - `PhysalisAuth` (`ios/App/App/PhysalisAuthPlugin.swift`) reçoit de la page le
    jeton d'app (30 jours, propre à l'appareil) et le range dans le trousseau
    derrière Face ID. Contrat côté web : `lib/native-app.ts` du vault.
    Il ouvre aussi la connexion Google / SSO dans la fenêtre de connexion
    d'iOS (`signInWithBrowser`), que Google exige à la place d'une WebView.
  - `PrivacyLock` cache l'app dans le sélecteur d'apps et demande Face ID au
    lancement et après une minute en arrière-plan.
  - L'extension de remplissage automatique (`ios/App/AutoFill/`) lit ce même
    jeton (Face ID), propose les identifiants du site demandé
    (`/api/plugin/match`) et une recherche dans l'inventaire sans secret
    (`/api/plugin/items`). À activer sur l'iPhone : Réglages → Général →
    Remplissage automatique et mots de passe → Physalis.
  - Clés d'accès (passkeys des sites, iOS 17+) : création et connexion par
    l'extension. Le serveur signe, la clé privée n'arrive pas sur l'iPhone.
    Chaque appel porte une preuve signée par une clé de la Secure Enclave
    (`DeviceKey`), liée au jeton par l'app dès son émission.
  - Codes de validation (2FA des sites, iOS 18+) : l'extension les propose
    comme les mots de passe. Un lien `otpauth://` ou un QR code lu par
    l'appareil photo ouvre `CodeSetupViewController`, qui l'ajoute à une entrée
    du coffre personnel (`/api/plugin/totp`). À activer au même endroit :
    « Configurer les codes dans ». Ce lien contient un secret : il est traité
    en natif et ne passe jamais par la page web.
- **Pas de Mac requis** : le projet Xcode est décrit dans `ios/App/project.yml`
  ([XcodeGen](https://github.com/yonaskolb/XcodeGen)) et généré par la CI, qui
  compile, signe et envoie sur TestFlight (`.github/workflows/ios-testflight.yml`)
  avec la clé d'API Apple détenue par Physalis.

## Mise en place (une fois)

Le dépôt n'a **aucun secret GitHub** : la clé d'API Apple est détenue par
Physalis et servie au workflow par OIDC (action
[`mobile-actions/credentials`](https://github.com/physalis-cloud/mobile-actions),
`signing: automatic`).

Côté Apple, avec le compte développeur ArgoWeb :

1. **Identifiant** : Certificates, Identifiers & Profiles → Identifiers → `+` →
   App IDs → App, bundle ID explicite `cloud.physalis.app`, sans capacité
   particulière.
2. **App Store Connect** : Apps → `+` → Nouvelle app, plateforme iOS, nom
   « Physalis », bundle ID `cloud.physalis.app`, SKU au choix.
3. **Clé d'API** : Utilisateurs et accès → Intégrations → API App Store
   Connect → clé d'équipe, rôle **Admin** (nécessaire pour que Xcode crée
   certificats et profils). Télécharger le `.p8` (une seule fois possible),
   noter son identifiant et l'Issuer ID.
4. **TestFlight** : dans l'app, onglet TestFlight → test interne → s'ajouter
   comme testeur.

Côté Physalis (espace ArgoWeb), onglet **Mobile** d'un projet :

1. Application iOS `cloud.physalis.app`, nom « Physalis », **Team ID /
   éditeur** = identifiant d'équipe Apple (10 caractères).
2. Matériel : la clé d'API (`.p8`), son identifiant, l'Issuer ID. **Ni
   certificat `.p12` ni profil** : la signature est automatique.
3. Policy mobile : GitHub, dépôt `physalis-cloud/physalis-mobile`, workflow
   `.github/workflows/ios-testflight.yml`, branche `main` → cette application.

Puis lancer le workflow « iOS → TestFlight » (onglet Actions, ou un push sur
`main`). Le build apparaît dans TestFlight après le traitement d'Apple
(5 à 30 minutes), et la livraison dans le registre de l'onglet Mobile.

## Développer

```sh
npm ci
```

Le code Swift ne se compile que sur macOS : sur un autre système, c'est la CI
qui compile. `npx cap sync ios` exige le projet Xcode généré, donc un Mac ou la
CI.

## Licence

MIT
