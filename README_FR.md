# DZ Mobile Shield — Version française

**Projet Android local d'analyse des indicateurs de risque et de fraude**

Application native Kotlin / Jetpack Compose destinée à inventorier les applications installées, examiner certaines permissions sensibles, repérer des indices de furtivité ou d'usurpation système, produire un score heuristique explicable et importer une base de menaces locale signée. Le projet vise notamment les risques d'usurpation de BaridiMob en Algérie.

> **État :** archive source de développement. Aucun APK n'a été compilé et aucun test sur appareil physique n'a été réalisé dans l'environnement de préparation. GitHub Actions est configuré pour lancer la compilation et les tests après publication. Ce projet n'est pas un antivirus certifié et ne garantit pas la prévention de toute fraude.

## Confidentialité et réseau

- L'inventaire, l'analyse, les empreintes APK, l'historique et la base de menaces sont traités localement. Aucun serveur propre au projet, compte, SDK analytique, publicité ou téléversement automatique n'est intégré.
- L'application ne collecte pas les SMS, OTP, mots de passe, frappes clavier ni le contenu de l'écran BaridiMob.
- Le garde réseau optionnel filtre le DNS UDP classique via un VPN local. Les requêtes autorisées sont transmises au résolveur DNS externe choisi (par défaut `1.1.1.1`), qui peut voir les noms demandés. Les domaines bloqués sont traités localement.
- Aucun déchiffrement HTTPS/TLS. DoH, DoT et connexions directes par IP peuvent contourner le filtre DNS.
- L'application ne désinstalle pas silencieusement les autres applications.

## Modules

`app`, `core`, `database`, `security`, `network`, `threat-intelligence`, `recovery`, `ui`, `tests` et `test-apps:harmless-simulator`. La base de données de production démarre vide, sans faux indicateurs de menaces. Le simulateur QA est inerte et ne demande aucune permission sensible.

## Compilation

Prérequis : JDK 17, Android SDK Platform 35 et Build Tools 35.0.0. Le script `gradlew` télécharge Gradle 8.9 et vérifie son SHA-256 au premier lancement.

```bash
./gradlew :app:assembleDebug
./gradlew :test-apps:harmless-simulator:assembleDebug
./gradlew testDebugUnitTest
./gradlew :app:lintDebug
```

Aucun APK précompilé ni flux de menaces algérien vérifié n'est inclus. Configurez une clé publique de production maîtrisée avant de distribuer des fichiers `.dzdb`.
