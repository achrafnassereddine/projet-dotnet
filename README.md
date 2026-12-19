# DevSecOpsSaaS

Plateforme **SaaS multi-tenant** de tableau de bord de sécurité DevSecOps. Elle centralise les résultats de scans de sécurité issus de pipelines CI/CD (Trivy, Gitleaks, CodeQL), les score, génère des alertes et garde une trace d'audit.

## Fonctionnalités

- **Multi-tenant** : chaque organisation ne voit que ses propres données (filtres globaux EF Core).
- **4 rôles** : Owner SaaS, Admin, Développeur, Analyste SOC (RBAC, réponses JSON `401` / `403`).
- **Ingestion CI/CD** : `POST /api/Rapports` authentifié par clé API pipeline (`dso_live_*`, stockée en hash SHA-256, affichée une seule fois).
- **Scoring** des vulnérabilités, **alertes**, **journal d'audit**.
- **Alertes Telegram** (optionnel).
- **Sécurité** : JWT en cookie `access_token`, BCrypt, en-têtes de sécurité (CSP, X-Frame-Options, HSTS).
- **Pipeline GitHub Actions** : `.github/workflows/devsecops-scan.yml` (Trivy + Gitleaks + CodeQL, puis envoi à l'API).

## Stack technique

| Couche | Technologie |
|---|---|
| Backend | ASP.NET Core, .NET 10 (`net10.0`), Entity Framework Core 10 |
| Frontend | React 19 + Vite + React Router (SPA déjà compilée dans `wwwroot`) |
| Base de données | SQL Server (`DevSecOpsDB`) |
| Authentification | JWT (cookie) + handler API Key |
| Tests | Playwright (E2E, scripts `.mjs`) |

## Structure du dépôt

```
DevSecOpsSaaS/
├── DevSecOpsSaaS/            Backend ASP.NET Core
│   ├── Controllers/          API (Auth, Owner, Dev, SOC, Organisations, Rapports)
│   ├── Services/             Scoring, Alertes, Audit, JWT, Telegram, Clés API
│   ├── Security/             Handler d'authentification par clé API
│   ├── Models/ Data/ Migrations/
│   ├── ClientApp/            Source React (Vite)
│   └── wwwroot/              SPA compilée (servie par Kestrel)
├── SecurityAuditTest/        Projet de test d'audit de sécurité
├── DevSecOpsSaaS.bak         Sauvegarde complète de la base
├── db-meta.json              Nom de la base et version SQL Server source
├── setup-friend.ps1          Installation automatique
├── USER-SECRETS-A-IMPORTER.json   Secrets .NET à importer
└── publish-spa.ps1, run-all-tests.ps1, demo-*.mjs, telegram-remote.mjs ...
```

## Prérequis

| Outil | Version | Remarque |
|---|---|---|
| Windows | 10 / 11 | PowerShell 5.1 suffit |
| **.NET SDK** | **10.x** | `dotnet --version` doit afficher `10.x` |
| **SQL Server** | **2025 (v17) ou plus récent** | Express, Developer ou LocalDB. Un `.bak` ne se restaure que sur la même version ou une plus récente |
| Node.js | 20+ | **Seulement** pour modifier `ClientApp` |
| VS Code + C# Dev Kit | | Recommandé |
| SQL Server Management Studio | 22 | Optionnel, pour visualiser la base |

## Installation rapide

1. Extraire le ZIP dans un chemin court, sans espaces et hors OneDrive, par exemple `C:\DevSecOpsSaaS`.
2. Ouvrir PowerShell dans ce dossier et lancer :

```powershell
powershell -ExecutionPolicy Bypass -File .\setup-friend.ps1
```

Le script :
- détecte SQL Server (`.\SQLEXPRESS`, `localhost`, `(localdb)\MSSQLLocalDB`),
- restaure la base `DevSecOpsDB` avec toutes les données,
- met à jour la chaîne de connexion dans `appsettings*.json`,
- importe les User Secrets,
- approuve le certificat HTTPS de développement,
- démarre l'application sur **https://localhost:7263**.

Instance SQL non détectée :

```powershell
powershell -ExecutionPolicy Bypass -File .\setup-friend.ps1 -SqlServer "NOM_DU_SERVEUR"
```

> **Ne relancez pas `setup-friend.ps1` après la première installation** : il restaure la base et écrase vos données.

## Lancer l'application (usage quotidien)

```powershell
cd C:\DevSecOpsSaaS\DevSecOpsSaaS
dotnet run --launch-profile https
```

| Action | Commande |
|---|---|
| Lancement avec rechargement auto | `dotnet watch run --launch-profile https` |
| Compilation seule | `dotnet build` |
| Arrêt | `Ctrl + C` |

Depuis VS Code : ouvrir le dossier `C:\DevSecOpsSaaS`, ouvrir un terminal (`Ctrl + ù` ou ``Ctrl + ` ``) et lancer les commandes ci-dessus, ou appuyer sur `F5` après `.NET: Generate Assets for Build and Debug`.

URLs : `https://localhost:7263` (HTTPS) et `http://localhost:5108` (HTTP).

## Comptes de démonstration

> Réservés au développement local. À changer avant tout déploiement.

| Rôle | Page de connexion | Identifiants |
|---|---|---|
| SaaS Owner | `/owner/login` | Master Key : `owner_master_devsecops_2026_secret!` |
| Admin | `/login` | `admin@nexus-sec.ma` / `Admin@Nexus2026!` |
| Développeur | `/login` | `dev@nexus-sec.ma` / `Dev@Nexus2026!` |
| Analyste SOC | `/login` | `soc@nexus-sec.ma` / `Soc@Nexus2026!` |

Pages utiles côté Admin : `/admin/dashboard`, `/admin/parametres`, `/admin/cles-api`.

## Base de données

- Nom : `DevSecOpsDB`
- Chaîne de connexion (exemple) :
  `Server=.\SQLEXPRESS;Database=DevSecOpsDB;Trusted_Connection=True;TrustServerCertificate=True;MultipleActiveResultSets=True`
- **SSMS** : serveur `.\SQLEXPRESS`, authentification Windows, cocher *Trust server certificate*.
- **Schéma seul** (sans données ni comptes), si votre SQL Server est trop ancien pour le `.bak` :

```powershell
cd DevSecOpsSaaS
dotnet ef database update
```

## Tester l'ingestion CI/CD

1. Se connecter en Admin et ouvrir `/admin/cles-api`.
2. Générer une clé `dso_live_...` (copiez-la tout de suite, elle n'est plus affichée ensuite).
3. Envoyer un rapport :

```powershell
$body = '{"outil":"Trivy","commitSha":"abc12345","branche":"main","numeroBuild":"local-1","vulnerabilites":[]}'
Invoke-RestMethod -Method Post -Uri https://localhost:7263/api/rapports `
  -Headers @{ Authorization = "Bearer dso_live_VOTRE_CLE" } `
  -ContentType "application/json" -Body $body
```

Pour la CI GitHub, définir les secrets `DEVSECOPS_API_URL` et `DEVSECOPS_API_KEY`.

## Modifier le frontend React

```powershell
cd DevSecOpsSaaS\ClientApp
npm install          # une seule fois
npm run dev          # serveur de dev Vite
npm run build        # génère dist\
```

Copier ensuite le contenu de `dist\` dans `DevSecOpsSaaS\wwwroot`, puis recharger le navigateur avec `Ctrl + Shift + R`. Le script `publish-spa.ps1` automatise ces étapes, mais vérifiez ses chemins avant de l'utiliser.

## Alertes Telegram (optionnel)

Le token Telegram stocké en base est chiffré avec la clé Windows (DPAPI) de la machine d'origine : il ne se déchiffre pas sur un autre PC. L'application fonctionne normalement sans.

Pour activer les alertes :
1. Créer un bot avec `@BotFather` et récupérer son token.
2. Enregistrer le token dans `/owner/console`.
3. Renseigner votre Chat ID dans `/admin/parametres`.

Ne jamais utiliser le même token sur deux machines avec `start-telegram-remote.ps1` (erreur `409 Conflict`).

## Dépannage

| Problème | Solution |
|---|---|
| `dotnet --version` n'affiche pas `10.x` | Installer le **.NET 10 SDK** |
| Instance SQL non détectée | Relancer avec `-SqlServer "NOM"` |
| `Version SQL Server trop ancienne` | Installer SQL Server 2025 Express, ou utiliser `dotnet ef database update` |
| `sqlcmd` : « certificate chain not trusted » | Ajouter l'option `-C` |
| Avertissement de certificat HTTPS | `dotnet dev-certs https --trust` puis redémarrer le navigateur |
| Page blanche ou ancienne version | `Ctrl + Shift + R` |
| Port déjà utilisé | Arrêter l'ancienne instance (`Ctrl + C`) |
| Scripts auxiliaires qui échouent | Remplacer les chemins codés en dur `C:\Users\Achraf\Desktop\DEVSEC_PROJETDOTNET` par `$PSScriptRoot` |

## Bonnes pratiques de sécurité

- Les comptes et la Master Key ci-dessus sont des **valeurs de démo**.
- Ne jamais committer `USER-SECRETS-A-IMPORTER.json` ni de clés `dso_live_*`.
- Les clés pipeline sont stockées en SHA-256 et ne sont affichées qu'une fois.

## Auteurs

- **Abdellah Elyazghi**
- **Nasser-Eddine Achraf**
