# SOC-Triage AI

Plateforme de **triage d'incidents de sécurité augmentée par IA**, branchée sur le SIEM **Wazuh**.
Elle transforme le flux brut d'alertes en incidents **corrélés, enrichis (MITRE ATT&CK, CTI MISP),
scorés et priorisés**, suit leur cycle de vie selon **ISO/IEC 27035** et escalade automatiquement
les plus graves vers **Shuffle (SOAR)**.

Problème visé : un SOC reçoit des milliers d'alertes par jour et les vrais incidents sont noyés
dans le bruit. SOC-Triage AI regroupe les alertes répétées, calcule un score de risque explicable
et met en tête de liste ce qu'un analyste doit traiter en premier.

## Architecture

```mermaid
flowchart LR
    W[Wazuh Manager<br/>intégration custom-soctriage] -->|alertes JSON<br/>X-Ingest-Token| API
    subgraph SOC-Triage AI
        API[API FastAPI] --> C[Corrélation<br/>Redis, fenêtre glissante]
        API --> M[MITRE ATT&CK]
        API --> T[CTI MISP<br/>cache Redis]
        API --> S[Score de risque<br/>référence / Random Forest]
        API --> DB[(PostgreSQL<br/>incidents, alertes, audit)]
    end
    API -->|incident critique| SH[Shuffle SOAR<br/>Telegram, ticket]
    DB -->|compte lecture seule| G[Grafana<br/>KPI SOC]
    A[Analystes N1 / N2 / admin<br/>JWT + RBAC] --> API
```
## Démonstration

Tableau de bord Grafana après rejeu du scénario de démonstration (22 alertes corrélées en 6 incidents, force brute SSH escaladée automatiquement) :

![Tableau de bord Grafana](docs/grafana-dashboard.png)

File des incidents triés par score de risque (`GET /incidents`) :

![Incidents dans Swagger](docs/swagger-incidents.png)
## Fonctionnalités

| Fonction | Détail |
|---|---|
| Ingestion | Intégration Wazuh native (`custom-soctriage`) ou rejeu de fichiers `alerts.json` |
| Corrélation | Alertes de même règle et même source regroupées en un incident sur une fenêtre glissante (Redis) |
| Enrichissement | Technique et tactique **MITRE ATT&CK** (règle Wazuh, sinon groupe) ; réputation IP via **MISP** |
| Score de risque | 0-100, explicable ; remplacé par un **Random Forest** ré-entraîné sur les décisions des analystes |
| Cycle de vie | `new -> triaged -> in_progress -> escalated -> resolved -> closed` (+ `false_positive`), transitions contrôlées |
| RBAC | Rôles `analyst_n1`, `analyst_n2`, `admin`, jetons JWT |
| Traçabilité | Journal d'audit de chaque action (qui, quoi, quand, commentaire) |
| Escalade SOAR | Webhook **Shuffle** au-delà du seuil (`ESCALATION_THRESHOLD`) ou sur escalade manuelle |
| KPI | MTTA, MTTR, taux de faux positifs, incidents par tactique (API `/kpis` + tableau de bord Grafana) |
| DevSecOps | CI GitHub Actions : tests, **Semgrep** (SAST), **Gitleaks** (secrets), **Trivy** (image + IaC) |

## Cycle de vie d'un incident (ISO/IEC 27035)

```mermaid
stateDiagram-v2
    [*] --> new : alerte Wazuh
    new --> triaged : N1 qualifie
    new --> false_positive : N1
    new --> escalated : score >= seuil (auto)
    triaged --> in_progress : N2 prend en charge
    triaged --> escalated : N2
    triaged --> false_positive : N1
    in_progress --> escalated : N2
    in_progress --> resolved : N2
    escalated --> in_progress : N2
    escalated --> resolved : N2
    resolved --> in_progress : réouverture
    resolved --> closed : N2 (retour d'expérience)
```

| Action | Analyste N1 | Analyste N2 | Admin |
|---|---|---|---|
| Consulter les incidents et les indicateurs | Oui | Oui | Oui |
| Qualifier un incident, le commenter, le déclarer faux positif | Oui | Oui | Oui |
| Prendre en charge, escalader, résoudre, clôturer | Non | Oui | Oui |
| Créer des comptes utilisateurs | Non | Non | Oui |

## Score de risque

Tant que le modèle n'est pas entraîné, le score de référence est une somme pondérée documentée :

| Facteur | Poids |
|---|---|
| Niveau de la règle Wazuh (0-15) | 30 |
| Tactique ATT&CK la plus grave (Impact, Exfiltration = 1 ; Discovery = 0,4...) | 20 |
| Nombre d'alertes corrélées (plafonné à 10) | 15 |
| IP source présente dans MISP | 15 |
| Criticité de l'actif (1 à 3, `ASSET_CRITICALITY`) | 15 |
| Source externe (IP publique) | 5 |

Gravité : `critical` >= 80, `high` >= 60, `medium` >= 40, sinon `low`.

**Boucle de rétroaction** : chaque incident clôturé par un analyste devient un exemple étiqueté
(faux positif = 0, résolu = 1). `scripts/train_model.py` entraîne alors un Random Forest sur ces
décisions ; l'API l'utilise automatiquement au redémarrage.

## Démarrage rapide

```bash
cp .env.example .env          # puis remplacer toutes les valeurs « change-me »
docker compose up -d --build
```

- API et documentation interactive : http://localhost:8000/docs
- Grafana : http://localhost:3000 (dossier **SOC**, tableau « SOC-Triage AI - Vue d'ensemble »)

### Scénario de démonstration

```bash
export INGEST_TOKEN=<valeur du .env>
python scripts/replay_alerts.py data/sample_alerts.json
```

Le jeu `data/sample_alerts.json` (généré par `scripts/generate_sample_alerts.py`, au format Wazuh)
contient : une force brute SSH externe (12 alertes T1110.001), des injections SQL (T1190), des échecs
de connexion sur le contrôleur de domaine, une modification de fichier sur le serveur de dossiers
patients (T1565.001) et du bruit (sudo légitime).

Résultat attendu : les 12 alertes de force brute deviennent **un seul incident** ; sur un actif
critique, son score dépasse 60 et il est **escaladé automatiquement** vers Shuffle.

```bash
# Connexion
TOKEN=$(curl -s -X POST localhost:8000/auth/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<ADMIN_PASSWORD>"}' | python -c "import sys,json;print(json.load(sys.stdin)['access_token'])")

# Incidents triés par score
curl -s localhost:8000/incidents -H "Authorization: Bearer $TOKEN"

# Qualifier l'incident 3
curl -s -X POST localhost:8000/incidents/3/transition -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"target":"triaged","comment":"IP Tor confirmée"}'

# Indicateurs SOC
curl -s localhost:8000/kpis -H "Authorization: Bearer $TOKEN"
```

### Brancher un vrai Wazuh

1. Copier `wazuh/integrations/custom-soctriage` dans `/var/ossec/integrations/`
   (`chown root:wazuh`, `chmod 750`).
2. Ajouter le bloc de `wazuh/ossec.conf.snippet.xml` à `/var/ossec/etc/ossec.conf`
   (URL de l'API et `INGEST_TOKEN`), puis `systemctl restart wazuh-manager`.

### Brancher Shuffle

Créer un workflow avec un déclencheur **Webhook**, copier son URL dans `SHUFFLE_WEBHOOK_URL`.
Le corps reçu contient `incident_id`, `title`, `severity`, `risk_score`, `mitre`, `src_ip`, `agent`.

## Sécurité de la plateforme

- Mots de passe hachés **PBKDF2-SHA256** (310 000 itérations, sel aléatoire), comparaison à temps constant
- **JWT** signés HS256 avec expiration ; refus de démarrer si les secrets sont absents ou trop courts
- **RBAC** vérifié à chaque requête et à chaque transition d'état
- Jeton d'ingestion dédié pour Wazuh (séparé des comptes analystes)
- Conteneur API en **utilisateur non root** ; Grafana accède à la base via un **compte en lecture seule**
- Redis protégé par mot de passe ; aucun secret dans le dépôt (`.env` ignoré, Gitleaks en CI)
- Validation des entrées (Pydantic), taille des lots d'ingestion limitée

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

Tests unitaires (hachage, JWT, RBAC, transitions, MITRE, scoring, corrélation) et tests de bout en
bout de l'API sur SQLite (corrélation, escalade, droits par rôle, journal d'audit, KPI).

## Structure

```
app/            API FastAPI : pipeline, scoring, corrélation, RBAC, modèles
scripts/        génération et rejeu d'alertes, entraînement du modèle
wazuh/          intégration Wazuh -> API
grafana/        source de données et tableau de bord provisionnés
db/             création du compte PostgreSQL en lecture seule
tests/          tests unitaires et d'intégration
.github/        pipeline DevSecOps
```

## Limites et pistes d'amélioration

- Interface web analyste (React) à la place de Swagger + Grafana
- SSO et MFA via **Keycloak** (OIDC) au lieu des comptes locaux
- Limitation du débit sur `/auth/login` et rotation des jetons (refresh tokens)
- Corrélation multi-règles (ex. force brute suivie d'une connexion réussie depuis la même IP)
- Réponse active : blocage d'IP sur pfSense via Shuffle après validation N2
- Ingestion depuis Elastic Security / OpenSearch en plus de Wazuh
