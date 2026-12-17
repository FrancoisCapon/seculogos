# Fil rouge Docker — MS® Cyber SCID (Module 4)

Projet pédagogique simple illustrant concrètement les **5 parties** du cours *Sécurité des Logiciels, des Systèmes d'Exploitation et des Données* dans un environnement Docker.

## Architecture 3-tiers

```text
Client (curl / navigateur)
   │  HTTP :8080 (127.0.0.1 uniquement)
   ▼
[ nginx ]  (nginx-unprivileged, non-root UID 101, read-only, en-têtes sécurité)
   │  réseau `frontend_net`
   ▼
[  api  ]  (FastAPI Python 3.12, multi-stage, USER 10001, read-only, cap_drop ALL)
   │  réseau `backend_net` (internal: true — isolé d'Internet)
   ▼
[postgres] (PostgreSQL 17, scram-sha-256, schéma `public` verrouillé, RLS activé)
```

## Correspondance directe avec le cours

| Partie du cours | Éléments illustrés dans ce projet | Fichiers clés |
|---|---|---|
| **I. Socle & Modèles** | Lampson (`nginx` / `api` / `postgres`), protocole AAA (JWT + `audit_logs` + logs JSON stdout), réduction de surface d'attaque (`127.0.0.1:8080`, réseau interne). | `compose.yaml`, `api/app.py` |
| **II. Logiciels & Docker** | Build multi-stage, `.dockerignore`, `USER 10001:10001`, `--read-only` (`read_only: true`), `cap_drop: ALL`, `no-new-privileges`, zéro secret dans le `Dockerfile`, requêtes SQL paramétrées, pas de fuite de stack trace. | `api/Dockerfile`, `api/app.py`, `.dockerignore` |
| **III. Systèmes (OS)** | Isolation par namespaces/cgroups (`pids_limit`, `mem_limit`), absence de `/var/run/docker.sock`, permissions sur secrets montés dans `/run/secrets/`. | `compose.yaml`, `nginx/Dockerfile` |
| **IV. Données & PostgreSQL** | Hachage **Argon2id**, `pg_hba.conf` (`scram-sha-256` + `reject`), `REVOKE ALL ON SCHEMA public FROM PUBLIC` (PostgreSQL 15+), rôle restreint `app_api` (LMD uniquement), **Row-Level Security (RLS)** via `set_config`, sauvegarde logique cohérente `pg_dump`. | `postgres/pg_hba.conf`, `postgres/init.sql`, `scripts/backup-db.ps1` |
| **V. MCS & Veille** | Versions épinglées (`requirements.txt`), tests automatisés de non-régression sécurité, reconstruction d'image et scan CVE (`trivy`). | `tests/test_security_checks.py`, `api/requirements.txt` |

---

## Démarrage rapide

### 1. Générer les secrets locaux (hors Git)

Commande universelle (Windows / Linux / macOS) :
```powershell
python scripts/init_secrets.py
```

Ou via les scripts natifs :
```powershell
# Windows PowerShell
powershell -ExecutionPolicy Bypass -File .\scripts\init-secrets.ps1
```
```bash
# Linux / macOS / WSL2
./scripts/init-secrets.sh
```

### 2. Lancer les tests de vérification sécurité (statiques)

```powershell
python -m unittest discover -s tests -v
```

### 3. Construire et démarrer la stack Docker

```powershell
docker compose up -d --build
docker compose ps
```

### 4. Tester le scénario complet (AAA + Argon2id + RLS)

Sous **Windows PowerShell** (recommandé avec `Invoke-RestMethod`, sans souci d'échappement de guillemets) :
```powershell
# Vérification santé
Invoke-RestMethod -Uri http://127.0.0.1:8080/health

# Création de deux utilisateurs distincts (mot de passe >= 12 caractères)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/auth/register -ContentType "application/json" -Body '{"username":"alice","password":"MonMotDePasseSuperSur!2026"}'
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/auth/register -ContentType "application/json" -Body '{"username":"bob","password":"AutreMotDePasseSolide!2026"}'

# (Alternative avec curl.exe sous PowerShell 5.1 : utiliser des guillemets simples autour de \" )
# curl.exe -s -X POST http://127.0.0.1:8080/auth/register -H "Content-Type: application/json" -d '{\"username\":\"bob\",\"password\":\"AutreMotDePasseSolide!2026\"}'

# Connexion d'Alice -> récupération du token JWT
$login = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/auth/login -ContentType "application/json" -Body '{"username":"alice","password":"MonMotDePasseSuperSur!2026"}'
$tokenAlice = $login.access_token

# Création et lecture d'une note pour Alice (isolée par RLS PostgreSQL)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/notes -Headers @{ Authorization = "Bearer $tokenAlice" } -ContentType "application/json" -Body '{"title":"Secret Alice","content":"Visible uniquement par Alice"}'
Invoke-RestMethod -Method Get -Uri http://127.0.0.1:8080/notes -Headers @{ Authorization = "Bearer $tokenAlice" }
```

Si vous vous connectez ensuite en tant que `bob`, `GET /notes` renverra `[]` : **même au niveau du moteur PostgreSQL**, la politique `notes_owner_isolation` empêche Bob de lire les notes d'Alice.

### 5. Consulter l'audit AAA et réaliser une sauvegarde logique

```powershell
# Journaux JSON structurés
docker compose logs api

# Vérification dans la table d'audit PostgreSQL (en tant que pgadmin local)
docker compose exec postgres psql -U pgadmin -d seculogos -c "SELECT event_time, actor, action, outcome, detail FROM secu_app.audit_logs ORDER BY id DESC LIMIT 10;"

# Sauvegarde logique cohérente (et non copie à chaud du volume)
.\scripts\backup-db.ps1
```

### 6. Arrêt et nettoyage

```powershell
docker compose down -v
```
