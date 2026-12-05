# IVMP – Installation guide

There are two ways to run IVMP:

| | A · Docker Compose (recommended) | B · Local, no Docker |
|---|---|---|
| Use for | production-like deployment, background workers, monitoring | development, demos, a machine without Docker |
| Database | PostgreSQL 17 | SQLite file (or your own PostgreSQL) |
| Background jobs | Celery worker + beat (Redis) | run inline in the API process |
| Lab scanning (Nmap, ZAP, image-mode Trivy) | yes (`lab/`) | no; use the bundled real Trivy reports |

> Status: **B has been fully validated.** That covers the 15-step E2E, the Playwright browser tests and 67 backend tests.
> The A files pass `docker compose config` and run the same code. Their image build and full run were still pending
> when this guide was written, because the development machine's Docker engine was unavailable (see `PROGRESS.md`).

---

## 1. Prerequisites

| Tool | Version used | Needed for |
|---|---|---|
| Git | 2.4x | everything |
| Docker Desktop / Engine + Compose v2 | 27+ | option A, lab |
| Python | 3.12 | option B, ML pipeline, tests |
| Node.js | 20 LTS | option B frontend, frontend tests |
| Disk | ≈ 3 GB (+ ≈ 6 GB if you download the full ML training data) | |

Windows notes:
- Use Git Bash or PowerShell.
- Set `PYTHONUTF8=1`, because some feeds contain non-ASCII text and Windows defaults to cp1252.
- Keep Docker's disk image on a drive with free space: Docker Desktop → Settings → Resources → Advanced.

## 2. Get the code and create `.env`

```bash
git clone <your-repository-url> ivmp && cd ivmp
cp .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"     # paste into IVMP_SECRET_KEY
```

Edit `.env` and replace **every** `change-me…` value:
- `IVMP_SECRET_KEY`;
- `POSTGRES_PASSWORD`;
- `IVMP_BOOTSTRAP_ADMIN_PASSWORD`: at least 10 characters, using 3 of these 4: lowercase, uppercase, digit, symbol;
- `GRAFANA_ADMIN_PASSWORD`, if you use monitoring.

With `IVMP_ENV=production`, the backend **refuses to start** while any placeholder is left.
`.env` is git-ignored. Never commit it.

The first admin account is created at the first start, and only while the database has no users. It uses
`IVMP_BOOTSTRAP_ADMIN_EMAIL` / `IVMP_BOOTSTRAP_ADMIN_PASSWORD`.

---

## 3. Option A – Docker Compose

```bash
docker compose up -d --build              # db, redis, backend (runs migrations), worker, beat, frontend
docker compose ps                         # all services "healthy" / "running"
```

Open **http://localhost:8088** and sign in with the bootstrap admin.

| Service | Address | Notes |
|---|---|---|
| frontend (UI + `/api` proxy) | `http://localhost:8088` (`IVMP_WEB_PORT`) | only service on all interfaces |
| backend API / Swagger | `http://127.0.0.1:8000/api/docs` | localhost only (scripts, CI gate) |
| PostgreSQL | `127.0.0.1:5433` | localhost only |
| Prometheus / Grafana | `127.0.0.1:9090` / `127.0.0.1:3000` | `docker compose --profile monitoring up -d` |
| Mailpit (test e-mail inbox) | `127.0.0.1:8025` | `docker compose --profile mail up -d`, then set `SMTP_HOST=mailpit` in `.env` |

Load threat intelligence (pick one):

```bash
# a) online: download KEV, EPSS, Exploit-DB, CWE and CAPEC and load them (also runs daily at 02:00 via beat)
docker compose exec backend python -m app.cli sync-feeds
# b) offline: load files you downloaded into ml/data/raw (mounted read-only into the container)
docker compose run --rm backend cli load-ti
docker compose run --rm backend cli load-nvd --only-findings     # after importing scans
```

Useful operations:

```bash
docker compose logs -f backend worker
docker compose exec backend python -m app.cli verify-audit       # audit hash chain
docker compose exec backend python -m app.cli rescore            # recompute all scores
docker compose down            # stop (data kept in volumes)
docker compose down -v         # stop and DELETE all data
```

Backups: `docker compose exec db pg_dump -U $POSTGRES_USER $POSTGRES_DB > ivmp.sql`.

---

## 4. Option B – local without Docker (SQLite)

```bash
python -m venv .venv
source .venv/Scripts/activate          # Windows Git Bash;  Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt    # backend + ML + test dependencies
pip install -e ml                      # shared ivmp_ml package (feature code used by the API)
export PYTHONUTF8=1
```

Use SQLite by adding these lines to `.env` (absolute paths; quote values that contain spaces when you `source` the file):

```bash
DATABASE_URL=sqlite:///C:/ivmp-data/ivmp.db
IVMP_STORAGE_DIR=C:/ivmp-data/storage
IVMP_CORS_ORIGINS=http://localhost:5173
```

Initialise and start the API:

```bash
cd backend
python -m app.cli init-db                       # create_all on SQLite (Alembic migrations on PostgreSQL)
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, start the frontend:

```bash
cd frontend
npm ci
npm run dev                                     # http://localhost:5173, proxies /api to 127.0.0.1:8000
# other API address:  VITE_API_PROXY=http://127.0.0.1:8001 npm run dev
```

Load threat intelligence as in option A, without `docker compose`:
- online: `python -m app.cli sync-feeds`;
- offline: `python -m ivmp_ml.collect feeds` (downloads into `ml/data/raw`), then `python -m app.cli load-ti`.

---

## 5. Machine-learning model

The trained model `ml/models/kev30-xgboost-202612050807` and its evaluation report (`ml/reports/`) are part of the
repository, so **no training is needed** to run IVMP. Without a model file, the API still works:
- P falls back to calibrated EPSS, or to a heuristic;
- the page and `/api/health` report `model_available: false`.

To reproduce the model from public data (≈ 6 GB download, several hours for NVD; an `NVD_API_KEY` speeds this up):

```bash
python -m ivmp_ml.collect feeds                                        # KEV, current EPSS, Exploit-DB, CWE, CAPEC
python -m ivmp_ml.collect epss-history --start 2022-01-01 --end 2026-12-01
python -m ivmp_ml.collect nvd --start 2021-01-01 --end 2026-12-05
python -m ivmp_ml.dataset                                              # monthly snapshots, KEV-30 labels
python -m ivmp_ml.train                                                # 4 models, calibration, SHAP, report, registry
python -m ivmp_ml.confidence                                           # bootstrap 95 % CIs
```

Every download is recorded with its SHA-256 in `ml/data/MANIFEST.md`. Restart the API to load a new active model.

---

## 6. Authorised lab (needs Docker)

Read `lab/RULES.md` first. Scans are allowed **only** against the targets in `lab/targets.txt`, on the isolated network.

```bash
docker compose -f lab/docker-compose.lab.yml up -d        # Juice Shop, DVWA, ivmp-lab-app on internal network
bash lab/scripts/build_lab_app.sh v1                      # deliberately outdated lab app
bash lab/scripts/run_trivy.sh ivmp-lab-app:prod lab/reports/trivy_v1.json
bash lab/scripts/run_nmap.sh  <target from targets.txt>  lab/reports/nmap.xml
bash lab/scripts/run_zap.sh   <target from targets.txt>  lab/reports/zap.json
docker compose -f lab/docker-compose.lab.yml down
```

Without Docker, use the real Trivy 0.77.0 reports of the same lab app in `backend/tests/fixtures/real/`
(v1 → v2partial → v3). Their provenance is documented in the README there.

---

## 7. Verify the installation

| Check | Expected |
|---|---|
| `GET /api/health` | `{"status":"ok","database":true,"model_available":true,…}` |
| Sign in as the bootstrap admin | Overview page |
| Admin → System | environment, database, task backend, model version, which integrations are configured |
| Upload `backend/tests/fixtures/real/trivy_rootfs_lab-app_v1.json` on *Scans* | 8 findings on a new *unclassified* asset; with KEV loaded, CVE-2021-44228 scores ≈ 84.5 (High). Classify the asset as criticality 5, internet-facing, and the KEV override makes it Critical (100). |
| `python -m app.cli verify-audit` | `{'valid': True, …}` |
| `cd backend && pytest` | 67 passed |
| `cd frontend && npx vitest run` | 5 passed |

Full scripted check against a running instance: `python backend/scripts/e2e_validation.py --phase 1` (see `docs/DEMO.md`).

---

## 8. Configuration reference

| Variable | Default | Meaning |
|---|---|---|
| `IVMP_ENV` | development | `production` enables the placeholder-secret guard |
| `IVMP_SECRET_KEY` | (required, ≥ 32 chars) | JWT signing key |
| `DATABASE_URL` | built from `POSTGRES_*` | full SQLAlchemy URL (SQLite or PostgreSQL) |
| `POSTGRES_USER/PASSWORD/DB/HOST/PORT` | ivmp / – / ivmp / localhost / 5433 | PostgreSQL connection |
| `IVMP_ACCESS_TOKEN_MINUTES` / `IVMP_REFRESH_TOKEN_DAYS` | 30 / 7 | token lifetimes |
| `IVMP_CORS_ORIGINS` | http://localhost:5173 | comma-separated allowed browser origins |
| `IVMP_STORAGE_DIR` | ./storage | uploaded scan files (sha256-addressed) |
| `IVMP_MODEL_DIR` | ml/models | model registry directory |
| `IVMP_BOOTSTRAP_ADMIN_EMAIL/PASSWORD` | admin@ivmp.local / – | first admin (only while no users exist) |
| `IVMP_TASK_BACKEND` | inline | `celery` to queue scan processing and jobs on Redis |
| `REDIS_URL` | redis://localhost:6380/0 | Celery broker |
| `IVMP_MAX_UPLOAD_MB` | 100 | upload limit |
| `IVMP_LOCKOUT_THRESHOLD` / `IVMP_LOCKOUT_MINUTES` | 5 / 15 | account lockout |
| `IVMP_RATE_LIMIT_PER_MINUTE` | 120 | requests per minute per API key (login is limited separately: 20/min per IP, 10/min per account) |
| `IVMP_NVD_ON_DEMAND` | true | fetch unknown CVEs from the NVD API during import |
| `NVD_API_KEY` | – | optional, raises NVD rate limit |
| `SMTP_HOST/PORT/FROM` | – / 1025 / ivmp@ivmp.local | e-mail notifications (skipped when host empty) |
| `SLACK_WEBHOOK_URL` | – | Slack notifications (skipped when empty) |
| `JIRA_BASE_URL/EMAIL/API_TOKEN/PROJECT_KEY` | – | Jira Cloud tickets (button returns 503 until set) |
| `IVMP_WEB_PORT`, `IVMP_IMAGE_TAG`, `GRAFANA_ADMIN_PASSWORD` | 8088, local, – | docker compose only |

---

## 9. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Docker commands return `500 Internal Server Error` | Docker Desktop's VM disk is full or the engine is stuck. Free space, quit Docker Desktop (or reboot), move *Disk image location* to a drive with space. |
| No admin can sign in after first start | `IVMP_BOOTSTRAP_ADMIN_PASSWORD` missing or too weak. Check the backend log, fix `.env` and restart. Or run `python -m app.cli create-admin you@example.org`, which reads the password from the same variable. |
| `UnicodeDecodeError` / garbled text on Windows | set `PYTHONUTF8=1` |
| Backend exits with "placeholder values still set" | replace the `change-me` values in `.env` (production mode) |
| ML page says "model not loaded" | `IVMP_MODEL_DIR` must point to `ml/models` (containing `registry.json`). Check `/api/health` → `load_error`. |
| Overview shows feeds "never synced" | run `sync-feeds` (online) or `load-ti` / `load-nvd` (offline) |
| Upload stays `queued` | `IVMP_TASK_BACKEND=celery` but no worker running. Start `worker` or use `inline`. |
| Browser login works but API calls fail with CORS errors (option B) | add the UI origin to `IVMP_CORS_ORIGINS` |
| Port already in use | change `IVMP_WEB_PORT`, or uvicorn `--port`, or `VITE_API_PROXY` |
