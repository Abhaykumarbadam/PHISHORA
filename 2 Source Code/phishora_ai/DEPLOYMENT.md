# Deploying Phishora AI

Phishora AI runs as a two-stage **passive** phishing detection web application (`PHISHORA_DYNAMIC_RENDER` is not integrated and remains disabled). The repository includes `Dockerfile`, `render.yaml`, `Procfile`, `requirements-deploy.txt`, and standalone SQLite maintenance tools (`scripts/backup_sqlite.py`, `scripts/restore_sqlite.py`).

## Security & Public Mode Defaults (`PHISHORA_PUBLIC=1`)

`Dockerfile` sets `PHISHORA_PUBLIC=1` by default:
* Visitor history filtering keeps scan IDs from `POST /` submissions in signed cookies (note: `/api/history` returns `404` in public mode).
* Per-IP rate limiting defaults to `PHISHORA_RATE_LIMIT=20` per minute **per Gunicorn worker** (effective burst across 2 workers is up to `2x` configured limit).
* Private-network SSRF protections remain locked on (`PHISHORA_ALLOW_PRIVATE` is ignored in public mode).
* Session cookies use `HttpOnly`, `Secure`, and `SameSite=Lax`, paired with strict CSP (`script-src 'self'`, `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`) and security headers.

## Required Secrets, Reverse Proxy & TLS

* **`PHISHORA_SECRET_KEY` (Mandatory in public mode):** The application fails fast with exit code `1` if `PHISHORA_SECRET_KEY` is missing when `PHISHORA_PUBLIC=1`. Generate a cryptographically random 32+ byte secret and inject it via container secrets or host secret manager (never commit `.env` files):
  ```bash
  python -c "import secrets; print(secrets.token_hex(32))"
  ```
* **TLS Termination & Proxy Headers:** Because public-mode cookies set `Secure=True`, deploy behind an HTTPS-terminating reverse proxy (`Caddy` or `nginx` + Let's Encrypt). Set `PHISHORA_TRUST_PROXY=1` and `PHISHORA_PROXY_HOPS=<proxy_count>` (e.g. `1`) so `X-Forwarded-For` client IP rate limiting works reliably without spoofing.
* **Bind Container Locally:** When running behind a host reverse proxy, publish port `127.0.0.1:7860:7860` rather than exposing Gunicorn directly on public interfaces.

## Docker Startup, Dependencies & Memory Recommendations

* **Exec-Form Startup & Graceful Shutdown:** `Dockerfile` uses an exec-form `CMD` launching `exec gunicorn --chdir webapp app:app --bind 0.0.0.0:${PORT:-7860} --workers ${WEB_CONCURRENCY:-1} --threads 4 --timeout 30 --access-logfile -`. `gunicorn` runs directly as **PID `1`** under non-root `uid=1000(phishora)`, so `docker stop -t 15` (`SIGTERM`) drains workers cleanly (`ExitCode=0`). One worker (`--workers 1 --threads 4`) is used by default to fit safely inside `512 MB` free hosting containers while allowing `WEB_CONCURRENCY` overrides on larger instances.
* **CPU-Only Linux Dependencies:** `requirements.txt` uses `xgboost-cpu>=2.1` when `platform_system == "Linux"`, eliminating the ~`206.6 MB` transitive `nvidia-nccl-cu13` CUDA wheel and shrinking the container image from `856.69 MiB` to **`590.89 MiB`** (`-31.0%`) with verified bit-for-bit identical Stage 1/2 inference and TreeSHAP outputs.
* **Memory Sizing (`1` Worker × `4` Threads vs. `512 MB` Free Cap):** Profiled inside a hard `512 MB` RAM / zero-swap Docker cgroup running `1` worker × `4` threads across idle, Stage 1, live Stage 2, and `4` concurrent Stage 2 requests, measuring **`188.07 MB` cgroup peak** (`238.97 MB` summed `VmRSS`). This fits safely inside `512 MB` Render Free containers (`~324 MB` headroom). Scale `WEB_CONCURRENCY=2` only on `>= 1 GB` / `2 GB` instances.

## Persistent SQLite Storage, Backup & Restore

* **Ephemeral vs. Persistent Disk Behavior:** `Dockerfile` stores history at `PHISHORA_DB=/app/var/phishora_history.sqlite3` owned by `uid=1000(phishora)`. **On free hosting tiers (`Render Free`, `Hugging Face Spaces Free`), the filesystem is ephemeral** — local SQLite history is automatically wiped on spin-down restarts, crashes, or redeploys (server-side history is temporary per container uptime, not permanent). Mount a persistent volume (`-v /var/lib/phishora/var:/app/var` owned by `1000:1000`) on a VPS/Docker host if scan records must survive restarts.
* **Automated Online Backup (`scripts/backup_sqlite.py`):**
  Uses SQLite's online `Connection.backup()` API, generates timestamped files without overwriting existing backups, runs `PRAGMA integrity_check`, and never logs database row contents:
  ```bash
  python scripts/backup_sqlite.py --source /var/lib/phishora/var/phishora_history.sqlite3 --dest-dir /var/lib/phishora/backups
  ```
  Schedule via host cron or systemd timer (default fallback resolves `PHISHORA_DB` or `phishora.config.DB_PATH`).
* **Safe Restore (`scripts/restore_sqlite.py`):**
  **Mandatory:** Stop all Phishora/Gunicorn server processes before restoring a live database. The script rejects corrupt/missing backups (`PRAGMA integrity_check`), aborts if running server processes or active SQLite locks exist, requires `--confirm` to overwrite an existing DB, and saves a `.pre_restore_<UTC>.sqlite3` safety snapshot first:
  ```bash
  docker stop -t 15 <container_name>
  python scripts/restore_sqlite.py --source /var/lib/phishora/backups/<backup_file>.sqlite3 --target /var/lib/phishora/var/phishora_history.sqlite3 --confirm
  docker start <container_name>
  ```

## Deployment Options

* **Option A — Hugging Face Spaces (`Docker` SDK):** Set `sdk: docker`, `app_port: 7860` (`deploy/huggingface/README.md`), add `PHISHORA_SECRET_KEY` Secret, set `PHISHORA_FRAME_ANCESTORS=https://huggingface.co` if embedded in HF frames, and expect ephemeral SQLite history unless persistent Space storage is enabled.
* **Option B — Render Free (`render.yaml`):** Both the repository root `render.yaml` (`rootDir: 2 Source Code/phishora_ai`) and `2 Source Code/phishora_ai/render.yaml` target **`plan: free`** (`512 MB RAM`, `0.1 CPU`, ephemeral disk) with Docker runtime, `healthCheckPath: /health`, `1` Gunicorn worker (`--workers ${WEB_CONCURRENCY:-1} --threads 4`), generated `PHISHORA_SECRET_KEY`, `PHISHORA_DB=/app/var/phishora_history.sqlite3` (temporary per uptime), `PHISHORA_RATE_LIMIT=20` (`20 req/min` per IP), `PHISHORA_TRUST_PROXY=1`, and `PHISHORA_CORS_ORIGINS=https://abhaykumarbadam.github.io`. Idle services suspend after `15` minutes and take ~`50–60 s` on cold wake-up; the frontend uses a `65,000 ms` request timeout (`REQUEST_TIMEOUT_MS`) and a silent non-blocking `/health` warm-up request on initial page load.

## Split Static Frontend Deployment (GitHub Pages -> Render HTTPS)

* Generate subpath-safe static assets into root `frontend-dist/` via:
  ```bash
  python "2 Source Code/phishora_ai/scripts/build_static_frontend.py" --api-base-url https://<your-render-service>.onrender.com
  ```
* `frontend-dist/static/js/apiConfig.js` stores the single central `PHISHORA_API_BASE_URL` setting. `.github/workflows/deploy.yml` validates `frontend-dist/` relative links and publishes **only** `frontend-dist/` via official GitHub Pages Actions.
* In public mode (`PHISHORA_PUBLIC=1`), `/api/history` stays disabled (`404`) so other visitors' SQLite records are never exposed cross-origin; active-tab scans appear live inside the visitor's browser session.
* **Option C — Generic Docker / Dedicated Native Linux VPS:** Build/run the image (`-v /var/lib/phishora/var:/app/var -p 127.0.0.1:7860:7860`), inject `PHISHORA_SECRET_KEY`, place behind HTTPS `Caddy`/`nginx`, and complete `native_linux_validation_checklist.md` before declaring native host verification complete. *(Note: Native Linux VM verification has not yet been executed; see Phase D5.3 audit notes regarding the separate pending `phishora/investigator.py:251` fix required for live public-mode Stage 2 fetches.)*

## Rollback Instructions

1. **Application / Image Rollback:** Redeploy or re-tag the previous known-good Docker image tag (or Git commit) and restart the container cleanly via `docker stop -t 15` -> `docker run` / compose up, then re-check `GET /health`. Dynamic browser rendering (`PHISHORA_DYNAMIC_RENDER`) remains unintegrated and disabled.
2. **Database Rollback:** Stop the running application (`docker stop -t 15 <container>`), restore either the pre-upgrade timestamped backup or the automatic `.pre_restore_*.sqlite3` snapshot using `scripts/restore_sqlite.py --confirm`, verify `integrity_check=ok`, and restart the container.

## Verification & Browser-Only Demo

* `GET /health` returns `200 {"status": "ok", "version": "1.0.0"}`.
* `POST /api/analyze` with `{"url": "http://paypal.com.account-verify.secure-login.tk/webscr", "deep": "never"}` returns `"verdict": "Phishing"`.
* `browser_demo/` remains a static client-side Stage 1 URL+TreeSHAP demo with no backend page inspection.
