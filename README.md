# OpenTrust

**Open-source, explainable threat-intelligence infrastructure.**

OpenTrust is an early-stage, open-source threat-intelligence service that collects and normalizes security indicators, preserves evidence history, and provides explainable triage through an API and CLI.

> **Status:** 0.1.0 early development. Scores are triage signals, not proof of malicious activity. Never use them as the sole basis for blocking or accusing anyone.

## Capabilities

- REST API for indicator submission, lookup, listing and bounded batch ingestion.
- SQLite persistence with schema versioning, evidence history and explainable triage.
- Domain, URL, IP, email and SHA-256 normalization.
- Fail-closed write authentication by default; production mode requires separate read, write and admin secrets.
- Security response headers, non-cacheable responses and disabled interactive API docs in production mode.
- CLI, Docker, OpenAPI docs and CI on Python 3.11/3.12.

## Quickstart

Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
export OPENTRUST_API_KEY='replace-with-a-long-random-secret'
uvicorn opentrust.api:app --reload
```

Open http://127.0.0.1:8000/docs. For isolated local experiments only, set `OPENTRUST_ALLOW_INSECURE_WRITES=true` to permit writes without a key. Never enable this on a network-accessible deployment.

## Production deployment (single-node)

A hardened single-node Docker Compose baseline is provided. Copy `.env.example` to `.env`, replace all three example values with independently generated secrets, then run `docker compose up --build -d`. The service binds only to loopback (`127.0.0.1`) so a host-level TLS reverse proxy can front it. An Nginx TLS and rate-limiting example is provided at `deploy/nginx.conf.example`; replace the sample hostname and certificate paths before using it. The container uses a non-root user, read-only root filesystem, dropped Linux capabilities, a persistent named SQLite volume, and a database readiness health check. Run `scripts/backup.sh` for a consistent SQLite online backup and `scripts/restore.sh backups/your-backup.db` to restore one (the service is stopped and restarted automatically). Store backups off-host and regularly test restores. Do not run multiple replicas against SQLite or expose port 8000 directly to the internet.

## Production mode

Set `OPENTRUST_ENV=production`. Startup fails closed unless `OPENTRUST_API_KEY`, `OPENTRUST_READ_API_KEY`, and `OPENTRUST_ADMIN_KEY` are distinct, at least 32 characters, contain no whitespace, and are not obvious placeholders or low-diversity strings. Generate each independently with a cryptographically secure generator; the example `.env` values are intentionally rejected. The insecure write bypass is forbidden. Swagger, ReDoc and OpenAPI endpoints are disabled in production. Use a managed secret store; never commit secrets or bake them into images.

This does not replace TLS, a rate-limiting reverse proxy/API gateway, network isolation, monitoring, tested backups and restore drills. The service remains single-node SQLite and is not yet a hardened multi-tenant platform.

## CLI

```bash
opentrust add domain example.invalid --source analyst --confidence 0.7 --tag phishing
opentrust lookup domain example.invalid
opentrust list --limit 20
```

Set `OPENTRUST_URL`, `OPENTRUST_API_KEY`, and (when read auth is enabled) `OPENTRUST_READ_API_KEY` to target a remote API.

## API

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Process liveness check |
| `GET /readyz` | Database readiness check |
| `POST /v1/indicators` | Add evidence (API key required by default) |
| `POST /v1/indicators/batch` | Add up to 100 indicators |
| `GET /v1/indicators` | List indicators |
| `GET /v1/indicators/{type}/{value}` | Indicator and evidence detail |
| `GET /admin/stats` | Admin-key protected summary |
| `GET /docs` | Interactive API docs |

## Configuration

- `OPENTRUST_DATABASE`: SQLite path (default `./opentrust.db`).
- `OPENTRUST_API_KEY`: write key; required in production.
- `OPENTRUST_READ_API_KEY`: read key; required in production.
- `OPENTRUST_ENV=production`: enables strict startup checks and disables interactive API documentation.
- `OPENTRUST_ALLOW_INSECURE_WRITES=true`: local-only development bypass; never use in deployment.
- `OPENTRUST_ADMIN_KEY`: separate admin key.
- `OPENTRUST_URL`: CLI server URL (default localhost).

## Checks

```bash
ruff check opentrust tests
pytest
```

CI runs both Python versions, lint/tests, validates the Compose configuration and builds the Docker image.

## Roadmap

PostgreSQL and migrations; STIX/MISP adapters; relationship graph; signed feed exports; webhooks; multi-tenant RBAC; SDKs; benchmark and calibration.

See [architecture](docs/architecture.md), [scoring](docs/scoring.md), [contributing](CONTRIBUTING.md) and [security](SECURITY.md).

## Production note

This remains an early-development, single-node SQLite service. It has no PostgreSQL HA, migration framework, tenant isolation, per-user RBAC, per-source feed credentials, built-in rate limiting, retention controls, audit-log export, or verified backup/restore automation. Production mode adds application-level guardrails but is not a security certification. Deploy behind TLS, an authenticated and rate-limiting gateway, network restrictions, managed secrets, monitoring, and tested backups.

MIT license.
