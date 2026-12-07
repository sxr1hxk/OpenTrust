# OpenTrust

**A digital detective's notebook for cybersecurity.**

OpenTrust is an open-source threat-intelligence service. It helps security analysts collect clues about potentially dangerous things on the internet, keep the evidence together, and make more informed decisions about what deserves investigation.

Think of it like a detective's notebook:
- Someone reports a suspicious website, link, IP address, email address, or file fingerprint.
- OpenTrust records the indicator and the evidence that came with it.
- It organizes the information and produces an explainable triage assessment.
- A person or another security tool can look up the result and decide what to investigate next.

> **Project status:** Early-stage software (0.1.0). OpenTrust is an indicator and evidence management/triage service, not an antivirus, endpoint detection product, vulnerability scanner, or automatic malware-removal tool. A risk score is a signal for investigation—not proof that something is malicious or safe. Do not block, accuse, or take other high-impact action based only on a score.

## OpenTrust in one minute

| Concept | Technical meaning |
|---|---|
| A suspicious website or file has a name or fingerprint | An indicator of compromise (IOC), such as a domain, URL, IP address, email, or SHA-256 hash |
| Someone tells the detective why it looks suspicious | Evidence submitted with a source, confidence, tags, reference, and note |
| The detective keeps the clues in a notebook | Evidence and indicator records stored in SQLite |
| The detective helps sort clues by priority | Explainable, evidence-based triage/scoring |
| Other detectives can ask what is known | REST API and command-line interface (CLI) |
| The notebook can be backed up | SQLite backup and restore scripts |

## What can it do?

### 1. Collect indicators

OpenTrust accepts these indicator types:

- **Domain** — a website name, such as `example.com`.
- **URL** — a specific web address.
- **IP address** — an IPv4 or IPv6 network address.
- **Email** — an email address that may be associated with suspicious activity.
- **SHA-256** — a 64-character cryptographic file hash (a fingerprint of a file).

OpenTrust normalizes indicator values so that they can be stored and looked up consistently.

### 2. Keep the evidence

An indicator is a clue, not a verdict. OpenTrust stores evidence associated with indicators, including information such as:

- Source — where the report came from.
- Confidence — how confident the submitter is (between 0 and 1).
- Tags — labels that help organize reports.
- Reference — a supporting URL or external reference.
- Note — a short explanation of the report.

This helps an analyst understand *why* an indicator was reported, rather than seeing only a mysterious number.

### 3. Support explainable triage

OpenTrust provides a score/assessment to help prioritize indicators for human review. Evidence and confidence contribute to the assessment. The intention is to make triage more understandable and useful than an unexplained “bad” label.

**Important limitations:**
- A score is not a guarantee, verdict, or proof.
- A report can be wrong, outdated, duplicated, or incomplete.
- A source name supplied by an API client does not automatically make that source trusted.
- Analysts should verify important findings using independent evidence and their own procedures.

See [the scoring documentation](docs/scoring.md) for the scoring model and its current limitations.

### 4. Provide an API and CLI

Applications and analysts can submit, list, and look up indicators using the REST API or the command-line client. This makes OpenTrust usable from scripts and other security workflows.

### 5. Store data and support recovery

The current implementation uses SQLite. It includes a persistent database, readiness checks, scripts for consistent backup/restore, and schema-v5 managed role-scoped API keys, schema-v4 authenticated feed provenance, append-only evidence, and a hash-chained audit trail.

## What OpenTrust does not do

It is important to know the boundaries:

- It does **not** actively browse or scan the internet for threats.
- It does **not** execute or sandbox suspicious files.
- It does **not** inspect computers, endpoints, or network traffic.
- It does **not** automatically remove malware or block websites.
- It does **not** guarantee that an indicator is malicious or harmless.
- It does **not** currently provide a multi-tenant enterprise platform or high-availability cluster.

OpenTrust organizes and assesses submitted threat evidence. Automatic feed collection, deeper enrichment, integrations, and larger-scale deployment are future development areas.

## How it works

```text
 Analyst / script / security tool
              |
              | submit indicator + evidence
              v
        OpenTrust REST API
              |
              | validate and normalize input
              v
       Evidence and indicator store
              |
              | assess available evidence
              v
       Explainable triage result
              |
              | lookup / list / review
              v
     Analyst or connected application
```

The API validates incoming data, the application stores it in SQLite, and lookup endpoints return the stored indicator and its evidence. The assessment helps a human decide what to investigate.

## Quickstart

**Requirements:** Python 3.11 or newer.

### 1. Get the code and install it

```bash
git clone https://github.com/sxr1hxk/OpenTrust.git
cd OpenTrust

python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
```

On Windows PowerShell, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

### 2. Start the API for local development

Set a development write key and start the server:

```bash
export OPENTRUST_API_KEY='use-a-long-random-development-secret'
uvicorn opentrust.api:app --reload
```

On Windows PowerShell:

```powershell
$env:OPENTRUST_API_KEY = 'use-a-long-random-development-secret'
uvicorn opentrust.api:app --reload
```

The API is available at `http://127.0.0.1:8000`. Interactive API documentation is available at `http://127.0.0.1:8000/docs` in development mode.

For isolated local experiments only, `OPENTRUST_ALLOW_INSECURE_WRITES=true` permits writes without a key. **Never enable this on a network-accessible deployment.**

## Use the command-line interface

Examples:

```bash
# Add a domain report
opentrust add domain example.invalid --source analyst --confidence 0.7 --tag phishing

# Look up a domain
opentrust lookup domain example.invalid

# List recent indicators
opentrust list --limit 20
```

For a remote API, configure:

- `OPENTRUST_URL` — API base URL (defaults to localhost).
- `OPENTRUST_API_KEY` — write API key.
- `OPENTRUST_READ_API_KEY` — read API key when read authentication is enabled.

Use `opentrust --help` and the relevant subcommand's `--help` to see the options supported by the installed CLI version.

## REST API overview

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/healthz` | Liveness check: confirms the process is running |
| `GET` | `/readyz` | Readiness check: verifies database connectivity |
| `POST` | `/v1/indicators` | Submit an indicator and evidence |
| `POST` | `/v1/indicators/batch` | Submit a bounded batch (up to 100 indicators) |
| `GET` | `/v1/indicators` | List indicators |
| `GET` | `/v1/indicators/{type}/{value}` | Retrieve an indicator and its evidence |
| `GET` | `/admin/stats` | Retrieve administrative summary statistics |
| `GET` | `/admin/audit` | Admin-only recent write audit events and hash-chain integrity |
| `GET` | `/admin/audit/checkpoint` | Export a signed HMAC audit-chain checkpoint |
| `POST` | `/admin/audit/checkpoint/verify` | Verify a signed checkpoint against the current database |
| `GET` | `/metrics` | Admin-only Prometheus request counters and latency totals |
| `POST` | `/admin/api-keys` | Create a named role-scoped API key (secret returned once) |
| `GET` | `/admin/api-keys` | List API key metadata without secret hashes |
| `DELETE` | `/admin/api-keys/{key_id}` | Revoke a managed API key |

Write requests require authentication by default. In production, read and admin access use separate keys. The exact request and response schemas are defined by the API code; interactive API documentation is disabled in production mode.

### JSONL feed ingestion

`scripts/ingest-jsonl.py` submits newline-delimited indicator objects in batches of up to 100. It binds every record to the supplied source ID and rejects records that try to claim a different source.

```bash
export OPENTRUST_FEED_API_KEY="your-managed-feed-key"
python scripts/ingest-jsonl.py \
  --url https://opentrust.example.com \
  --source vendor-a \
  --file vendor-a.jsonl
```

Each line should be an indicator object with `type` and `value`, plus optional `confidence`, `tags`, `reference`, and `note`. Use a source-bound managed `feed` key; remote ingestion requires HTTPS. Add `vendor-a` to `OPENTRUST_TRUSTED_SOURCES` if it should receive trusted-source scoring. Schedule the command with your host's cron or systemd timer and retrieve the key from a secrets manager. The command exits nonzero on transport errors or rejected records; previously accepted batches are not rolled back, so upstream feed jobs should be safe to rerun.

## Security model

OpenTrust includes application and container-level security controls:

- Write access fails closed when a write key is not configured, unless the explicit local-development bypass is enabled.
- Production mode requires separate write, read, admin, and audit-signing secrets. The admin key bootstraps managed API-key creation.
- Production secrets must be distinct, sufficiently long, non-placeholder, and high-diversity. The audit-signing key must be stored separately from database backups.
- API key comparisons use constant-time comparison.
- Admins can create named `read`, `write`, `admin`, and source-bound `feed` keys through `/admin/api-keys`. Secrets are returned only at creation, stored as SHA-256 hashes, and can be revoked immediately. Key creation and revocation are audit logged.
  - `read`: query only; `write`: submit only; `admin`: read, write, and administer; `feed`: submit only, bound to its configured source ID.
- A bounded, thread-safe in-process sliding-window limiter returns HTTP 429 with `Retry-After`; health and readiness checks are exempt. The Nginx example adds an edge limit as a second layer.
- An admin-protected `/metrics` endpoint exposes Prometheus-format HTTP request counts and latency totals. Counters are in memory and reset on process restart; scrape each worker separately or use shared telemetry for multi-instance deployments.
- Request models reject unexpected fields and apply input size and batch limits.
- Optional feed-specific credentials bind each feed key to its configured source ID; a feed cannot submit evidence under another source name. Only authenticated feeds listed in `OPENTRUST_TRUSTED_SOURCES` can receive trusted-source weighting.
- Successful writes append an audit event in the same database transaction. Evidence and audit rows reject ordinary updates/deletes, and each new audit event binds a digest of its evidence payload and indicator value. The admin-only `/admin/audit` endpoint verifies the local SHA-256 hash chain; actor identifiers are one-way API-key fingerprints, never raw keys. Legacy schema-v2 audit events remain chain-verifiable but are reported as unbound to the evidence payload.
- `/admin/audit/checkpoint` signs the chain head with `OPENTRUST_AUDIT_SIGNING_KEY`; `/admin/audit/checkpoint/verify` checks the signature and confirms that the anchored event still exists. Export checkpoints regularly and keep them in storage outside the application/database host. Store the signing key separately from the database. A checkpoint protects history up to its event ID, not events created after the most recent export.
- Production mode disables the interactive documentation and OpenAPI endpoints.
- The production Compose setup binds the service to loopback, runs the container as a non-root user, uses a read-only root filesystem, drops Linux capabilities, and stores database data in a persistent volume.
- A TLS reverse-proxy example is provided in `deploy/nginx.conf.example`.

These controls reduce risk, but they do not replace a security review, TLS configuration, network controls, secret management, monitoring, or penetration testing.

## Production deployment (single node)

A hardened single-node Docker Compose configuration is provided.

1. Copy `.env.example` to `.env`.
2. Replace all example values with four independently generated, cryptographically random secrets for the write, read, admin, and audit-signing keys.
3. Start the service:

```bash
docker compose up --build -d
```

The service binds to `127.0.0.1` on the host. Put a correctly configured TLS reverse proxy in front of it before allowing remote access. Review `deploy/nginx.conf.example` and replace its sample hostname and certificate paths.

In production, set `OPENTRUST_ENV=production`. Production startup rejects missing, duplicate, weak, or placeholder secrets and disallows the insecure write bypass. Do not commit `.env`, put secrets in source control, or bake them into container images. Use a managed secret store where available.

### Backup and restore

Create a consistent SQLite backup:

```bash
scripts/backup.sh
```

The script uses SQLite’s online backup API, verifies integrity and schema version before copying the snapshot to the host, and retains the newest 30 local backups by default. Set `OPENTRUST_BACKUP_RETENTION` to change that count. Off-host replication is not automatic. Older snapshots are pruned only after the new copy succeeds; invalid retention settings stop the operation.

Restore a backup:

```bash
scripts/restore.sh backups/your-backup.db
```

Export a signed audit checkpoint and store it off-host:

```bash
sh scripts/export-audit-checkpoint.sh > backups/audit-checkpoint.json
```

Verify the stored checkpoint later:

```bash
sh scripts/verify-audit-checkpoint.sh backups/audit-checkpoint.json
```

The restore script stops and restarts the service. Keep backups off the application host as well, protect them as sensitive data, and regularly test that they can be restored.

**Deployment constraints:** This is a single-node SQLite service. Do not run multiple application replicas against the same SQLite database or expose the application port directly to the public internet. The provided Compose configuration is a hardened starting point, not a managed or high-availability deployment.

## Configuration

| Variable | Purpose |
|---|---|
| `OPENTRUST_DATABASE` | SQLite database path (default: `./opentrust.db`) |
| `OPENTRUST_API_KEY` | Write API key |
| `OPENTRUST_READ_API_KEY` | Read API key |
| `OPENTRUST_ADMIN_KEY` | Separate admin API key |
| `OPENTRUST_AUDIT_SIGNING_KEY` | Independent HMAC key for signed audit checkpoints |
| `OPENTRUST_FEED_KEYS` | Optional JSON map of feed IDs to independent write secrets |
| `OPENTRUST_TRUSTED_SOURCES` | Optional comma-separated feed IDs eligible for trusted-source weighting |
| `OPENTRUST_RATE_LIMIT_REQUESTS` | Maximum requests per client per window (default: 120) |
| `OPENTRUST_RATE_LIMIT_WINDOW_SECONDS` | Sliding-window duration in seconds (default: 60) |
| `OPENTRUST_RATE_LIMIT_MAX_CLIENTS` | Maximum client buckets held in memory (default: 10000) |
| `OPENTRUST_BACKUP_RETENTION` | Number of local backups retained by `scripts/backup.sh` (default: 30) |
| `OPENTRUST_ENV` | Set to `production` to enable strict production checks |
| `OPENTRUST_ALLOW_INSECURE_WRITES` | Local-only development bypass; never enable in production |
| `OPENTRUST_URL` | Base URL used by the CLI (default: localhost) |

Example `.env` configuration for one authenticated feed:

```dotenv
OPENTRUST_FEED_KEYS='{"vendor-a":"replace-with-a-long-random-secret"}'
OPENTRUST_TRUSTED_SOURCES=vendor-a
```

Generate a separate high-entropy secret for every feed. Only list feeds in `OPENTRUST_TRUSTED_SOURCES` after you have reviewed and chosen to trust them.

## Development and tests

Install development dependencies and run:

```bash
ruff check opentrust tests
pytest
```

CI runs on Python 3.11 and 3.12. It runs lint and tests, validates the Docker Compose configuration, builds the image, exercises production container behavior, and tests backup/restore integration. A CodeQL workflow is also configured.

## Current status and roadmap

OpenTrust is an early-stage project with a tested single-node deployment baseline. The automated checks cover core API behavior, authentication, persistence, container startup, and backup/restore. This does not mean the software has undergone an independent penetration test, production load test, or enterprise security certification.

Areas for future development include:

- PostgreSQL support and a robust database migration framework.
- Multi-user accounts, tenant isolation, and per-tenant authorization.
- A web UI for managing named API keys and their roles.
- Scheduled threat-feed ingestion and additional feed adapters.
- Shared/distributed rate-limit state for multi-worker and multi-instance deployments.
- More enrichment sources, STIX/MISP interoperability, and relationship/correlation views.
- Indicator expiration, retention policies, and lifecycle management.
- Configurable audit retention controls and managed signing-key rotation.
- Load testing, disaster-recovery exercises, and independent security assessment.

## Documentation

- [Architecture](docs/architecture.md)
- [Scoring model](docs/scoring.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT
