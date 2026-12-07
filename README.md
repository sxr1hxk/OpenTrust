# OpenTrust

**Open-source, explainable threat-intelligence infrastructure.**

OpenTrust helps teams collect, normalize, investigate and share security indicators—domains, URLs, IP addresses, email addresses and file hashes—while preserving evidence provenance. It is a foundation intended to grow from a local analyst tool into collaborative intelligence infrastructure.

> **Status:** 0.1.0 early development. A heuristic score is a triage signal, not proof of malicious activity. Do not use it as the sole basis for blocking or accusing anyone.

## Working capabilities

- REST API for indicator submission, lookup, listing and bounded batch ingestion.
- SQLite persistence with WAL mode and parameterized SQL.
- Canonicalization and validation for domain, URL, IP, email and SHA-256 indicators.
- Explainable deterministic triage score with human-readable reasons.
- Append-only evidence records: source, confidence, tags, timestamp and optional reference/note.
- Optional API-key protection for writes and admin-key protection for admin endpoint.
- CLI, Dockerfile, OpenAPI docs and CI workflow (Ruff + tests on Python 3.11/3.12 + Docker image build).

## Quickstart

Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
export OPENTRUST_API_KEY='replace-with-a-long-random-secret'
uvicorn opentrust.api:app --reload
```

Open http://127.0.0.1:8000/docs.

```bash
curl -X POST http://127.0.0.1:8000/v1/indicators \
 -H 'content-type: application/json' -H 'x-api-key: replace-with-a-long-random-secret' \
 -d '{"type":"domain","value":"example.invalid","source":"analyst","confidence":0.7,"tags":["phishing"]}'
```

The reserved `.invalid` domain is documentation-only.

## CLI

```bash
opentrust add domain example.invalid --source analyst --confidence 0.7 --tag phishing
opentrust lookup domain example.invalid
opentrust list --limit 20
```

Set `OPENTRUST_URL` and `OPENTRUST_API_KEY` to target a remote API.

## API

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Health check |
| `POST /v1/indicators` | Add evidence for an indicator |
| `POST /v1/indicators/batch` | Add up to 100 indicators |
| `GET /v1/indicators` | List indicators |
| `GET /v1/indicators/{type}/{value}` | Indicator and evidence detail (URL values may contain encoded slashes) |
| `GET /admin/stats` | Admin-key protected summary |
| `GET /docs` | Interactive OpenAPI docs |

## Tests

```bash
ruff check opentrust tests
pytest
```

CI runs the lint and test suite on Python 3.11 and 3.12 and builds the Docker image.

## Configuration

- `OPENTRUST_DATABASE`: SQLite path (default `./opentrust.db`).
- `OPENTRUST_API_KEY`: write-route key. Configure it for production.
- `OPENTRUST_ADMIN_KEY`: separate admin key.
- `OPENTRUST_URL`: CLI server URL (default localhost).

## Principles

1. Evidence before verdicts; scores include explanations.
2. Provenance is part of the data model.
3. Confidence is bounded input, not truth.
4. Safe by default: no URL fetching, active scanning, payload execution or auto-blocking.
5. Storage and scoring should remain replaceable.

## Roadmap

- [ ] PostgreSQL backend and migrations
- [ ] STIX 2.1 and MISP feed adapters
- [ ] Relationship graph and investigation cases
- [ ] Signed feed exports and webhook delivery
- [ ] Multi-tenant RBAC and audit retention
- [ ] TypeScript and Go SDKs
- [ ] Benchmark corpus and score calibration

See [architecture](docs/architecture.md), [scoring](docs/scoring.md), [contributing](CONTRIBUTING.md) and [security](SECURITY.md).

## Production note

This release is a single-node SQLite starter, not a hardened multi-tenant service. For deployment, use TLS, managed secrets, network restrictions, backups, rate limiting and an authenticated gateway. Do not expose an unconfigured instance publicly.

## License

MIT.
