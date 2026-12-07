# Architecture

The 0.1.0 release is a deliberately small, auditable vertical slice.

```text
Clients / CLI -> FastAPI + rate limit + auth -> normalization -> SQLite repository
                                      |               |-- indicators
                                      |               \-- append-only evidence
                                      \-> deterministic scoring + explanations
                                      \-> Prometheus HTTP metrics (in-memory)
```

An indicator is unique by normalized (type,value). Each report appends evidence with source, confidence, tags, optional reference/note and timestamps. A score is recomputed from evidence and stored for convenient filtering.

## Trust boundaries

- Submitted URLs are never fetched; domains are never resolved.
- Normalization is pure and has no network access.
- SQL values are passed as bound parameters.
- Write routes accept an API key when configured; production must configure it.
- Scores are heuristics, not calibrated probabilities or proof.

## Current limitations

Single-node SQLite with schema version 5 tracked in `PRAGMA user_version`; schema changes must be delivered as explicit forward migrations. Version 2 added transactional write audit events with SHA-256 hash chaining. Version 3 adds SQLite triggers that reject ordinary evidence updates/deletes and binds new audit events to hashes of the evidence payload and indicator value. Version 4 binds feed-specific credentials to immutable evidence provenance and permits trusted-source scoring only for explicitly allowlisted authenticated feeds. Version 5 adds database-backed named API keys with read, write, admin, and source-bound feed roles; only SHA-256 key hashes are stored and revocation is immediate. Legacy version-2 events are reported as unbound to evidence contents; schema-v3 events remain verifiable using their original digest format. The admin-only audit endpoint verifies the local chain. The `/admin/audit/checkpoint` endpoint signs the chain head with an independent HMAC key; `/admin/audit/checkpoint/verify` checks that a stored anchor still exists. Export checkpoints regularly to immutable/off-host storage. Rollback after the most recent checkpoint remains undetectable until another checkpoint is created. The rate limiter and Prometheus counters are process-local and must be aggregated externally for multiple workers. Managed keys provide role separation but not tenant isolation or end-user accounts. There is no deletion/retention API, scheduled feed ingestion, PostgreSQL adapter, or relationship graph. These are explicit roadmap items, not claimed features.
