# Architecture

The 0.1.0 release is a deliberately small, auditable vertical slice.

```text
Clients / CLI -> FastAPI + auth -> normalization -> SQLite repository
                                      |               |-- indicators
                                      |               \-- append-only evidence
                                      \-> deterministic scoring + explanations
```

An indicator is unique by normalized (type,value). Each report appends evidence with source, confidence, tags, optional reference/note and timestamps. A score is recomputed from evidence and stored for convenient filtering.

## Trust boundaries

- Submitted URLs are never fetched; domains are never resolved.
- Normalization is pure and has no network access.
- SQL values are passed as bound parameters.
- Write routes accept an API key when configured; production must configure it.
- Scores are heuristics, not calibrated probabilities or proof.

## Current limitations

Single-node SQLite with schema version 1 tracked in `PRAGMA user_version`; schema changes must be delivered as explicit forward migrations. No tenant/user model, no deletion or retention API, no external feed ingestion and no relationship graph. These are explicit roadmap items, not claimed features.
