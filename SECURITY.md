# Security policy

Do not disclose exploitable vulnerabilities in public issues. Use GitHub private vulnerability reporting for this repository, if enabled, or contact maintainers privately through GitHub.

Include affected version/commit, impact, reproduction steps and mitigation. Do not include real victim data.

## Automated security checks

GitHub Actions runs CodeQL static analysis and Dependabot proposes dependency and GitHub Actions updates. These checks reduce risk but do not replace independent review, penetration testing, or a vulnerability response process.

## Deployment

- Set `OPENTRUST_ENV=production` and four independent secrets of at least 32 ASCII characters: `OPENTRUST_API_KEY`, `OPENTRUST_READ_API_KEY`, `OPENTRUST_ADMIN_KEY`, and `OPENTRUST_AUDIT_SIGNING_KEY`. Keep the audit-signing key outside the database host where possible.
- Never enable `OPENTRUST_ALLOW_INSECURE_WRITES` in production.
- Production mode disables Swagger, ReDoc and OpenAPI endpoints.
- Put the service behind TLS and an authenticated, rate-limiting reverse proxy; see `deploy/nginx.conf.example`.
- Restrict network access and back up the database.
- Treat indicator values, notes and references as potentially sensitive.
- The current SQLite release is not a hardened multi-tenant deployment. Unverified source labels receive no trust weighting; feed credentials bind authenticated source IDs and the trusted-source allowlist controls scoring. It has only an in-process single-worker rate limiter, not shared/distributed rate-limit state. It has no web UI for key management, scheduled feed ingestion, tenant isolation/end-user accounts, retention/deletion controls, automated off-host audit-checkpoint export/retention or off-host backup retention. Managed API keys can be created, listed and revoked through admin endpoints. Creation responses use `Cache-Control: no-store`; the raw secret is never included in later key listings or audit events. The backup script does retain a configurable number of local snapshots. Feed-specific credentials can be configured through `OPENTRUST_FEED_KEYS` or created as managed `feed` API keys; trusted scoring is restricted to authenticated feed IDs explicitly listed in `OPENTRUST_TRUSTED_SOURCES`. The admin audit endpoint verifies the local hash chain and evidence/indicator digests. HMAC-signed checkpoints can be exported and later verified against the database; export them regularly to immutable/off-host storage. A rollback after the most recent checkpoint cannot be detected until a later checkpoint exists. Version-2 audit rows are reported as unbound to evidence contents.
