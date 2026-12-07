# Security policy

Do not disclose exploitable vulnerabilities in public issues. Use GitHub private vulnerability reporting for this repository, if enabled, or contact maintainers privately through GitHub.

Include affected version/commit, impact, reproduction steps and mitigation. Do not include real victim data.

## Deployment

- Set strong, separate API and admin keys.
- Put the service behind TLS and an authenticated reverse proxy.
- Restrict network access and back up the database.
- Treat indicator values, notes and references as potentially sensitive.
- The current SQLite release is not a hardened multi-tenant deployment.
