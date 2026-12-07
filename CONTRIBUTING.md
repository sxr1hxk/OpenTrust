# Contributing

Thanks for helping build OpenTrust. We prioritize correctness, provenance, safety and explainability.

## Local development

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[dev]'
pytest
ruff check opentrust tests
```

## Pull requests

- Open an issue before substantial changes.
- Include tests for behavior changes and regression fixes.
- Keep network access out of normalization and scoring code.
- Never add personal data, credentials, live malicious payloads or private indicators to fixtures.
- Explain scoring changes and false-positive/false-negative trade-offs.
- Document public API changes.

Contributions are provided under the project's MIT license.
