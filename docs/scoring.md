# Scoring model

The 0.1.0 score is a deterministic prioritization aid, not a probability. Each evidence item contributes 20 × confidence. A 1.25 multiplier is applied only when its source exactly matches an operator-configured entry in `OPENTRUST_TRUSTED_SOURCES`. A client-provided source label alone is never trusted. High-risk tags (phishing, malware, credential-theft, fraud) add 12 points; mitigating tags (benign, false-positive, allowlisted) subtract 18. The sum is clamped to 0–100.

Levels: low (<20), medium (20–49.9), high (50–74.9), critical (75–100).

Confidence and tags remain reporter-supplied and unverified. The trusted-source allowlist is meaningful only when source identity is authenticated by a trusted ingestion path outside this API. Never automate punitive action from this score. Operational use needs source reputation, deduplication, temporal decay, calibration datasets and analyst feedback.
