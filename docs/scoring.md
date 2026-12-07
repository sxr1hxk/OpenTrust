# Scoring model

The 0.1.0 score is a deterministic prioritization aid, not a probability. Each evidence item contributes 20 × confidence. Source labels are provenance metadata only and never receive a trust multiplier in the application: the current API has no source-specific credential binding, so trusting a client-supplied label would be spoofable. High-risk tags (phishing, malware, credential-theft, fraud) add 12 points; mitigating tags (benign, false-positive, allowlisted) subtract 18. The sum is clamped to 0–100.

Levels: low (<20), medium (20–49.9), high (50–74.9), critical (75–100).

Confidence and tags remain reporter-supplied and unverified. Trusted-source weighting is intentionally disabled until source identity can be bound to independently authenticated feed credentials. Never automate punitive action from this score. Operational use needs source reputation, deduplication, temporal decay, calibration datasets and analyst feedback.
