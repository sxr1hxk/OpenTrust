# Scoring model

The 0.1.0 score is a deterministic prioritization aid, not a probability. Each evidence item contributes 20 × confidence. Source labels are provenance metadata only. A source receives a trust multiplier only when its evidence was submitted using a feed-specific credential bound to that source ID and the source is explicitly allowlisted by the operator. High-risk tags (phishing, malware, credential-theft, fraud) add 12 points; mitigating tags (benign, false-positive, allowlisted) subtract 18. The sum is clamped to 0–100.

Levels: low (<20), medium (20–49.9), high (50–74.9), critical (75–100).

Confidence and tags remain reporter-supplied and unverified. Feed keys are configured through `OPENTRUST_FEED_KEYS` as a JSON object mapping source IDs to independent secrets. Trusted weighting requires both authenticated source binding and an explicit allowlist entry. Manual/global write keys cannot claim a verified feed identity. Never automate punitive action from this score. Operational use needs source reputation, deduplication, temporal decay, calibration datasets and analyst feedback.
