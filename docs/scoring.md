# Scoring model

The 0.1.0 score is a deterministic prioritization aid, not a probability. Each evidence item contributes 20 × confidence. Trusted-feed/verified-feed sources receive a 1.25 multiplier. High-risk tags (phishing, malware, credential-theft, fraud) add 12 points; mitigating tags (benign, false-positive, allowlisted) subtract 18. Sum is clamped to 0–100.

Levels: low (<20), medium (20–49.9), high (50–74.9), critical (75–100).

Confidence is reporter-supplied and not independently verified. Source labels are not authenticated identities. Malicious reporters can submit misleading evidence. Never automate punitive action from this score. Operational use needs source reputation, deduplication, temporal decay, calibration datasets and analyst feedback.
