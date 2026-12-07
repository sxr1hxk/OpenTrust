"""Explainable triage heuristics, not a probability or verdict."""
from collections.abc import Iterable


def score(evidence: list[dict], trusted_sources: Iterable[str] = ()) -> dict:
    """Only operator-configured source IDs receive the trusted-source multiplier."""
    trusted = {str(source).strip().casefold() for source in trusted_sources if str(source).strip()}
    total = 0.0
    reasons = []
    for item in evidence:
        confidence = max(0.0, min(1.0, float(item.get("confidence", 0.5))))
        source = str(item.get("source", "unknown")).strip()
        tags = {str(tag).casefold() for tag in item.get("tags", [])}
        contribution = 20 * confidence
        if item.get("source_verified") and source.casefold() in trusted:
            contribution *= 1.25
            reasons.append(f"Evidence reported by configured trusted source: {source}")
        if tags & {"phishing", "malware", "credential-theft", "fraud"}:
            contribution += 12
            reasons.append("Evidence includes a high-risk threat tag")
        if tags & {"benign", "false-positive", "allowlisted"}:
            contribution -= 18
            reasons.append("Evidence includes a mitigating tag")
        total += contribution
    value = round(max(0, min(100, total)), 1)
    level = "low" if value < 20 else "medium" if value < 50 else "high" if value < 75 else "critical"
    if not evidence:
        reasons.append("No evidence recorded")
    reasons = list(dict.fromkeys(reasons))
    reasons.append("Heuristic triage only; verify evidence before action")
    return {"score": value, "level": level, "reasons": reasons}
