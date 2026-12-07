"""Explainable triage heuristics, not a probability or verdict."""
def score(evidence:list[dict])->dict:
    total=0.0; reasons=[]
    for e in evidence:
        c=max(0.0,min(1.0,float(e.get("confidence",.5))))
        source=str(e.get("source","unknown")).lower()
        tags={str(t).lower() for t in e.get("tags",[])}
        contribution=20*c
        if source in {"trusted-feed","verified-feed"}:
            contribution*=1.25; reasons.append(f"Evidence reported by {source}")
        if tags & {"phishing","malware","credential-theft","fraud"}:
            contribution+=12; reasons.append("Evidence includes a high-risk threat tag")
        if tags & {"benign","false-positive","allowlisted"}:
            contribution-=18; reasons.append("Evidence includes a mitigating tag")
        total+=contribution
    value=round(max(0,min(100,total)),1)
    level="low" if value<20 else "medium" if value<50 else "high" if value<75 else "critical"
    if not evidence: reasons.append("No evidence recorded")
    reasons=list(dict.fromkeys(reasons))
    reasons.append("Heuristic triage only; verify evidence before action")
    return {"score":value,"level":level,"reasons":reasons}
