import pytest
from opentrust.normalization import normalize
from opentrust.scoring import score
from opentrust.store import Store

def test_domain(): assert normalize("domain","ExAmPle.COM.")=="example.com"
def test_ip():
    assert normalize("ipv4","127.0.0.1")=="127.0.0.1"
    with pytest.raises(ValueError): normalize("ipv4","not-ip")
def test_url_credentials_rejected():
    with pytest.raises(ValueError): normalize("url","https://u:p@example.com/")
def test_sha256(): assert normalize("sha256","A"*64)=="a"*64
def test_score_explains():
    r=score([{"confidence":.8,"source":"trusted-feed","tags":["phishing"]}])
    assert r["score"]>0 and any("high-risk" in x for x in r["reasons"])
    assert "triage only" in r["reasons"][-1]
def test_evidence_is_appended(tmp_path):
    s=Store(str(tmp_path/"test.db"))
    a=s.upsert("domain","example.com","manual",.4,[])
    b=s.upsert("domain","example.com","feed",.8,["phishing"])
    assert a["id"]==b["id"] and len(b["evidence"])==2
