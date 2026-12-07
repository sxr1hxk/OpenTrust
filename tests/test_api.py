from fastapi.testclient import TestClient
from opentrust.api import app

def test_health():
    with TestClient(app) as client:
        r=client.get("/healthz")
        assert r.status_code==200 and r.json()["status"]=="ok"

def test_write_key(monkeypatch):
    monkeypatch.setenv("OPENTRUST_API_KEY","secret")
    with TestClient(app) as client:
        data={"type":"domain","value":"api-test.invalid","source":"test"}
        assert client.post("/v1/indicators",json=data).status_code==401
        r=client.post("/v1/indicators",json=data,headers={"x-api-key":"secret"})
        assert r.status_code==201
        assert r.json()["evidence"][0]["source"]=="test"
