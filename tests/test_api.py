import pytest
from fastapi.testclient import TestClient

from opentrust.api import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENTRUST_DATABASE", str(tmp_path / "api.db"))
    monkeypatch.delenv("OPENTRUST_API_KEY", raising=False)
    monkeypatch.delenv("OPENTRUST_ADMIN_KEY", raising=False)
    monkeypatch.delenv("OPENTRUST_READ_API_KEY", raising=False)
    monkeypatch.delenv("OPENTRUST_AUDIT_SIGNING_KEY", raising=False)
    monkeypatch.delenv("OPENTRUST_FEED_KEYS", raising=False)
    monkeypatch.delenv("OPENTRUST_TRUSTED_SOURCES", raising=False)
    monkeypatch.delenv("OPENTRUST_ENV", raising=False)
    monkeypatch.setenv("OPENTRUST_ALLOW_INSECURE_WRITES", "true")
    with TestClient(app) as test_client:
        yield test_client


def test_health(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["cache-control"] == "no-store"
    assert client.get("/readyz").json() == {"status": "ready", "database": "ok"}


def test_read_key_is_enforced_when_configured(client, monkeypatch):
    monkeypatch.setenv("OPENTRUST_READ_API_KEY", "read-secret")
    assert client.get("/v1/indicators").status_code == 401
    assert client.get("/v1/indicators", headers={"x-api-key": "read-secret"}).status_code == 200


def test_production_configuration_fails_closed(client, monkeypatch):
    from opentrust.api import _validate_production_config
    monkeypatch.setenv("OPENTRUST_ENV", "production")
    monkeypatch.delenv("OPENTRUST_ALLOW_INSECURE_WRITES", raising=False)
    monkeypatch.setenv("OPENTRUST_API_KEY", "a1b2c3d4e5f60789" * 3)
    monkeypatch.setenv("OPENTRUST_READ_API_KEY", "b2c3d4e5f60789a1" * 3)
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", "c3d4e5f60789a1b2" * 3)
    monkeypatch.setenv("OPENTRUST_AUDIT_SIGNING_KEY", "d4e5f60789a1b2c3" * 3)
    _validate_production_config()
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", "b2c3d4e5f60789a1" * 3)
    with pytest.raises(RuntimeError, match="distinct"):
        _validate_production_config()
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", " " + "d" * 40)
    with pytest.raises(RuntimeError, match="32 characters"):
        _validate_production_config()
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", "c3d4e5f60789a1b2" * 3)
    monkeypatch.setenv("OPENTRUST_ALLOW_INSECURE_WRITES", "true")
    with pytest.raises(RuntimeError, match="forbidden"):
        _validate_production_config()
    monkeypatch.delenv("OPENTRUST_ALLOW_INSECURE_WRITES")
    monkeypatch.setenv("OPENTRUST_API_KEY", "REPLACE_WITH_A_RANDOM_SECRET_VALUE_LONGER_THAN_32")
    with pytest.raises(RuntimeError, match="placeholders"):
        _validate_production_config()


def test_writes_fail_closed_without_key_or_explicit_dev_override(client, monkeypatch):
    monkeypatch.delenv("OPENTRUST_ALLOW_INSECURE_WRITES")
    response = client.post("/v1/indicators", json={
        "type": "domain", "value": "api-test.invalid", "source": "test",
    })
    assert response.status_code == 503


def test_write_key_is_enforced_when_configured(client, monkeypatch):
    monkeypatch.setenv("OPENTRUST_API_KEY", "secret")
    data = {"type": "domain", "value": "api-test.invalid", "source": "test"}
    assert client.post("/v1/indicators", json=data).status_code == 401
    response = client.post("/v1/indicators", json=data, headers={"x-api-key": "secret"})
    assert response.status_code == 201
    assert response.json()["evidence"][0]["source"] == "test"


def test_unknown_payload_fields_are_rejected(client):
    response = client.post("/v1/indicators", json={
        "type": "domain", "value": "example.com", "source": "test", "confidnce": 0.9,
    })
    assert response.status_code == 422


def test_oversized_tag_is_rejected(client):
    response = client.post("/v1/indicators", json={
        "type": "domain", "value": "example.com", "source": "test", "tags": ["x" * 65],
    })
    assert response.status_code == 422


def test_invalid_payload_is_rejected(client):
    response = client.post("/v1/indicators", json={
        "type": "domain", "value": "bad..domain", "source": "test",
    })
    assert response.status_code == 422


def test_blank_source_is_rejected(client):
    response = client.post("/v1/indicators", json={
        "type": "domain", "value": "example.com", "source": "  ",
    })
    assert response.status_code == 422


def test_batch_returns_partial_success(client):
    response = client.post("/v1/indicators/batch", json=[
        {"type": "domain", "value": "good.invalid", "source": "test"},
        {"type": "domain", "value": "bad..invalid", "source": "test"},
    ])
    assert response.status_code == 200
    assert response.json()["accepted"] == 1
    assert response.json()["rejected"] == 1
    assert response.json()["errors"][0]["index"] == 1


def test_batch_limit_is_enforced(client):
    items = [{"type": "domain", "value": f"host-{i}.invalid", "source": "test"}
             for i in range(101)]
    assert client.post("/v1/indicators/batch", json=items).status_code == 422


def test_lookup_and_list(client):
    client.post("/v1/indicators", json={
        "type": "domain", "value": "Example.COM", "source": "test",
    })
    assert client.get("/v1/indicators/domain/example.com").status_code == 200
    listing = client.get("/v1/indicators?kind=domain")
    assert listing.status_code == 200
    assert len(listing.json()["items"]) == 1


def test_url_indicator_lookup_accepts_slashes(client):
    from urllib.parse import quote

    client.post("/v1/indicators", json={
        "type": "url", "value": "https://example.com/path", "source": "test",
    })
    response = client.get(
        f"/v1/indicators/url/{quote('https://example.com/path', safe='')}"
    )
    assert response.status_code == 200
    assert response.json()["value"] == "https://example.com/path"


def test_lookup_normalizes_indicator_type_whitespace(client):
    client.post("/v1/indicators", json={
        "type": "domain", "value": "example.com", "source": "test",
    })
    response = client.get("/v1/indicators/%20DOMAIN%20/example.com")
    assert response.status_code == 200


def test_missing_indicator_returns_404(client):
    assert client.get("/v1/indicators/domain/missing.invalid").status_code == 404


def test_admin_stats_requires_admin_key(client, monkeypatch):
    assert client.get("/admin/stats").status_code == 403
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", "admin-secret")
    response = client.get("/admin/stats", headers={"x-admin-key": "admin-secret"})
    assert response.status_code == 200
    assert response.json() == {"indicators": 0}



def test_admin_audit_is_protected_and_does_not_expose_api_keys(client, monkeypatch):
    write_key = "audit-write-secret"
    admin_key = "audit-admin-secret"
    monkeypatch.setenv("OPENTRUST_API_KEY", write_key)
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", admin_key)
    payload = {"type": "domain", "value": "audit-test.invalid", "source": "test"}
    created = client.post(
        "/v1/indicators", json=payload, headers={"X-API-Key": write_key}
    )
    assert created.status_code == 201
    assert client.get("/admin/audit").status_code == 403
    response = client.get("/admin/audit", headers={"X-Admin-Key": admin_key})
    assert response.status_code == 200
    body = response.json()
    assert body["integrity"]["valid"] is True
    assert body["integrity"]["complete"] is True
    assert body["integrity"]["unbound_events"] == 0
    assert body["integrity"]["checked"] == 1
    actor = body["events"][0]["actor"]
    assert actor.startswith("key:")
    assert write_key not in actor
    assert body["events"][0]["details"]["type"] == "domain"



def test_feed_key_binds_evidence_source_and_actor(client, monkeypatch):
    feed_key = "feed-secret-0123456789-abcdefghijklmnopqrstuvwxyz"
    admin_key = "audit-admin-secret"
    monkeypatch.setenv("OPENTRUST_FEED_KEYS", '{"verified-feed":"' + feed_key + '"}')
    monkeypatch.setenv("OPENTRUST_TRUSTED_SOURCES", "verified-feed")
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", admin_key)

    payload = {"type": "domain", "value": "feed-test.invalid", "source": "verified-feed"}
    created = client.post(
        "/v1/indicators", json=payload, headers={"X-API-Key": feed_key}
    )
    assert created.status_code == 201
    evidence = created.json()["evidence"][0]
    assert evidence["source"] == "verified-feed"
    assert evidence["source_verified"] is True

    mismatch = client.post(
        "/v1/indicators",
        json={"type": "domain", "value": "spoof-test.invalid", "source": "attacker"},
        headers={"X-API-Key": feed_key},
    )
    assert mismatch.status_code == 403

    batch = client.post(
        "/v1/indicators/batch",
        json=[
            {"type": "domain", "value": "wrong-feed.invalid", "source": "attacker"},
            {"type": "domain", "value": "valid-feed.invalid", "source": "verified-feed"},
        ],
        headers={"X-API-Key": feed_key},
    )
    assert batch.status_code == 200
    assert batch.json()["accepted"] == 1
    assert batch.json()["rejected"] == 1

    audit = client.get("/admin/audit", headers={"X-Admin-Key": admin_key}).json()
    assert audit["integrity"]["valid"] is True
    assert audit["events"][0]["actor"] == "feed:verified-feed"
    assert audit["events"][0]["details"]["evidence_digest_version"] == 2


def test_global_write_key_cannot_claim_verified_feed_source(client, monkeypatch):
    monkeypatch.setenv("OPENTRUST_API_KEY", "manual-write-key")
    monkeypatch.setenv("OPENTRUST_TRUSTED_SOURCES", "verified-feed")
    payload = {"type": "domain", "value": "spoofed-feed.invalid", "source": "verified-feed"}
    response = client.post(
        "/v1/indicators", json=payload, headers={"X-API-Key": "manual-write-key"}
    )
    assert response.status_code == 201
    evidence = response.json()["evidence"][0]
    assert evidence["source_verified"] is False
    assert not any("trusted source" in reason for reason in response.json()["assessment"]["reasons"])


def test_production_feed_credentials_must_be_valid_and_trusted_sources_configured(client, monkeypatch):
    from opentrust.api import _validate_production_config

    monkeypatch.setenv("OPENTRUST_ENV", "production")
    monkeypatch.delenv("OPENTRUST_ALLOW_INSECURE_WRITES", raising=False)
    monkeypatch.setenv("OPENTRUST_API_KEY", "a1b2c3d4e5f60789" * 3)
    monkeypatch.setenv("OPENTRUST_READ_API_KEY", "b2c3d4e5f60789a1" * 3)
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", "c3d4e5f60789a1b2" * 3)
    monkeypatch.setenv("OPENTRUST_AUDIT_SIGNING_KEY", "d4e5f60789a1b2c3" * 3)
    monkeypatch.setenv("OPENTRUST_FEED_KEYS", '{"verified-feed":"short"}')
    with pytest.raises(RuntimeError, match="feed secrets"):
        _validate_production_config()

    feed_key = "feed-secret-0123456789-abcdefghijklmnopqrstuvwxyz"
    monkeypatch.setenv("OPENTRUST_FEED_KEYS", '{"verified-feed":"' + feed_key + '"}')
    monkeypatch.setenv("OPENTRUST_TRUSTED_SOURCES", "verified-feed")
    _validate_production_config()

    monkeypatch.setenv("OPENTRUST_TRUSTED_SOURCES", "unknown-feed")
    _validate_production_config()
    monkeypatch.setenv("OPENTRUST_TRUSTED_SOURCES", "invalid feed id")
    with pytest.raises(RuntimeError, match="trusted source IDs"):
        _validate_production_config()



def test_api_rate_limit_returns_429_and_preserves_health_checks(client):
    from opentrust.ratelimit import RateLimiter

    client.app.state.rate_limiter = RateLimiter(limit=1, window_seconds=60, max_clients=10)
    first = client.get("/v1/indicators")
    assert first.status_code == 200
    second = client.get("/v1/indicators")
    assert second.status_code == 429
    assert second.headers["retry-after"]
    assert second.json() == {"detail": "rate limit exceeded"}
    assert client.get("/healthz").status_code == 200


def test_metrics_endpoint_requires_admin_and_exposes_request_metrics(client, monkeypatch):
    client.get("/healthz")
    assert client.get("/metrics").status_code == 403
    admin_key = "metrics-admin-secret"
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", admin_key)
    response = client.get("/metrics", headers={"X-Admin-Key": admin_key})
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/plain")
    assert "opentrust_http_requests_total" in response.text
    assert '/healthz' in response.text



def test_signed_audit_checkpoint_detects_database_rollback(client, monkeypatch):
    import sqlite3

    signing_key = "checkpoint-signing-secret-0123456789-abcdefghijklmnopqrstuvwxyz"
    admin_key = "checkpoint-admin-secret"
    monkeypatch.setenv("OPENTRUST_AUDIT_SIGNING_KEY", signing_key)
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", admin_key)
    created = client.post(
        "/v1/indicators",
        json={"type": "domain", "value": "checkpoint.invalid", "source": "test"},
    )
    assert created.status_code == 201

    headers = {"X-Admin-Key": admin_key}
    checkpoint_response = client.get("/admin/audit/checkpoint", headers=headers)
    assert checkpoint_response.status_code == 200
    checkpoint = checkpoint_response.json()
    assert checkpoint["algorithm"] == "HMAC-SHA256"
    assert len(checkpoint["signature"]) == 64

    verified = client.post(
        "/admin/audit/checkpoint/verify", json=checkpoint, headers=headers
    )
    assert verified.status_code == 200
    assert verified.json()["matches"] is True

    forged = checkpoint | {"event_hash": "0" * 64}
    assert client.post(
        "/admin/audit/checkpoint/verify", json=forged, headers=headers
    ).status_code == 400

    database_path = client.app.state.store.path
    with sqlite3.connect(database_path) as db:
        db.execute("DROP TRIGGER audit_events_no_delete")
        db.execute("DELETE FROM audit_events")
    rolled_back = client.post(
        "/admin/audit/checkpoint/verify", json=checkpoint, headers=headers
    )
    assert rolled_back.status_code == 200
    assert rolled_back.json()["signature_valid"] is True
    assert rolled_back.json()["checkpoint_present"] is False
    assert rolled_back.json()["matches"] is False


def test_signed_audit_checkpoint_requires_signing_secret(client, monkeypatch):
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", "checkpoint-admin-secret")
    monkeypatch.delenv("OPENTRUST_AUDIT_SIGNING_KEY", raising=False)
    response = client.get(
        "/admin/audit/checkpoint", headers={"X-Admin-Key": "checkpoint-admin-secret"}
    )
    assert response.status_code == 503


def test_managed_api_key_roles_feed_binding_and_revocation(client, monkeypatch):
    admin_key = "managed-key-admin-secret"
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", admin_key)
    monkeypatch.setenv("OPENTRUST_TRUSTED_SOURCES", "trusted-feed")
    admin_headers = {"X-Admin-Key": admin_key}

    read_created = client.post(
        "/admin/api-keys", json={"name": "analyst", "role": "read"}, headers=admin_headers
    )
    assert read_created.status_code == 201
    assert read_created.headers["cache-control"] == "no-store"
    read_key = read_created.json()["api_key"]
    assert read_created.json()["role"] == "read"
    assert client.get("/v1/indicators", headers={"X-API-Key": read_key}).status_code == 200
    assert client.post(
        "/v1/indicators",
        json={"type": "domain", "value": "read-only.invalid", "source": "analyst"},
        headers={"X-API-Key": read_key},
    ).status_code == 403

    write_created = client.post(
        "/admin/api-keys", json={"name": "automation", "role": "write"}, headers=admin_headers
    )
    assert write_created.status_code == 201
    write_key = write_created.json()["api_key"]
    written = client.post(
        "/v1/indicators",
        json={"type": "domain", "value": "managed-write.invalid", "source": "manual"},
        headers={"X-API-Key": write_key},
    )
    assert written.status_code == 201
    assert written.json()["evidence"][0]["source_verified"] is False
    assert client.get("/v1/indicators", headers={"X-API-Key": write_key}).status_code == 403

    read_write_created = client.post(
        "/admin/api-keys",
        json={"name": "service", "role": "read_write"},
        headers=admin_headers,
    )
    assert read_write_created.status_code == 201
    read_write_key = read_write_created.json()["api_key"]
    assert client.get(
        "/v1/indicators", headers={"X-API-Key": read_write_key}
    ).status_code == 200
    assert client.post(
        "/v1/indicators",
        json={"type": "domain", "value": "read-write.invalid", "source": "service"},
        headers={"X-API-Key": read_write_key},
    ).status_code == 201

    feed_created = client.post(
        "/admin/api-keys",
        json={"name": "vendor feed", "role": "feed", "source": "trusted-feed"},
        headers=admin_headers,
    )
    assert feed_created.status_code == 201
    feed_key = feed_created.json()["api_key"]
    feed_written = client.post(
        "/v1/indicators",
        json={
            "type": "domain",
            "value": "managed-feed.invalid",
            "source": "trusted-feed",
            "confidence": 0.9,
            "tags": ["phishing"],
        },
        headers={"X-API-Key": feed_key},
    )
    assert feed_written.status_code == 201
    assert feed_written.json()["evidence"][0]["source_verified"] is True
    assert client.get(
        "/v1/indicators", headers={"X-API-Key": feed_key}
    ).status_code == 403
    assert any(
        "configured trusted source" in reason
        for reason in feed_written.json()["assessment"]["reasons"]
    )
    assert client.post(
        "/v1/indicators",
        json={"type": "domain", "value": "feed-spoof.invalid", "source": "attacker"},
        headers={"X-API-Key": feed_key},
    ).status_code == 403

    admin_created = client.post(
        "/admin/api-keys", json={"name": "secondary-admin", "role": "admin"},
        headers=admin_headers,
    )
    assert admin_created.status_code == 201
    managed_admin_key = admin_created.json()["api_key"]
    listed = client.get(
        "/admin/api-keys", headers={"X-Admin-Key": managed_admin_key}
    )
    assert listed.status_code == 200
    assert all("key_hash" not in item and "api_key" not in item for item in listed.json()["items"])

    revoked = client.delete(
        f"/admin/api-keys/{write_created.json()['id']}", headers=admin_headers
    )
    assert revoked.status_code == 200
    assert client.post(
        "/v1/indicators",
        json={"type": "domain", "value": "revoked-key.invalid", "source": "manual"},
        headers={"X-API-Key": write_key},
    ).status_code == 401

    audit = client.get("/admin/audit", headers=admin_headers).json()
    assert audit["integrity"]["valid"] is True
    assert any(event["event_type"] == "api_key.created" for event in audit["events"])
    assert any(event["event_type"] == "api_key.revoked" for event in audit["events"])


def test_managed_feed_key_requires_valid_source_id(client, monkeypatch):
    admin_key = "managed-key-admin-secret"
    monkeypatch.setenv("OPENTRUST_ADMIN_KEY", admin_key)
    headers = {"X-Admin-Key": admin_key}
    missing = client.post(
        "/admin/api-keys", json={"name": "bad-feed", "role": "feed"}, headers=headers
    )
    assert missing.status_code == 422
    invalid = client.post(
        "/admin/api-keys",
        json={"name": "bad-feed", "role": "feed", "source": "not a valid source"},
        headers=headers,
    )
    assert invalid.status_code == 422
