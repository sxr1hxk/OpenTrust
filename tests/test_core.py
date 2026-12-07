import pytest

from opentrust.normalization import normalize
from opentrust.scoring import score
from opentrust.store import Store


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        ("domain", "ExAmPle.COM.", "example.com"),
        ("domain", "bücher.example", "xn--bcher-kva.example"),
        ("ipv4", "127.0.0.1", "127.0.0.1"),
        ("ipv6", "2001:0db8::1", "2001:db8::1"),
        ("url", "HTTPS://Example.COM:443/path#fragment", "https://example.com/path"),
        ("url", "http://[2001:db8::1]:8080", "http://[2001:db8::1]:8080/"),
        ("email", "User@EXAMPLE.COM", "User@example.com"),
        ("sha256", "A" * 64, "a" * 64),
    ],
)
def test_normalization(kind, value, expected):
    assert normalize(kind, value) == expected


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        ("domain", ""), ("domain", "-bad.example"), ("domain", "bad..example"),
        ("ipv4", "not-ip"), ("ipv4", "::1"), ("ipv6", "127.0.0.1"),
        ("url", "javascript:alert(1)"), ("url", "https://user:pass@example.com"),
        ("url", "https://example.com:99999"), ("email", "not-an-email"),
        ("sha256", "abc"), ("unknown", "value"),
    ],
)
def test_invalid_indicators_are_rejected(kind, value):
    with pytest.raises(ValueError):
        normalize(kind, value)


def test_control_characters_are_rejected():
    with pytest.raises(ValueError):
        normalize("domain", "example.com\n")


def test_score_does_not_trust_client_supplied_source_label():
    evidence = [{
        "confidence": 0.8,
        "source": "trusted-feed",
        "source_verified": True,
        "tags": ["phishing"],
    }]
    ordinary = score(evidence)
    trusted = score(evidence, trusted_sources={"trusted-feed"})
    assert trusted["score"] > ordinary["score"]
    assert not any("trusted source" in reason for reason in ordinary["reasons"])
    assert any("configured trusted source" in reason for reason in trusted["reasons"])


def test_empty_score_is_low_and_explained():
    result = score([])
    assert result["score"] == 0
    assert result["level"] == "low"
    assert "No evidence recorded" in result["reasons"]


def test_evidence_is_appended_and_indicator_is_deduplicated(tmp_path):
    store = Store(str(tmp_path / "test.db"))
    first = store.upsert("domain", "example.com", "manual", 0.4, [])
    second = store.upsert("domain", "example.com", "feed", 0.8, ["phishing"])
    assert first["id"] == second["id"]
    assert len(second["evidence"]) == 2
    assert store.count() == 1
    store.close()


def test_memory_database_persists_across_operations():
    store = Store(":memory:")
    store.upsert("domain", "example.com", "test", 0.5, [])
    assert store.get("domain", "example.com") is not None
    assert store.count() == 1
    store.close()


def test_store_uses_parameterized_values(tmp_path):
    store = Store(str(tmp_path / "test.db"))
    value = "example.com' OR 1=1 --"
    store.upsert("domain", value, "test", 0.5, [])
    assert store.get("domain", value)["value"] == value
    assert store.count() == 1
    store.close()


def test_store_never_trusts_unverified_source_labels(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENTRUST_TRUSTED_SOURCES", "verified-feed,internal")
    store = Store(str(tmp_path / "trusted.db"))
    result = store.upsert("domain", "example.com", "VERIFIED-FEED", 0.8, [])
    assert not any("trusted source" in reason for reason in result["assessment"]["reasons"])
    store.close()


def test_store_expands_home_directory_path(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    store = Store("~/opentrust-test.db")
    assert (home / "opentrust-test.db").exists()
    store.close()

def test_schema_version_is_recorded(tmp_path):
    import sqlite3

    path = tmp_path / "versioned.db"
    store = Store(str(path))
    store.close()
    with sqlite3.connect(path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5


def test_newer_database_schema_is_rejected(tmp_path):
    import sqlite3

    path = tmp_path / "future.db"
    store = Store(str(path))
    store.close()
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA user_version=99")
    with pytest.raises(RuntimeError, match="newer than this"):
        Store(str(path))



def test_audit_chain_is_valid_and_events_are_append_only(tmp_path):
    import sqlite3

    path = tmp_path / "audit.db"
    store = Store(str(path))
    store.upsert("domain", "example.com", "manual", 0.7, [], actor="key:0123456789abcdef")
    store.upsert("domain", "second.example", "feed", 0.8, [], actor="key:0123456789abcdef")
    result = store.audit_log(10)
    assert result["integrity"] == {
        "valid": True,
        "complete": True,
        "unbound_events": 0,
        "checked": 2,
        "failed_event_id": None,
    }
    assert result["events"][0]["event_type"] == "indicator.evidence_added"
    assert result["events"][0]["actor"] == "key:0123456789abcdef"
    assert result["events"][1]["previous_hash"] == result["events"][0]["event_hash"]
    assert "value_sha256" in result["events"][0]["details"]
    assert "example.com" not in str(result["events"][0]["details"])
    with sqlite3.connect(path) as db:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute("UPDATE audit_events SET actor='forged' WHERE id=1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute("DELETE FROM audit_events WHERE id=1")
    assert store.verify_audit_chain()["valid"] is True
    store.close()


def test_audit_chain_detects_modified_events(tmp_path):
    import sqlite3

    path = tmp_path / "tampered-audit.db"
    store = Store(str(path))
    store.upsert("domain", "example.com", "manual", 0.7, [])
    with sqlite3.connect(path) as db:
        db.execute("DROP TRIGGER audit_events_no_update")
        db.execute("UPDATE audit_events SET actor='forged' WHERE id=1")
    integrity = store.verify_audit_chain()
    assert integrity["valid"] is False
    assert integrity["failed_event_id"] == 1
    store.close()


def test_schema_v1_is_migrated_to_v5(tmp_path):
    import sqlite3

    path = tmp_path / "legacy.db"
    original = Store(str(path))
    original.close()
    with sqlite3.connect(path) as db:
        db.execute("DROP TRIGGER audit_events_no_update")
        db.execute("DROP TRIGGER audit_events_no_delete")
        db.execute("DROP TRIGGER evidence_no_update")
        db.execute("DROP TRIGGER evidence_no_delete")
        db.execute("ALTER TABLE evidence DROP COLUMN source_verified")
        db.execute("DROP TABLE audit_events")
        db.execute("DROP TABLE api_keys")
        db.execute("PRAGMA user_version=1")
    migrated = Store(str(path))
    with sqlite3.connect(path) as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5
        assert db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='audit_events'"
        ).fetchone()[0] == "audit_events"
    migrated.close()



def test_evidence_is_append_only_and_audit_detects_tampering(tmp_path):
    import sqlite3

    path = tmp_path / "tampered-evidence.db"
    store = Store(str(path))
    store.upsert("domain", "example.com", "manual", 0.7, [])
    with sqlite3.connect(path) as db:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute("UPDATE evidence SET note='forged' WHERE id=1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            db.execute("DELETE FROM evidence WHERE id=1")
        db.execute("DROP TRIGGER evidence_no_update")
        db.execute("UPDATE evidence SET note='forged' WHERE id=1")
    integrity = store.verify_audit_chain()
    assert integrity["valid"] is False
    assert integrity["failed_event_id"] == 1
    store.close()


def test_audit_chain_detects_indicator_tampering(tmp_path):
    import sqlite3

    path = tmp_path / "tampered-indicator.db"
    store = Store(str(path))
    store.upsert("domain", "example.com", "manual", 0.7, [])
    with sqlite3.connect(path) as db:
        db.execute("UPDATE indicators SET value='forged.example' WHERE id=1")
    integrity = store.verify_audit_chain()
    assert integrity["valid"] is False
    assert integrity["failed_event_id"] == 1


def test_v2_audit_rows_upgrade_as_chain_valid_but_unbound(tmp_path):
    import hashlib
    import json
    import sqlite3

    path = tmp_path / "legacy-audit.db"
    original = Store(str(path))
    original.upsert("domain", "legacy.example", "manual", 0.7, [])
    original.close()

    with sqlite3.connect(path) as db:
        db.execute("DROP TRIGGER audit_events_no_update")
        db.execute("DROP TRIGGER evidence_no_update")
        db.execute("DROP TRIGGER evidence_no_delete")
        db.execute("ALTER TABLE evidence DROP COLUMN source_verified")
        db.execute("DROP TABLE api_keys")
        row = db.execute(
            """SELECT occurred_at,event_type,actor,object_type,object_id,details,previous_hash
            FROM audit_events WHERE id=1"""
        ).fetchone()
        details = json.loads(row[5])
        details.pop("evidence_sha256")
        details.pop("evidence_digest_version", None)
        details_json = json.dumps(
            details, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        payload = json.dumps(
            [row[0], row[1], row[2], row[3], row[4], details_json, row[6]],
            ensure_ascii=False,
            separators=(",", ":"),
        )
        event_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        db.execute(
            "UPDATE audit_events SET details=?,event_hash=? WHERE id=1",
            (details_json, event_hash),
        )
        db.execute("""
            CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END
        """)
        db.execute("PRAGMA user_version=2")

    migrated = Store(str(path))
    integrity = migrated.verify_audit_chain()
    assert integrity["valid"] is True
    assert integrity["complete"] is False
    assert integrity["unbound_events"] == 1
    migrated.close()



def test_store_trusts_only_verified_configured_feed_sources(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENTRUST_TRUSTED_SOURCES", "trusted-feed")
    store = Store(str(tmp_path / "verified-feed.db"))
    unverified = store.upsert(
        "domain", "unverified.example", "trusted-feed", 0.8, ["phishing"]
    )
    verified = store.upsert(
        "domain", "verified.example", "trusted-feed", 0.8, ["phishing"],
        source_verified=True,
    )
    assert not any("trusted source" in reason for reason in unverified["assessment"]["reasons"])
    assert any("configured trusted source" in reason for reason in verified["assessment"]["reasons"])
    store.close()


def test_v3_audit_digest_remains_valid_after_v5_migration(tmp_path):
    import hashlib
    import json
    import sqlite3

    path = tmp_path / "legacy-v3.db"
    original = Store(str(path))
    original.upsert("domain", "legacy.example", "feed", 0.7, [])
    original.close()

    with sqlite3.connect(path) as db:
        db.row_factory = sqlite3.Row
        db.execute("DROP TRIGGER audit_events_no_update")
        db.execute("DROP TRIGGER evidence_no_update")
        db.execute("DROP TRIGGER evidence_no_delete")
        event = db.execute("SELECT * FROM audit_events WHERE id=1").fetchone()
        details = json.loads(event["details"])
        details.pop("evidence_digest_version")
        evidence = db.execute("SELECT * FROM evidence WHERE id=1").fetchone()
        details["evidence_sha256"] = Store._evidence_digest(evidence)
        details_json = json.dumps(
            details, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        payload = Store._event_payload(
            event["occurred_at"], event["event_type"], event["actor"],
            event["object_type"], event["object_id"], details_json, event["previous_hash"],
        )
        event_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        db.execute(
            "UPDATE audit_events SET details=?,event_hash=? WHERE id=1",
            (details_json, event_hash),
        )
        db.execute("ALTER TABLE evidence DROP COLUMN source_verified")
        db.execute("DROP TABLE api_keys")
        db.execute("PRAGMA user_version=3")
        db.execute("""
            CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence
            BEGIN SELECT RAISE(ABORT, 'evidence records are append-only'); END
        """)
        db.execute("""
            CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence
            BEGIN SELECT RAISE(ABORT, 'evidence records are append-only'); END
        """)
        db.execute("""
            CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END
        """)

    migrated = Store(str(path))
    integrity = migrated.verify_audit_chain()
    assert integrity["valid"] is True
    assert integrity["complete"] is True
    assert integrity["unbound_events"] == 0
    migrated.close()


def test_managed_api_keys_store_only_hashes_and_revoke_append_only(tmp_path):
    import hashlib
    import sqlite3

    store = Store(str(tmp_path / "managed-keys.db"))
    created = store.create_api_key(
        "feed key", "feed", "vendor-feed", actor="admin:test"
    )
    secret = created["api_key"]
    assert len(secret) >= 60
    assert store.lookup_api_key(secret)["role"] == "feed"
    assert store.lookup_api_key(secret)["source"] == "vendor-feed"
    assert "key_hash" not in created
    listed = store.list_api_keys()
    assert len(listed) == 1
    assert "key_hash" not in listed[0]
    with store.connect() as db:
        row = db.execute("SELECT key_hash FROM api_keys WHERE id=?", (created["id"],)).fetchone()
        assert row["key_hash"] == hashlib.sha256(secret.encode("ascii")).hexdigest()
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("DELETE FROM api_keys WHERE id=?", (created["id"],))
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "UPDATE api_keys SET role='admin' WHERE id=?", (created["id"],)
            )
    assert store.revoke_api_key(created["id"], actor="admin:test") is True
    assert store.lookup_api_key(secret) is None
    assert store.revoke_api_key(created["id"], actor="admin:test") is False
    assert store.verify_audit_chain()["valid"] is True
    store.close()


def test_schema_v4_migrates_managed_api_key_table(tmp_path):
    path = tmp_path / "schema-v4.db"
    Store(str(path)).close()
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE api_keys")
        db.execute("PRAGMA user_version=4")
    migrated = Store(str(path))
    with migrated.connect() as db:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 5
        assert db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='api_keys'"
        ).fetchone() is not None
        triggers = {
            row["name"]
            for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='api_keys'"
            ).fetchall()
        }
    assert triggers == {"api_keys_no_update", "api_keys_no_delete"}
    migrated.close()
