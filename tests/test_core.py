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
    evidence = [{"confidence": 0.8, "source": "trusted-feed", "tags": ["phishing"]}]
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
        assert db.execute("PRAGMA user_version").fetchone()[0] == 1


def test_newer_database_schema_is_rejected(tmp_path):
    import sqlite3

    path = tmp_path / "future.db"
    store = Store(str(path))
    store.close()
    with sqlite3.connect(path) as db:
        db.execute("PRAGMA user_version=99")
    with pytest.raises(RuntimeError, match="newer than this"):
        Store(str(path))
