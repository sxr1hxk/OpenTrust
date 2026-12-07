import json

from opentrust.cli import call


class FakeResponse:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return b'{"ok": true}'


def test_cli_uses_read_credential_for_get(monkeypatch):
    captured = {}
    monkeypatch.setenv("OPENTRUST_URL", "https://opentrust.example/")
    monkeypatch.setenv("OPENTRUST_API_KEY", "write-secret")
    monkeypatch.setenv("OPENTRUST_READ_API_KEY", "read-secret")

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["method"] = request.method
        captured["key"] = request.get_header("X-api-key")
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr("opentrust.cli.urlopen", fake_urlopen)
    assert call("GET", "/v1/indicators") == {"ok": True}
    assert captured == {
        "url": "https://opentrust.example/v1/indicators",
        "method": "GET",
        "key": "read-secret",
        "timeout": 10,
    }


def test_cli_uses_write_credential_for_post(monkeypatch):
    captured = {}
    monkeypatch.setenv("OPENTRUST_API_KEY", "write-secret")
    monkeypatch.setenv("OPENTRUST_READ_API_KEY", "read-secret")

    def fake_urlopen(request, timeout):
        captured["key"] = request.get_header("X-api-key")
        captured["payload"] = json.loads(request.data)
        return FakeResponse()

    monkeypatch.setattr("opentrust.cli.urlopen", fake_urlopen)
    assert call("POST", "/v1/indicators", {"type": "domain"}) == {"ok": True}
    assert captured == {"key": "write-secret", "payload": {"type": "domain"}}
