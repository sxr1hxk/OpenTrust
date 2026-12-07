import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def test_jsonl_ingestor_sends_source_bound_batches(tmp_path):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            size = int(self.headers["Content-Length"])
            items = json.loads(self.rfile.read(size))
            received.append(
                {
                    "path": self.path,
                    "key": self.headers.get("X-API-Key"),
                    "items": items,
                }
            )
            body = json.dumps(
                {"accepted": len(items), "rejected": 0, "errors": []}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format_string, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        feed = tmp_path / "feed.jsonl"
        feed.write_text(
            '\n'.join(
                json.dumps(
                    {"type": "domain", "value": f"ioc-{index}.invalid"}
                )
                for index in range(3)
            )
            + '\n',
            encoding="utf-8",
        )
        script = Path(__file__).resolve().parents[1] / "scripts" / "ingest-jsonl.py"
        env = os.environ.copy()
        env.pop("OPENTRUST_API_KEY", None)
        env["OPENTRUST_FEED_API_KEY"] = "test-feed-secret"
        result = subprocess.run(
            [
                sys.executable,
                str(script),
                "--url",
                f"http://127.0.0.1:{server.server_port}",
                "--source",
                "vendor-a",
                "--file",
                str(feed),
                "--batch-size",
                "2",
            ],
            env=env,
            check=False,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        assert "Accepted: 3; rejected: 0" in result.stdout
        assert len(received) == 2
        assert [len(request["items"]) for request in received] == [2, 1]
        assert all(request["path"] == "/v1/indicators/batch" for request in received)
        assert all(request["key"] == "test-feed-secret" for request in received)
        assert all(
            item["source"] == "vendor-a"
            for request in received
            for item in request["items"]
        )
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()


def test_jsonl_ingestor_rejects_source_spoofing_before_sending(tmp_path):
    feed = tmp_path / "feed.jsonl"
    feed.write_text(
        json.dumps(
            {"type": "domain", "value": "spoofed.invalid", "source": "attacker"}
        )
        + '\n',
        encoding="utf-8",
    )
    script = Path(__file__).resolve().parents[1] / "scripts" / "ingest-jsonl.py"
    env = os.environ.copy()
    env.pop("OPENTRUST_API_KEY", None)
    env.pop("OPENTRUST_URL", None)
    env["OPENTRUST_FEED_API_KEY"] = "test-feed-secret"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--source",
            "vendor-a",
            "--file",
            str(feed),
        ],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1
    assert "does not match --source" in result.stderr


def test_jsonl_ingestor_requires_feed_key(tmp_path):
    feed = tmp_path / "empty.jsonl"
    feed.write_text("", encoding="utf-8")
    script = Path(__file__).resolve().parents[1] / "scripts" / "ingest-jsonl.py"
    env = os.environ.copy()
    env.pop("OPENTRUST_API_KEY", None)
    env.pop("OPENTRUST_URL", None)
    env.pop("OPENTRUST_FEED_API_KEY", None)
    result = subprocess.run(
        [sys.executable, str(script), "--source", "vendor-a", "--file", str(feed)],
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "Set OPENTRUST_FEED_API_KEY" in result.stderr


def test_jsonl_ingestor_rejects_remote_http_urls(tmp_path):
    feed = tmp_path / "empty.jsonl"
    feed.write_text("", encoding="utf-8")
    script = Path(__file__).resolve().parents[1] / "scripts" / "ingest-jsonl.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--url",
            "http://feed.example.com",
            "--source",
            "vendor-a",
            "--file",
            str(feed),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "HTTPS is required" in result.stderr
