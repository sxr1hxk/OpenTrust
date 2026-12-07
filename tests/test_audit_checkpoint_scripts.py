import os
import subprocess
from pathlib import Path


def test_checkpoint_scripts_read_admin_key_from_dotenv(tmp_path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    curl_log = tmp_path / "curl.log"
    curl = fake_bin / "curl"
    curl.write_text(
        "#!/bin/sh\n"
        'printf "%s\\n" "$*" >> "$CURL_LOG"\n'
        'echo \'{"ok":true}\'\n'
    )
    curl.chmod(0o755)
    (tmp_path / ".env").write_text("OPENTRUST_ADMIN_KEY=dotenv-admin-secret\n")
    checkpoint = tmp_path / "checkpoint.json"
    checkpoint.write_text('{"signed":true}\n')

    env = os.environ.copy()
    env.pop("OPENTRUST_ADMIN_KEY", None)
    env.pop("OPENTRUST_URL", None)
    env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"
    env["CURL_LOG"] = str(curl_log)
    scripts = Path(__file__).resolve().parents[1] / "scripts"

    exported = subprocess.run(
        ["sh", str(scripts / "export-audit-checkpoint.sh")],
        cwd=tmp_path,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert exported.stdout.strip() == '{"ok":true}'

    verified = subprocess.run(
        ["sh", str(scripts / "verify-audit-checkpoint.sh"), str(checkpoint)],
        cwd=tmp_path,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert verified.stdout.strip() == '{"ok":true}'
    log = curl_log.read_text()
    assert "X-Admin-Key: dotenv-admin-secret" in log
    assert "admin/audit/checkpoint" in log
    assert "admin/audit/checkpoint/verify" in log
    assert f"@{checkpoint}" in log
