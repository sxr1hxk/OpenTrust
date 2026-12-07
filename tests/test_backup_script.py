import os
import subprocess
from pathlib import Path


def test_backup_outputs_do_not_collide_within_same_second(tmp_path):
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    date = fake_bin / "date"
    date.write_text("#!/bin/sh\necho 20261207T235959Z\n")
    date.chmod(0o755)

    docker = fake_bin / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "compose" ] && [ "$2" = "ps" ]; then\n'
        '  echo test-container\n'
        "  exit 0\n"
        "fi\n"
        'if [ "$1" = "cp" ]; then\n'
        '  : > "$3"\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n"
    )
    docker.chmod(0o755)

    script = Path(__file__).resolve().parents[1] / "scripts" / "backup.sh"
    env = os.environ.copy()
    env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"

    outputs = []
    for _ in range(2):
        result = subprocess.run(
            [str(script)],
            cwd=tmp_path,
            env=env,
            check=True,
            capture_output=True,
            text=True,
        )
        outputs.append(result.stdout.splitlines()[0].removeprefix("Backup created: "))

    assert len(set(outputs)) == 2
    assert all((tmp_path / output).is_file() for output in outputs)


def test_audit_checkpoint_shell_scripts_have_valid_syntax():
    repository = Path(__file__).resolve().parents[1]
    for name in ("export-audit-checkpoint.sh", "verify-audit-checkpoint.sh"):
        subprocess.run(
            ["sh", "-n", str(repository / "scripts" / name)],
            check=True,
            capture_output=True,
            text=True,
        )


def test_backup_script_retains_only_newest_configured_count(tmp_path):
    import time

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    date = fake_bin / "date"
    date.write_text("#!/bin/sh\necho 20261207T235959Z\n")
    date.chmod(0o755)
    docker = fake_bin / "docker"
    docker.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "compose" ] && [ "$2" = "ps" ]; then echo test-container; exit 0; fi\n'
        'if [ "$1" = "cp" ]; then : > "$3"; exit 0; fi\n'
        "exit 0\n"
    )
    docker.chmod(0o755)
    (tmp_path / ".env").write_text("OPENTRUST_BACKUP_RETENTION=2\n")
    env = os.environ.copy()
    env.pop("OPENTRUST_BACKUP_RETENTION", None)
    env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"
    script = Path(__file__).resolve().parents[1] / "scripts" / "backup.sh"

    for _ in range(3):
        subprocess.run(
            [str(script)], cwd=tmp_path, env=env, check=True, capture_output=True, text=True
        )
        time.sleep(0.02)

    backups = list((tmp_path / "backups").glob("opentrust-*.db"))
    assert len(backups) == 2
