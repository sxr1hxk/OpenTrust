#!/bin/sh
set -eu

if [ "$#" -ne 1 ] || [ ! -f "$1" ]; then
  echo "Usage: scripts/restore.sh path/to/opentrust-backup.db" >&2
  exit 2
fi

backup_path="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
docker compose stop opentrust
restart_service() {
  docker compose up -d opentrust >/dev/null 2>&1 || true
}
trap restart_service EXIT

docker compose run --rm --no-deps \
  -v "$backup_path:/restore/backup.db:ro" \
  --entrypoint python opentrust -c '
import os
import shutil
import sqlite3

shutil.copyfile("/restore/backup.db", "/tmp/opentrust-restore.db")
source = sqlite3.connect("/tmp/opentrust-restore.db")
try:
    integrity = source.execute("PRAGMA integrity_check").fetchone()[0]
    version = source.execute("PRAGMA user_version").fetchone()[0]
    if integrity != "ok" or version < 0 or version > 5:
        raise SystemExit("Backup is corrupt or has an unsupported schema version")
    target_path = "/data/opentrust.db"
    for suffix in ("-wal", "-shm"):
        try:
            os.remove(target_path + suffix)
        except FileNotFoundError:
            pass
    target = sqlite3.connect(target_path)
    try:
        source.backup(target)
    finally:
        target.close()
finally:
    source.close()
'

docker compose up -d opentrust
trap - EXIT
echo "Restore completed from: $backup_path"
