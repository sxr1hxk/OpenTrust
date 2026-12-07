#!/bin/sh
set -eu

mkdir -p backups
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
container="$(docker compose ps -q opentrust)"
if [ -z "$container" ]; then
  echo "OpenTrust container is not running; start it before backing up." >&2
  exit 1
fi

# SQLite's online backup API produces a consistent snapshot even while writes occur.
docker compose exec -T opentrust python -c '
import sqlite3
source = sqlite3.connect("/data/opentrust.db")
target = sqlite3.connect("/tmp/opentrust-backup.db")
try:
    source.backup(target)
finally:
    target.close()
    source.close()
'
docker cp "$container:/tmp/opentrust-backup.db" "backups/opentrust-$stamp.db"
docker compose exec -T opentrust rm -f /tmp/opentrust-backup.db
echo "Backup created: backups/opentrust-$stamp.db"
