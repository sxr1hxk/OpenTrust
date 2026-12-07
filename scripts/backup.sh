#!/bin/sh
set -eu

mkdir -p backups
retention="${OPENTRUST_BACKUP_RETENTION:-}"
if [ -z "$retention" ] && [ -f .env ]; then
  retention="$(sed -n 's/^OPENTRUST_BACKUP_RETENTION=//p' .env | tail -n 1)"
fi
retention="${retention:-30}"
case "$retention" in
  ''|*[!0-9]*)
    echo "OPENTRUST_BACKUP_RETENTION must be an integer between 1 and 10000." >&2
    exit 2
    ;;
esac
if [ "$retention" -lt 1 ] || [ "$retention" -gt 10000 ]; then
  echo "OPENTRUST_BACKUP_RETENTION must be an integer between 1 and 10000." >&2
  exit 2
fi
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
# Include the process ID in the host filename as well as the volume snapshot.
# This prevents concurrent backup invocations in the same second from overwriting
# each other's completed backup.
destination="backups/opentrust-$stamp-$$.db"
container="$(docker compose ps -q opentrust)"
if [ -z "$container" ]; then
  echo "OpenTrust container is not running; start it before backing up." >&2
  exit 1
fi

# Store the temporary snapshot on the persistent volume, then copy it to the host.
backup_file="/data/.opentrust-backup-$stamp-$.db"
backup_complete=0
cleanup() {
  if [ "$backup_complete" -ne 1 ]; then
    rm -f "$destination"
  fi
  docker compose exec -T opentrust rm -f "$backup_file" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker compose exec -T opentrust python -c '
import sqlite3
import sys

source = sqlite3.connect("/data/opentrust.db")
target = sqlite3.connect(sys.argv[1])
try:
    source.backup(target)
finally:
    target.close()
    source.close()
' "$backup_file"

docker compose exec -T opentrust python -c '
import sqlite3
import sys

db = sqlite3.connect(sys.argv[1])
try:
    if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
        raise SystemExit("backup integrity check failed")
    if db.execute("PRAGMA user_version").fetchone()[0] != 4:
        raise SystemExit("backup schema version is unsupported")
finally:
    db.close()
' "$backup_file"

docker cp "$container:$backup_file" "$destination"
backup_complete=1

# Retain the newest N completed backups and remove older local snapshots.
old_backups="$(ls -1t backups/opentrust-*.db 2>/dev/null | tail -n "+$((retention + 1))" || true)"
if [ -n "$old_backups" ]; then
  printf '%s\n' "$old_backups" | while IFS= read -r old_backup; do
    rm -f -- "$old_backup"
  done
fi
echo "Backup created: $destination"
echo "Local retention: keeping up to $retention backups"
