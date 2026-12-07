#!/bin/sh
set -eu

mkdir -p backups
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
backup_file="/data/.opentrust-backup-$stamp-$$.db"
cleanup() {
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

docker cp "$container:$backup_file" "$destination"
echo "Backup created: $destination"
