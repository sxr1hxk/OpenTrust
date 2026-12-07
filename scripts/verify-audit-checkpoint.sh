#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 path/to/audit-checkpoint.json" >&2
  exit 2
fi
admin_key="${OPENTRUST_ADMIN_KEY:-}"
if [ -z "$admin_key" ] && [ -f .env ]; then
  admin_key="$(sed -n 's/^OPENTRUST_ADMIN_KEY=//p' .env | tail -n 1)"
fi
: "${admin_key:?Set OPENTRUST_ADMIN_KEY or configure it in .env}"
base="${OPENTRUST_URL:-http://127.0.0.1:8000}"
base="${base%/}"

curl -fsS -X POST \
  -H "X-Admin-Key: $OPENTRUST_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  --data-binary "@$1" \
  "$base/admin/audit/checkpoint/verify"
printf '\n'
