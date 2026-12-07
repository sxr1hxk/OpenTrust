#!/bin/sh
set -eu

admin_key="${OPENTRUST_ADMIN_KEY:-}"
if [ -z "$admin_key" ] && [ -f .env ]; then
  admin_key="$(sed -n 's/^OPENTRUST_ADMIN_KEY=//p' .env | tail -n 1)"
fi
: "${admin_key:?Set OPENTRUST_ADMIN_KEY or configure it in .env}"
base="${OPENTRUST_URL:-http://127.0.0.1:8000}"
base="${base%/}"

curl -fsS -H "X-Admin-Key: $admin_key" "$base/admin/audit/checkpoint"
printf '\n'
