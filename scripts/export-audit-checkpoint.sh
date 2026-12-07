#!/bin/sh
set -eu

: "${OPENTRUST_ADMIN_KEY:?Set OPENTRUST_ADMIN_KEY before exporting a checkpoint}"
base="${OPENTRUST_URL:-http://127.0.0.1:8000}"
base="${base%/}"

curl -fsS -H "X-Admin-Key: $OPENTRUST_ADMIN_KEY" "$base/admin/audit/checkpoint"
printf '\n'
