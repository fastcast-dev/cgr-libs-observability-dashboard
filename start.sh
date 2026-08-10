#!/usr/bin/env bash
set -e

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js (>=20) is required: https://nodejs.org"
  exit 1
fi

echo "Starting Chainguard Libraries dashboard at http://localhost:${PORT:-3000}"
exec node server.js
