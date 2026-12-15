#!/usr/bin/env bash
# Initialize the Terraform backend (GCS state) with the Cloud Run service account's
# credentials, then serve. Providers are already vendored at build time, so this only
# wires the backend and is fast. Non-fatal if init fails (read endpoints still work; the
# apply endpoint would surface the error).
set -euo pipefail

terraform -chdir=/app/sandbox init -input=false -no-color || \
  echo "WARN: terraform init failed; /apply will be unavailable until resolved"

exec uvicorn breach_range.range_engine:app --host 0.0.0.0 --port "${PORT:-8080}"
