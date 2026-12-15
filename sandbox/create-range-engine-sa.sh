#!/usr/bin/env bash
# Dedicated least-privilege service account for the range engine (Cloud Run). It does the
# full range of work the agents' tools delegate: reads (recon/referee), Firestore, Policy
# Troubleshooter / Connectivity Tests (referee), and the Terraform apply (defender) — so it
# needs the union of the agent roles plus Terraform state access (storage.admin covers the
# tfstate bucket). This is the one identity that may mutate the sandbox; it is isolated to
# this project.
#
#   ./sandbox/create-range-engine-sa.sh
set -euo pipefail

PROJECT="breach-range-1031"
SA="range-engine@${PROJECT}.iam.gserviceaccount.com"

gcloud iam service-accounts create range-engine --project "$PROJECT" \
  --display-name "Breach range engine (Cloud Run)" 2>/dev/null \
  || echo "service account already exists: $SA"

ROLES=(
  roles/datastore.user          # Firestore: graph, events, rounds
  roles/viewer                  # broad read: IAM get-policy, compute, storage list
  roles/iam.securityReviewer    # Policy Troubleshooter (iam.troubleshoot) + SA IAM reads
  roles/networkmanagement.admin # Connectivity Tests (referee network checks)
  roles/storage.admin           # defender bucket remediation + Terraform state bucket
  roles/iam.securityAdmin       # defender: revoke SA IAM bindings (MC-02)
  roles/compute.securityAdmin   # defender: firewall remediation (MC-03/04)
  roles/serviceusage.serviceUsageConsumer # use the quota project (x-goog-user-project header)
  roles/aiplatform.user         # agentic mode: the Gemini agents run in the engine
)
for role in "${ROLES[@]}"; do
  gcloud projects add-iam-policy-binding "$PROJECT" \
    --member="serviceAccount:$SA" --role="$role" --condition=None --quiet >/dev/null
  echo "granted $role"
done
echo "range-engine SA ready: $SA"
