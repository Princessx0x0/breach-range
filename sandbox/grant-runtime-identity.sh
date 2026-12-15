#!/usr/bin/env bash
# Grant the deployed Agent Runtime identity the sandbox roles its tools need.
#
# The deployed agent runs as its Agent Identity principal (NOT your ADC), so it has no
# access to breach-range-1031 until these are granted. Scope = the READ work the cloud
# agent actually does: Recon/Attacker/Referee (read-only GCP + Firestore) and the Defender
# PROPOSE step (Firestore write). The Defender APPLY (terraform destroy) does not run in the
# Agent Runtime container, so the Defender's write roles are deliberately NOT granted here.
#
#   ./sandbox/grant-runtime-identity.sh
set -euo pipefail

PROJECT="breach-range-1031"
# The Agent Identity principal from the deploy output (gen_ai runtime identity).
MEMBER="principal://agents.global.org-167325235444.system.id.goog/resources/aiplatform/projects/720200460446/locations/us-central1/reasoningEngines/2794285931568300032"

ROLES=(
  roles/datastore.user          # Firestore: read/write graph, events, rounds
  roles/viewer                  # broad read: IAM get-policy, compute, storage list
  roles/iam.securityReviewer    # Policy Troubleshooter (iam.troubleshoot) + SA IAM policy reads
  roles/networkmanagement.admin # Connectivity Tests (Referee network checks; MC-03/04)
)

for role in "${ROLES[@]}"; do
  echo "granting $role ..."
  gcloud projects add-iam-policy-binding "$PROJECT" \
    --member="$MEMBER" \
    --role="$role" \
    --condition=None \
    --quiet
done
echo "done: granted ${#ROLES[@]} roles to the Agent Runtime identity on $PROJECT"
