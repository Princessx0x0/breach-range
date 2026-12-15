#!/usr/bin/env bash
# Dedicated service account for the Agent Runtime agents (instead of the managed Agent
# Identity, which can't mint a Cloud-Run-usable ID token). As a normal SA it produces a
# standard ID token the range engine accepts, and we grant it run.invoker on the engine.
#
#   ./sandbox/create-agents-sa.sh
set -euo pipefail

PROJECT="breach-range-1031"
PNUM="720200460446"
SA="breach-agents@${PROJECT}.iam.gserviceaccount.com"
RE_AGENT="service-${PNUM}@gcp-sa-aiplatform-re.iam.gserviceaccount.com"

gcloud iam service-accounts create breach-agents --project "$PROJECT" \
  --display-name "Breach range agents (Agent Runtime)" 2>/dev/null \
  || echo "service account already exists: $SA"

# Roles the agent needs to run on Agent Runtime (Vertex model calls + telemetry).
for role in roles/aiplatform.user roles/logging.logWriter roles/monitoring.metricWriter roles/cloudtrace.agent; do
  gcloud projects add-iam-policy-binding "$PROJECT" \
    --member="serviceAccount:$SA" --role="$role" --condition=None --quiet >/dev/null
  echo "granted $role"
done

# The Reasoning Engine service agent must be able to run AS this SA.
gcloud iam service-accounts add-iam-policy-binding "$SA" --project "$PROJECT" \
  --member="serviceAccount:$RE_AGENT" --role="roles/iam.serviceAccountTokenCreator" --quiet >/dev/null
echo "granted tokenCreator to the Reasoning Engine service agent on $SA"

# Service-to-service: allow the agents to invoke the range engine.
gcloud run services add-iam-policy-binding range-engine \
  --region us-central1 --project "$PROJECT" \
  --member="serviceAccount:$SA" --role="roles/run.invoker" >/dev/null
echo "granted run.invoker on range-engine to $SA"
echo "agents SA ready: $SA"
