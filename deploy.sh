#!/usr/bin/env bash
# Deploy the whole range to Cloud Run so the demo runs fully in the cloud against the
# sandbox project (no localhost):
#
#   0. Agent Runtime: the four Gemini agents (agents/breach_range/agent.py). Their tools
#      call back into the engine, so the runtime identity needs Gemini and run.invoker.
#   1. range-engine: rebuild the image (it carries the step routes /state /step /round
#      /reset) and redeploy it private, as a single always-on instance. The step cursor
#      lives in that process, so it must be exactly one instance that never scales to zero.
#   2. breach-range-web: its own service account with Firestore access (the Approve
#      button writes approval.granted) and run.invoker on the engine, then redeploy the
#      dashboard pointed at the engine.
#
#   ./deploy.sh            # both
#   ./deploy.sh engine     # engine only
#   ./deploy.sh web        # dashboard only
#   ./deploy.sh runtime    # Agent Runtime only
#   BREACH_RANGE_AGENTS=engine ./deploy.sh engine   # run the agents inside the engine instead
#   BREACH_RANGE_MODE=deterministic ./deploy.sh engine   # fallback: fixed-logic agents
set -euo pipefail

PROJECT="breach-range-1031"
REGION="us-central1"
ENGINE_IMAGE="${REGION}-docker.pkg.dev/${PROJECT}/breach-range/range-engine:latest"
ENGINE_SA="range-engine@${PROJECT}.iam.gserviceaccount.com"
WEB_SA="breach-range-web@${PROJECT}.iam.gserviceaccount.com"
ROOT="$(cd "$(dirname "$0")" && pwd)"
# The Agent Runtime deployment (created by agents-cli, recorded in its metadata) and the
# principal its Agent Identity resolves to.
RUNTIME_ID="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['remote_agent_runtime_id'])" "$ROOT/agents/deployment_metadata.json")"
RUNTIME_PRINCIPAL="principal://agents.global.org-167325235444.system.id.goog/resources/aiplatform/${RUNTIME_ID}"
WHAT="${1:-all}"

deploy_engine() {
  # Agents on Agent Runtime by default; BREACH_RANGE_AGENTS=engine runs them in-process.
  local agent_runtime=""
  [ "${BREACH_RANGE_AGENTS:-runtime}" = "runtime" ] && agent_runtime="$RUNTIME_ID"
  # The Gemini agents run in the engine (agentic mode), so its identity calls Vertex AI.
  gcloud projects add-iam-policy-binding "$PROJECT" \
    --member "serviceAccount:${ENGINE_SA}" --role roles/aiplatform.user \
    --condition=None --quiet >/dev/null

  echo "==> building range-engine image"
  gcloud builds submit "$ROOT" --project "$PROJECT" \
    --config "$ROOT/range-engine/cloudbuild.yaml" \
    --substitutions "_IMAGE=${ENGINE_IMAGE}"

  echo "==> deploying range-engine (private, exactly one instance)"
  gcloud run deploy range-engine --project "$PROJECT" --region "$REGION" \
    --image "$ENGINE_IMAGE" \
    --service-account "$ENGINE_SA" \
    --no-allow-unauthenticated \
    --min-instances 1 --max-instances 1 \
    --memory 2Gi --cpu 2 --timeout 600 \
    --set-env-vars "BREACH_RANGE_PROJECT=${PROJECT},BREACH_RANGE_MODE=${BREACH_RANGE_MODE:-agentic},AGENT_RUNTIME_ENGINE=${agent_runtime}"
}

deploy_runtime() {
  local engine_url
  engine_url="$(gcloud run services describe range-engine --project "$PROJECT" --region "$REGION" \
    --format 'value(status.url)')"
  echo "==> Agent Runtime identity: Gemini, and calling the engine's /tools"
  gcloud projects add-iam-policy-binding "$PROJECT" \
    --member "$RUNTIME_PRINCIPAL" --role roles/aiplatform.user --condition=None --quiet >/dev/null
  gcloud run services add-iam-policy-binding range-engine --project "$PROJECT" --region "$REGION" \
    --member "$RUNTIME_PRINCIPAL" --role roles/run.invoker --quiet >/dev/null

  echo "==> deploying the agents to Agent Runtime (${RUNTIME_ID})"
  (cd "$ROOT/agents" && agents-cli deploy --project "$PROJECT" --region "$REGION" \
    --no-confirm-project --update-env-vars "RANGE_ENGINE_URL=${engine_url}")
}

deploy_web() {
  echo "==> dashboard service account"
  gcloud iam service-accounts describe "$WEB_SA" --project "$PROJECT" >/dev/null 2>&1 \
    || gcloud iam service-accounts create breach-range-web --project "$PROJECT" \
         --display-name "Breach range dashboard (Cloud Run)"
  # Firestore: the approval route appends approval.granted.
  gcloud projects add-iam-policy-binding "$PROJECT" \
    --member "serviceAccount:${WEB_SA}" --role roles/datastore.user \
    --condition=None --quiet >/dev/null
  # Call the private engine.
  gcloud run services add-iam-policy-binding range-engine --project "$PROJECT" --region "$REGION" \
    --member "serviceAccount:${WEB_SA}" --role roles/run.invoker --quiet >/dev/null

  local engine_url
  engine_url="$(gcloud run services describe range-engine --project "$PROJECT" --region "$REGION" \
    --format 'value(status.url)')"

  echo "==> deploying breach-range-web -> ${engine_url}"
  gcloud run deploy breach-range-web --project "$PROJECT" --region "$REGION" \
    --source "$ROOT/web" \
    --service-account "$WEB_SA" \
    --allow-unauthenticated \
    --min-instances 1 \
    --timeout 600 \
    --set-env-vars "GOOGLE_CLOUD_PROJECT=${PROJECT},AGENT_URL=${engine_url}"
}

case "$WHAT" in
  engine) deploy_engine ;;
  runtime) deploy_runtime ;;
  web) deploy_web ;;
  all) deploy_runtime; deploy_engine; deploy_web ;;
  *) echo "usage: $0 [all|engine|runtime|web]" >&2; exit 2 ;;
esac

echo "==> done: $(gcloud run services describe breach-range-web --project "$PROJECT" --region "$REGION" --format 'value(status.url)')"
