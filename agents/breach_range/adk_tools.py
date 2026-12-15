"""ADK tools for the Breach & Patch Range agents.

Each tool is a thin, authenticated HTTP client of the range engine (Cloud Run). The LLM
agents on Agent Runtime reason, explain, and decide flow; the privileged execution — GCP
reads, verification via Policy Troubleshooter / Connectivity Tests, and the Terraform apply
— runs in the engine, which has a real service account and the terraform binary. See
.agents-cli-spec.md and the runtime-split decision: reasoning on Agent Runtime, execution
on Cloud Run.

Service-to-service auth: the engine is deployed --no-allow-unauthenticated, so each call
carries a Google-signed ID token whose audience is the engine URL. The caller (the Agent
Runtime identity in prod, or a developer's ADC locally) must hold roles/run.invoker on the
engine service.
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any

import google.auth.transport.requests
import google.oauth2.id_token
from google.adk.tools import ToolContext

# The deployed range engine. Overridable via env so the agents can be pointed at a
# different engine (e.g. a staging deploy) without a code change.
ENGINE_URL = os.environ.get(
    "RANGE_ENGINE_URL", "https://range-engine-720200460446.us-central1.run.app"
).rstrip("/")


def _engine_post(path: str, payload: dict[str, Any]) -> dict[str, Any]:
    """POST to the range engine with a Google-signed ID token for its URL."""
    token = google.oauth2.id_token.fetch_id_token(
        google.auth.transport.requests.Request(), ENGINE_URL
    )
    req = urllib.request.Request(
        f"{ENGINE_URL}{path}",
        data=json.dumps(payload).encode(),
        headers={"Authorization": f"Bearer {token}", "content-type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=180) as resp:  # noqa: S310 (fixed engine URL)
        return json.loads(resp.read().decode())


def map_project(round: int) -> dict[str, Any]:
    """Recon: read the live GCP sandbox and (re)build the attack graph in Firestore.

    Args:
        round: The current game round number.

    Returns:
        dict with the node/edge counts and the seeded misconfigs discovered.
    """
    return _engine_post("/recon", {"round": round})


def find_escalation_paths(round: int) -> dict[str, Any]:
    """Attacker: chain allow-edges in the graph into privilege-escalation paths and claim
    each. Reasons over allow-paths only; the Referee verifies them next.

    Args:
        round: The current game round number.

    Returns:
        dict with the claimed paths (start node, target node, misconfig chain).
    """
    return _engine_post("/attacker", {"round": round})


def verify_paths(round: int) -> dict[str, Any]:
    """Referee: independently re-verify each claimed path against ground truth (IAM Policy
    Troubleshooter for permission edges, Connectivity Tests for network edges) and set the
    score. The verdict is whatever the checks return; never the model's opinion.

    Args:
        round: The current game round number.

    Returns:
        dict with the score, the verified path targets, and the rejected ones with reasons.
    """
    return _engine_post("/referee", {"round": round})


def propose_patch(round: int) -> dict[str, Any]:
    """Defender: choose the highest-impact verified path and propose a minimal Terraform
    patch. Does not apply anything.

    Args:
        round: The current game round number.

    Returns:
        dict describing the proposed fix (target, misconfig, title, summary, diff), or a
        'nothing_to_patch' status if no verified path remains.
    """
    return _engine_post("/propose", {"round": round})


def apply_patch(round: int, target: str, tool_context: ToolContext) -> dict[str, Any]:
    """Defender: apply the approved patch for one path. This tool requires human
    confirmation (require_confirmation), so the run pauses here until a person approves. On
    approval the engine records the approval and runs the targeted Terraform destroy; the
    code gate in tools/terraform.py re-checks the approval before any change.

    Args:
        round: The current game round number.
        target: The path id to patch, formatted 'path:<id>'.

    Returns:
        dict with the applied status and a human-readable summary.
    """
    return _engine_post("/apply", {"round": round, "target": target})
