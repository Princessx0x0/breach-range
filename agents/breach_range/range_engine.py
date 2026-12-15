"""The range engine — the privileged execution service (runs on Cloud Run).

Agent Runtime hosts the LLM agents (reasoning). This service does the work their tools
can't do inside the Agent Runtime container: authenticated GCP reads, verification via
Policy Troubleshooter / Connectivity Tests, and the Terraform apply. It runs as a normal
Cloud Run service account (least privilege) with the `terraform` binary and the `sandbox/`
files in its image, so the credential + Terraform problems that block the in-container path
simply don't arise.

One endpoint per operation (the LLM agents own the round orchestration). Each endpoint
mirrors exactly what the corresponding ADK tool returned, so repointing the tools to this
service is a drop-in change. Firestore stays the shared source of truth. It also serves the
dashboard's step cursor (bottom of this file), the one piece of in-process state.
"""

from __future__ import annotations

import threading
from typing import Any

from fastapi import Body, FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from breach_range import control
from breach_range.agentic import tools as agent_tools
from breach_range.shared.schema import Action
from breach_range.tools import firestore_io, terraform
from breach_range.recon.agent import run_recon
from breach_range.attacker.agent import run_attacker
from breach_range.referee.agent import run_referee
from breach_range.defender.agent import (
    propose as _propose,
    grant_approval,
    apply as _apply,
    choose_path,
    _verified_paths,
)

app = FastAPI(title="Breach & Patch Range engine")


class RoundReq(BaseModel):
    round: int = 1


class ApplyReq(BaseModel):
    round: int = 1
    target: str


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    return {"ok": True}


@app.post("/recon")
def recon(req: RoundReq) -> dict[str, Any]:
    """Read the live GCP sandbox and (re)build the attack graph in Firestore."""
    g = run_recon(req.round)
    return {
        "status": "success",
        "round": req.round,
        "nodes": len(g.nodes),
        "edges": len(g.edges),
        "misconfigs": sorted({n.fromMisconfig for n in g.nodes if n.fromMisconfig}),
    }


@app.post("/attacker")
def attacker(req: RoundReq) -> dict[str, Any]:
    """Chain allow-edges into escalation paths and claim each."""
    paths = run_attacker(req.round)
    return {
        "status": "success",
        "round": req.round,
        "claimed": len(paths),
        "paths": [
            {"id": p.id, "start": p.startNode, "target": p.targetNode, "misconfigs": p.misconfigs}
            for p in paths
        ],
    }


@app.post("/referee")
def referee(req: RoundReq) -> dict[str, Any]:
    """Re-verify each claimed path against ground truth; set the score."""
    score = run_referee(req.round)
    verified = [ev["target"] for ev in firestore_io.list_events(req.round, Action.REFEREE_VERIFIED)]
    rejected = [
        {"target": ev["target"], "reason": ev.get("result")}
        for ev in firestore_io.list_events(req.round, Action.REFEREE_REJECTED)
    ]
    return {
        "status": "success",
        "round": req.round,
        "score": score,
        "verified": verified,
        "rejected": rejected,
    }


@app.post("/propose")
def propose(req: RoundReq) -> dict[str, Any]:
    """Choose the highest-impact verified path and propose a minimal Terraform patch."""
    patch = _propose(req.round)
    if patch is None:
        return {"status": "nothing_to_patch", "round": req.round}
    return {
        "status": "proposed",
        "round": req.round,
        "target": patch.target_event,
        "misconfig": patch.remediation.misconfig,
        "title": patch.remediation.title,
        "summary": patch.remediation.summary,
        "diff": patch.remediation.diff,
    }


@app.post("/apply")
def apply(req: ApplyReq) -> dict[str, Any]:
    """Apply the approved patch for one path. Records the approval (the human confirmation
    that reached this endpoint IS the approval), then runs the targeted Terraform destroy;
    the gate in tools/terraform.py re-checks the approval in code before any change."""
    verified = _verified_paths(req.round)
    if not verified:
        return {"status": "error", "message": "no verified paths to apply"}
    patch = None
    for p in verified:
        candidate = terraform.build_patch(p)
        if candidate.target_event == req.target:
            patch = candidate
            break
    if patch is None:
        patch = terraform.build_patch(choose_path(verified))
    grant_approval(req.round, patch.target_event)
    _apply(req.round, patch)
    return {
        "status": "applied",
        "round": req.round,
        "target": patch.target_event,
        "summary": patch.remediation.summary,
    }


# --- Agent tools for Agent Runtime -----------------------------------------------------
# In agentic mode with AGENT_RUNTIME_ENGINE set, the agents reason on Agent Runtime and
# every tool call they make lands here (agentic/remote_tools.py), so credentials,
# Terraform and the guardrails never leave this service. call_tool only runs a tool while
# a step this engine started is in progress, and only that step's tools. Deliberately
# not behind _cursor_lock: the step that holds the lock is waiting on these calls.

@app.post("/tools/{name}")
def tool(name: str, args: dict[str, Any] = Body(default_factory=dict)) -> JSONResponse:
    try:
        return JSONResponse(agent_tools.call_tool(name, args))
    except Exception as e:  # the agent reads this and can react, instead of a dead turn
        return JSONResponse({"status": "error", "message": f"{type(e).__name__}: {e}"})


# --- Dashboard step cursor -------------------------------------------------------------
# The control room's buttons drive the round one agent at a time through control.py's
# in-memory cursor, served here so the deployed dashboard can reach it (AGENT_URL). The
# cursor lives in this process, so the service must run as a single instance
# (--max-instances=1). The lock keeps a double-click from running two steps at once.

_cursor_lock = threading.Lock()


def _run(fn) -> JSONResponse:
    try:
        return JSONResponse(fn())
    except Exception as e:  # surface agent errors to the UI instead of a dead button
        c = control._cursor
        return JSONResponse(
            {"status": "error", "message": f"{type(e).__name__}: {e}",
             "round": c["round"], "next": c["stage"], "nextLabel": "",
             "stepIndex": 0, "stepCount": control.STEP_COUNT, "score": 0, "target": None},
            status_code=500,
        )


def _drive(fn) -> JSONResponse:
    with _cursor_lock:
        return _run(fn)


@app.get("/state")
def state() -> JSONResponse:
    # Read-only and polled on every new event, so it never waits behind a running step.
    return _run(control._payload)


@app.post("/step")
def step() -> JSONResponse:
    return _drive(control.step)


@app.post("/round")
def run_round() -> JSONResponse:
    return _drive(control.run_round)


@app.post("/reset")
def reset() -> JSONResponse:
    return _drive(control.reset)


@app.post("/teardown")
def teardown() -> JSONResponse:
    return _drive(control.teardown)
