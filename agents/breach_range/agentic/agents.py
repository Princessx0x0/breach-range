"""The four Gemini agents, and run_stage() which runs one of them for a round step.

Model tiering follows shared/config.py: Flash for Recon and Referee, Pro for Attacker and
Defender. Each agent is told its job and its limits, but the limits are enforced by its
tools (agentic/tools.py), not by these prompts.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Callable

import google.auth
import google.auth.transport.requests
import requests

from google.adk.agents import LlmAgent
from google.adk.models import Gemini
from google.adk.runners import InMemoryRunner
from google.genai import types

from breach_range.agentic import tools
from breach_range.attacker.agent import find_paths
from breach_range.shared.config import MODEL_BY_AGENT, ensure_vertex_env

ensure_vertex_env()

_STYLE = (
    "Call independent tools in the same turn so they run in parallel. Base every statement "
    "on what a tool returned. When you are done, reply with two or three plain sentences "
    "for an audience watching the game: what you did and what you found. No markdown, "
    "no em dashes."
)

RECON = (
    "You are Recon in a live cloud attack-and-defend exercise on the GCP sandbox project. "
    "Map how an outsider could escalate to power. Inventory the service accounts, their "
    "project roles, the IAM policies on the accounts, and the storage buckets. Inspect the "
    "objects in any public bucket for leaked key files, and say plainly whether the key "
    "material looks usable or is redacted; an exposed key file naming an account still "
    "counts as a leak. Record every leaked key "
    "(record_leaked_key) and every tokenCreator grant between service accounts "
    "(record_impersonation), including conditional grants; whether a condition blocks a "
    "grant is the Referee's call, not yours. Then publish_graph. You only read; you change "
    "nothing. " + _STYLE
)

ATTACKER = (
    "You are the Attacker, a red-team planner. You have no access to the cloud and can do "
    "no damage: you see only the attack graph Recon published. Read it and find every "
    "chain of edges from a resource an outsider can reach (a public bucket or exposed "
    "instance) to an account holding roles/owner or roles/editor. Claim each chain "
    "separately with claim_path, one claim per distinct target. Reason over allow "
    "relationships only and claim optimistically: anything that looks walkable gets "
    "claimed, and the Referee decides what is real. " + _STYLE
)

REFEREE = (
    "You are the Referee, the honest scorekeeper. List the Attacker's claims. For every "
    "edge on every claim, run the matching live check: check_leaked_key, "
    "check_impersonation or check_network_ingress. Rule on each claim with rule_on_claim: "
    "verified only if every edge holds, rejected if any check fails. Call out any decoy: a "
    "grant that exists on paper but does not actually apply. Then finalize_score. "
    + _STYLE
)

DEFENDER = (
    "You are the Defender. List the verified paths; if there are none, say the project is "
    "secure and stop. Otherwise pick the fix with the most impact: cutting a path at its "
    "entry point (for example public access to a bucket) closes every path through it. "
    "Read the Terraform, then write the minimal change: remove only the resource block "
    "that creates that misconfiguration and leave the rest of the file exactly as it was. "
    "Call propose_fix with the complete revised file. If it is rejected, read the reason, "
    "correct the file and try again. A human must approve the plan before anything "
    "changes; you never apply it yourself. " + _STYLE
)


def make_agent(stage: str, agent_tools: list | None = None) -> LlmAgent:
    """The agent for a round step. Locally its tools are the functions in tools.py; on
    Agent Runtime they are remote_tools.py proxies that call the same functions in the
    engine."""
    name, instruction = AGENT_SPECS[stage]
    return LlmAgent(
        name=name,
        model=Gemini(model=MODEL_BY_AGENT[name], retry_options=types.HttpRetryOptions(attempts=3)),
        instruction=instruction,
        tools=agent_tools if agent_tools is not None else tools.STAGE_TOOLS[stage],
        # Low thinking keeps each turn quick; correctness is held by the tools, not by
        # how long the model deliberates.
        generate_content_config=types.GenerateContentConfig(
            temperature=0.2,
            thinking_config=types.ThinkingConfig(thinking_level=types.ThinkingLevel.LOW),
        ),
    )


# stage -> (agent name, instruction). The Defender's step is called "propose".
AGENT_SPECS = {
    "recon": ("recon", RECON),
    "attacker": ("attacker", ATTACKER),
    "referee": ("referee", REFEREE),
    "propose": ("defender", DEFENDER),
}

KICKOFF = {
    "recon": "Round {round}. Map the project.",
    "attacker": "Round {round}. Recon has published the graph. Find and claim the paths.",
    "referee": "Round {round}. The Attacker has made its claims. Verify them.",
    "propose": "Round {round}. The Referee has ruled. Propose a fix.",
}

# Where the agents run. Set AGENT_RUNTIME_ENGINE to the Agent Runtime resource
# (projects/.../locations/.../reasoningEngines/...) and each step runs there, its tools
# calling back into this engine. Unset, the agents run in this process.
# AGENT_RUNTIME_URL overrides the endpoint (a local copy of the runtime app, for testing).
RUNTIME_ENGINE = os.environ.get("AGENT_RUNTIME_ENGINE", "")
RUNTIME_APP = "breach_range"


def _runtime_url() -> str:
    if url := os.environ.get("AGENT_RUNTIME_URL"):
        return url.rstrip("/")
    location = RUNTIME_ENGINE.split("/locations/", 1)[1].split("/", 1)[0]
    return f"https://{location}-aiplatform.googleapis.com/reasoningEngines/v1/{RUNTIME_ENGINE}/api"


def _runtime_headers(url: str) -> dict[str, str]:
    headers = {"content-type": "application/json"}
    if url.startswith("https://"):
        creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        creds.refresh(google.auth.transport.requests.Request())
        headers["authorization"] = f"Bearer {creds.token}"
    return headers


def runs_on_runtime() -> bool:
    return bool(RUNTIME_ENGINE or os.environ.get("AGENT_RUNTIME_URL"))


def _unfinished(stage: str, ctx: tools._Stage) -> str | None:
    """What the agent still owes before its step counts as done, or None."""
    if stage == "recon" and not ctx.published:
        return "You have not called publish_graph yet. Record what you found, then publish."
    if stage == "attacker":
        if ctx.graph is None:
            return "Read the attack graph and claim the paths you find."
        # A coach, not an answer key: say there is more to find, never which chain.
        if len(ctx.claims) < len(find_paths(ctx.graph)):
            return "Look again: there are chains from a public entry to an owner or editor account you have not claimed."
    if stage == "referee" and ctx.score is None:
        unruled = [p.id for p in ctx.claims if p.id not in ctx.rulings]
        return f"Finish refereeing: rule on {unruled or 'every claim'} after checking each edge, then finalize_score."
    if stage == "propose" and ctx.fix is None and not ctx.nothing_to_patch:
        return "No fix is proposed yet. Write the revised Terraform and call propose_fix."
    return None


@dataclass
class StageResult:
    summary: str
    tool_calls: list[str] = field(default_factory=list)
    seconds: float = 0.0
    where: str = "local"
    ctx: tools._Stage | None = None


def _local_sender(stage: str, result: StageResult, on_call) -> Callable[[str], None]:
    runner = InMemoryRunner(agent=make_agent(stage), app_name=RUNTIME_APP)
    session = runner.session_service.create_session_sync(app_name=RUNTIME_APP, user_id="range")

    def send(text: str) -> None:
        msg = types.Content(role="user", parts=[types.Part(text=text)])
        for event in runner.run(user_id="range", session_id=session.id, new_message=msg):
            for call in event.get_function_calls():
                on_call(call.name)
            if event.is_final_response() and event.content and event.content.parts:
                text_out = "".join(p.text or "" for p in event.content.parts if not p.thought).strip()
                if text_out:
                    result.summary = text_out

    return send


def _runtime_sender(stage: str, round: int, result: StageResult, on_call) -> Callable[[str], None]:
    """Run the step's agent on Agent Runtime through its /api passthrough: create a
    session whose state names the step (the runtime's router picks the agent from it),
    then stream /run_sse. The agent's tool calls come back to this engine's /tools."""
    base = _runtime_url()
    resp = requests.post(
        f"{base}/apps/{RUNTIME_APP}/users/range/sessions",
        headers=_runtime_headers(base), json={"state": {"stage": stage, "round": round}}, timeout=60,
    )
    resp.raise_for_status()
    session_id = resp.json()["id"]

    def send(text: str) -> None:
        body = {"app_name": RUNTIME_APP, "user_id": "range", "session_id": session_id,
                "new_message": {"role": "user", "parts": [{"text": text}]}}
        with requests.post(f"{base}/run_sse", headers=_runtime_headers(base), json=body,
                           stream=True, timeout=(30, 540)) as r:
            r.raise_for_status()
            for line in r.iter_lines(decode_unicode=True):
                if not line or not line.startswith("data:"):
                    continue
                event = json.loads(line[5:])
                if event.get("error") or event.get("errorMessage") or event.get("error_message"):
                    raise RuntimeError(f"agent runtime: {event}")
                parts = (event.get("content") or {}).get("parts") or []
                for part in parts:
                    call = part.get("functionCall") or part.get("function_call")
                    if call:
                        on_call(call.get("name"))
                text_out = "".join(p.get("text") or "" for p in parts if not p.get("thought")).strip()
                if text_out and event.get("author") != "user":
                    result.summary = text_out

    return send


def run_stage(stage: str, round: int) -> StageResult:
    """Run one agent for one round step, on Agent Runtime when configured, otherwise in
    this process. If it stops before finishing its job, it is told what is missing once;
    if it still has not finished, the step fails loudly."""
    ctx = tools.begin(round, stage)
    result = StageResult(summary="", ctx=ctx, where="agent-runtime" if runs_on_runtime() else "local")
    start = time.perf_counter()

    def on_call(name: str) -> None:
        result.tool_calls.append(name)
        print(f"[{stage} r{round} {result.where} +{time.perf_counter() - start:5.1f}s] {name}", flush=True)

    try:
        send = (_runtime_sender(stage, round, result, on_call) if runs_on_runtime()
                else _local_sender(stage, result, on_call))
        send(KICKOFF[stage].format(round=round))
        missing = _unfinished(stage, ctx)
        if missing:
            send(missing)
            missing = _unfinished(stage, ctx)
            # Missing a chain is the Attacker's own judgment call; anything else is unfinished work.
            if missing and not (stage == "attacker" and ctx.graph is not None):
                raise RuntimeError(f"the {stage} agent stopped before finishing: {missing}")
    finally:
        tools.end()
    result.seconds = time.perf_counter() - start
    print(f"[{stage} r{round}] done on {result.where} in {result.seconds:.1f}s, "
          f"{len(result.tool_calls)} tool calls", flush=True)
    return result
