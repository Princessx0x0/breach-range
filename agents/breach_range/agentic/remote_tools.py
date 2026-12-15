"""The agents' tools as they exist on Agent Runtime: proxies that call the range engine.

Agent Runtime holds the reasoning; the engine (Cloud Run) holds the credentials, the
Terraform binary and the guardrails. Each proxy keeps its original tool's name, signature
and docstring, so the model sees exactly the same tool as in local mode, and forwards the
call to the engine's /tools/{name}, which runs the real function from tools.py.

Auth: the engine is private, so each call carries a Google-signed ID token for the
engine's URL, minted from the runtime's own identity (which holds run.invoker on it).
"""

from __future__ import annotations

import functools
import os
from typing import Any, Callable

import google.auth.transport.requests
import google.oauth2.id_token
import requests

from breach_range.agentic import tools

ENGINE_URL = os.environ.get(
    "RANGE_ENGINE_URL", "https://range-engine-720200460446.us-central1.run.app"
).rstrip("/")


def _post(name: str, args: dict[str, Any]) -> dict[str, Any]:
    headers = {"content-type": "application/json"}
    if ENGINE_URL.startswith("https://"):
        token = google.oauth2.id_token.fetch_id_token(google.auth.transport.requests.Request(), ENGINE_URL)
        headers["authorization"] = f"Bearer {token}"
    resp = requests.post(f"{ENGINE_URL}/tools/{name}", headers=headers, json=args, timeout=300)
    if resp.status_code != 200:
        return {"status": "error", "message": f"engine answered {resp.status_code}: {resp.text[:300]}"}
    return resp.json()


def _proxy(fn: Callable[..., dict[str, Any]]) -> Callable[..., dict[str, Any]]:
    @functools.wraps(fn)  # same name, signature and docstring, so the same declaration
    def call(**kwargs: Any) -> dict[str, Any]:
        return _post(fn.__name__, kwargs)

    return call


STAGE_TOOLS = {stage: [_proxy(fn) for fn in fns] for stage, fns in tools.STAGE_TOOLS.items()}
