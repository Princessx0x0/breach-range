# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Breach & Patch Range: the four agents, on Agent Runtime.

Recon, Attacker, Referee and Defender are Gemini agents (agentic/agents.py) that choose
their own tool calls. Here their tools are proxies (agentic/remote_tools.py) that call
the range engine on Cloud Run, which holds the credentials, Terraform and every
guardrail. The engine drives the round: for each step it opens a session on this runtime
with state {"stage": ..., "round": ...}, and the router below hands the turn to that
step's agent. The game data the dashboard reads lives in Firestore.
"""

from collections.abc import AsyncGenerator

from google.adk.agents import BaseAgent
from google.adk.agents.invocation_context import InvocationContext
from google.adk.apps import App
from google.adk.events import Event
from google.genai import types

from breach_range.agentic.agents import AGENT_SPECS, make_agent
from breach_range.agentic.remote_tools import STAGE_TOOLS
from breach_range.shared.config import ensure_vertex_env

# Point google-genai / ADK at Vertex in the sandbox project, location "global".
ensure_vertex_env()


class StageRouter(BaseAgent):
    """Runs the agent for the step named in session state. One agent per step, never a
    chain: the engine decides when the next step may start (after a human approval, for
    the Defender's apply), so the runtime never runs ahead of it."""

    async def _run_async_impl(self, ctx: InvocationContext) -> AsyncGenerator[Event, None]:
        stage = ctx.session.state.get("stage")
        agent = next((a for a in self.sub_agents if a.name == AGENT_SPECS.get(stage, ("",))[0]), None)
        if agent is None:
            yield Event(
                author=self.name, invocation_id=ctx.invocation_id,
                content=types.Content(role="model", parts=[types.Part(
                    text="Rounds are driven from the Breach Range dashboard; start a step there.")]),
            )
            return
        async for event in agent.run_async(ctx):
            yield event


# Root named "agents" to match agents-cli-manifest.yaml (root_agent_name) and
# gen_ai.agent.name telemetry; do not rename here alone.
root_agent = StageRouter(
    name="agents",
    description="Breach & Patch Range: Recon, Attacker, Referee and Defender, one step at a time.",
    sub_agents=[make_agent(stage, STAGE_TOOLS[stage]) for stage in AGENT_SPECS],
)

app = App(name="breach_range", root_agent=root_agent)
