"""The four agents as Gemini agents that choose their own tool calls (agentic mode).

Each agent decides what to inspect and what to conclude through small tools; the tools
hold the guardrails in code (see tools.py), so no prompt can make Recon invent a resource,
the Attacker touch GCP, the Referee confirm an unchecked path, or the Defender apply an
unreviewed change.
"""
