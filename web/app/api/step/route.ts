import { NextResponse } from "next/server";

import { RUNNER, callRunner } from "@/lib/runner";

/**
 * Drives the step runner (the range engine on Cloud Run, or breach_range.control locally)
 * that steps the agents. The runner does the work and writes Firestore, which the
 * dashboard is already listening to; this route just forwards the trigger and returns the
 * runner's narration (what just happened / what is next) so the status banner can update
 * immediately.
 */
const ACTIONS: Record<string, string> = {
  step: "/step",
  round: "/round",
  reset: "/reset",
  teardown: "/teardown",
};

// A round or a reset (terraform apply) can take minutes.
export const maxDuration = 600;

export async function POST(req: Request) {
  if (!RUNNER) {
    return NextResponse.json(
      { status: "error", message: "The runner is not configured (AGENT_URL unset)." },
      { status: 503 },
    );
  }
  let action = "step";
  try {
    const body = (await req.json()) as { action?: string };
    if (body.action && body.action in ACTIONS) action = body.action;
  } catch {
    /* default to step */
  }

  try {
    const res = await callRunner(ACTIONS[action], "POST");
    const data = await res.json().catch(() => ({
      status: "error",
      message: `The runner answered ${res.status}.`,
    }));
    return NextResponse.json(data, { status: res.ok ? 200 : 502 });
  } catch {
    return NextResponse.json(
      { status: "error", message: "Could not reach the runner." },
      { status: 502 },
    );
  }
}
