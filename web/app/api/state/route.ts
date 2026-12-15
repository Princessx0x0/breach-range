import { NextResponse } from "next/server";

import { RUNNER, callRunner } from "@/lib/runner";

/**
 * The runner's view of the loop: what just happened and what the next step is. The status
 * banner reads this to narrate the game. Derived from the Firestore log, so it is correct
 * after a reload.
 */
export async function GET() {
  if (!RUNNER) {
    return NextResponse.json(
      { status: "error", message: "The runner is not configured (AGENT_URL unset)." },
      { status: 503 },
    );
  }
  try {
    const res = await callRunner("/state", "GET");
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
