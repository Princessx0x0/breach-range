import { GoogleAuth, type IdTokenClient } from "google-auth-library";

/**
 * Calls the step runner at AGENT_URL. Locally that is `python -m breach_range.control`
 * (plain http, no auth). In the cloud it is the range engine on Cloud Run, which does not
 * allow unauthenticated calls, so we attach an ID token for the dashboard's own service
 * account (that SA holds run.invoker on the engine). google-auth-library mints it from
 * the metadata server on Cloud Run.
 */
export const RUNNER = process.env.AGENT_URL;

let idClient: Promise<IdTokenClient> | undefined;

async function authHeaders(): Promise<Record<string, string>> {
  if (!RUNNER?.startsWith("https://")) return {};
  try {
    idClient ??= new GoogleAuth().getIdTokenClient(new URL(RUNNER).origin);
    const headers = await (await idClient).getRequestHeaders();
    const authorization = headers.get("authorization");
    return authorization ? { authorization } : {};
  } catch (err) {
    idClient = undefined; // retry on the next call
    // Not on GCP, or no identity: the engine will answer 401/403 and the UI shows it.
    console.error("runner: could not mint an ID token for", RUNNER, err);
    return {};
  }
}

export async function callRunner(path: string, method: "GET" | "POST"): Promise<Response> {
  return fetch(`${RUNNER}${path}`, {
    method,
    headers: await authHeaders(),
    cache: "no-store",
  });
}
