# Breach Range

**I built a security game where four Gemini agents attack and defend a deliberately misconfigured Google Cloud project, and the one that keeps score is not allowed to trust the attacker.**

A public bucket leaks a service-account key. That key can mint tokens for a project owner. Recon maps it, the Attacker claims the path, the Referee re-checks every link against live GCP, and the Defender proposes a Terraform fix that **cannot run until a human clicks approve**. Round by round, the attack graph goes dark.

🥉 **3rd place, GDG London AI DevCamp 2026 hackathon** (31 Oct 2026)

![Control room](docs/control-room-1.png)

![Control room](docs/control-room-2.png)


**Stack:** Gemini (Flash + Pro) · Google ADK · Vertex AI Agent Runtime · Cloud Run · Firestore · IAM, Cloud Storage, Policy Troubleshooter, Connectivity Tests, Org Policy, Billing Budgets · Terraform · Python (FastAPI) · Next.js 16 + React 19 · Cytoscape.js

---

## In numbers

| | |
|---|---|
| Agents, each with its own service account | **4** (Recon, Attacker, Referee, Defender) |
| Agents that can change the project | **1**, and only after a human approves |
| Seeded misconfigurations in the live demo | **2** chained (public bucket → key → owner) + **1** decoy the Referee rejects (`seed_level = 5`) |
| Score across the demo | **2 → 0** in two rounds |
| Working credentials an outsider could take from the "leak" | **0** (the key is disabled and the leaked file has no private key) |
| Unit tests on the guardrails, scoring and approval gate | **29** |
| Agents deployed to Vertex AI Agent Runtime | the morning of the hackathon (31 Oct) |
| Build time | **13 days**, alongside my DevCamp agent project |
| Cost | ~£14 |

---

## 🎮 How the game works

```
Recon ──► Attacker ──► Referee ──► Defender ──► (human approves) ──► Recon ...
 reads      claims       verifies     proposes       applies
 GCP        paths        for real     a patch        the patch
```

Each agent is a Gemini model that decides which tools to call and in what order. What it is *allowed* to do is decided by those tools, in code.

1. **Recon** reads the sandbox project (service accounts, IAM policies, buckets and their objects) and writes an attack graph to Firestore: nodes are resources, edges are "this can reach that".
2. **Attacker** walks the graph from anything an outsider can touch (a public bucket, an exposed instance) to anything holding `roles/owner` or `roles/editor`, and claims every path it finds.
3. **Referee** ignores the Attacker's reasoning. It goes back to GCP and re-checks each edge on its own. One broken link rejects the whole path. Only the Referee sets the score.
4. **Defender** takes the highest-impact verified path and proposes the smallest Terraform change that breaks it. Then it stops and waits.
5. **A human approves** in the dashboard. Only then does the patch apply, and the next round starts.

The game ends when the Referee can reach nothing.

![Attack graph showing round 1 complete](docs/control-room-3.png)

![Attack agent explaining a chain it could not claim](docs/control-room-4.png)


---

## Architecture

![Architecture](docs/architecture.png)


- **Agents (Vertex AI Agent Runtime):** four ADK `LlmAgent`s behind a small router that runs exactly one agent per step. Flash for Recon and Referee (structured, high-volume), Pro for the Attacker and Defender (harder reasoning). Their tools are thin proxies: every call goes back to the range engine.
- **Range engine (Cloud Run, private):** a FastAPI service that does the privileged work: authenticated GCP reads, Policy Troubleshooter and Connectivity Tests, and Terraform. It holds the credentials and every guardrail, and only runs the tools that belong to the step in progress. One always-on instance, invoked only with an ID token.
- **Sandbox project:** a throwaway GCP project built by `bootstrap.sh` with a budget alert, its own Firestore database and a versioned, non-public Terraform state bucket. `teardown.sh` deletes it.
- **Seeded misconfigurations:** Terraform in `sandbox/seed/`. Every planted resource carries a `misconfig=mc-0N` label, so the graph is tagged from ground truth, never guessed.
- **State:** Firestore. `graph/current` is the live graph. `events` is an append-only log of every action.

### Why Firestore is the source of truth
I started on Google's Agent Development Kit (ADK) and hit a wall: at the time, its streaming was built for **one human talking to one agent**, not for several agents handing work to each other while a dashboard watches. Rather than fight the stream, I took it off the critical path. Every agent reads its input from Firestore and writes its result back, and the dashboard listens to Firestore directly. No agent depends on another agent's stream, and if a connection drops mid-demo, the graph and the score keep moving. This was the decision the judges asked about most.
- **Control room (Cloud Run):** Next.js reading Firestore through real-time listeners, with buttons that advance the game one agent at a time so I can narrate.
- **Fallback:** `BREACH_RANGE_MODE=deterministic` swaps the Gemini agents for fixed-logic versions of the same four roles, in case the models misbehave before a demo.

---

## Security design decisions

### 1. The model reasons, the code decides
**Decision:** Every agent is free to choose its own tool calls, but each tool checks what it's given before anything is written.
**Why:** A prompt is a suggestion. If the only thing stopping the Defender from deleting a bucket is a sentence in its instructions, that's not a control.
**Proof:**
| Agent | What the tool refuses |
|---|---|
| Recon | An edge that doesn't exist: every recorded edge is re-checked against GCP before it enters the graph, and misconfig tags come from seed labels, never the model |
| Attacker | A claim whose edges don't connect, that doesn't start somewhere an outsider can reach, or doesn't end at owner/editor |
| Referee | A ruling that doesn't match its checks: `verified` needs every edge checked and passing, `rejected` needs a check that failed |
| Defender | Any fix that fails `terraform validate` / `plan`, creates or replaces anything, touches anything outside the seeded misconfigs, or changes more than 2 resources |
| Everyone | Calling another step's tools: during the Attacker's turn, the engine won't run Recon's GCP reads or the Defender's Terraform |

These are covered by `test_agentic_guards.py` (16 tests).

### 2. The scorekeeper never trusts the attacker
**Decision:** The Referee reads *what* the Attacker claimed, then re-derives *whether it's true* with its own read-only checks.
**Why:** An agent that marks its own homework proves nothing. If the score drops, it should be because a separate agent went back to the real config and could no longer get through.
**Proof:**
| Edge | How the Referee re-checks it |
|---|---|
| Bucket **leaks a key** | Is the bucket still public *right now*, and does it still hold a file naming that service account? |
| SA **can become** another SA | **IAM Policy Troubleshooter**: can this principal really get `iam.serviceAccounts.getAccessToken` on the target? |
| Firewall **allows ingress** | **Connectivity Tests** (wired in `verify.py`, ready for the network misconfigs) |
| Anything else | Rejected. The Referee never confirms what it can't independently see. |

Each verdict is written to the event log *with the reason*, so the audit trail says why, not just what.

### 3. Allow policies aren't the whole truth
**Decision:** Recon and the Attacker reason over the **bindings** they can see. The Referee asks Policy Troubleshooter, which evaluates the whole picture: allow and deny policies, and IAM **conditions**.
**Why:** In real GCP, a binding can look like it grants a permission while a condition or a deny policy stops it from ever applying. Reading `getIamPolicy` alone gives you false positives. Keeping the Attacker greedy surfaces every *possible* path; the Referee's job is to catch the ones that aren't real.
**Proof:** the demo included a decoy (MC-05). `ci-deployer` appears to hold `tokenCreator` on a `decoy-admin` account with `roles/editor`, but the binding carries an IAM condition that is always false (`request.time < 2000-01-01`), so it never applies. Recon reads the policy at version 3 so the conditional binding isn't silently dropped, the Attacker claims the path, and the Referee's Troubleshooter check rejects it (screenshot above).

### 4. Human approval is enforced in code, not in a prompt
**Decision:** The Defender writes a revised Terraform file. The engine validates and plans it, and the **exact plan file that passed the guardrail** is what a human approves. Applying looks for an `approval.granted` event for that path first, and refuses otherwise.
**Why:** If the gate lived in instructions, the right wording could talk the system past it. In code, there's no wording that works. Approving a plan (not a description of one) means what I approved is exactly what runs.
**Proof:** `test_apply_refused_without_approval`. And the approval API refuses to approve anything that was never proposed (`409`).

### 5. The agents never hold write access
| Who | Runs as | Can read | Can write GCP? |
|---|---|---|---|
| Agents on Agent Runtime | Agent Runtime identity | Viewer, IAM Security Reviewer, Connectivity Tests, Firestore | ❌ write roles deliberately not granted |
| Attacker's tools | (via the engine) | **The Firestore graph only. No GCP access at all.** | ❌ |
| Range engine | `range-engine` SA, private Cloud Run | Same reads | ✅ only an approved plan, only in the sandbox |
| Dashboard | `breach-range-web` SA | Firestore | Only `approval.granted` events, and `run.invoker` on the engine |

The Attacker having zero cloud permissions is my favourite line in this table. It can only reason over the map Recon drew.

### 6. A realistic leak that can't actually be used
**Decision:** The "leaked key" is a real key on a real service account, but it's **disabled the moment Terraform creates it**, and the file in the public bucket carries a redacted private key.
**Why:** The agents need a genuine key resource and a genuine `allUsers` binding to reason about. Nobody on the internet should get a working path to owner because I entered a hackathon.

### 7. Org guardrails: punch the smallest hole, then close it
**Decision:** My org blocks service-account key creation and `allUsers` bindings, which is exactly what MC-01 needs. `org-exceptions.sh` adds **project-level** exceptions for the sandbox only, and `--undo` removes them.
**Why:** Turning off an org policy for the whole org to make a demo work is how demos become incidents.

### 8. The event log is append-only
**Decision:** There is no update or delete function for events. Corrections are new events. Browsers can read the game state but can't write to Firestore at all (`firestore.rules`).
**Why:** The log is the audit trail. Cloud Audit Logs on the sandbox give a second, independent record of what the Defender actually changed.

### 9. The smallest fix that breaks the chain
**Decision:** The Defender patches the **entry** misconfiguration of the highest-impact path, by removing the one Terraform block that creates it. The plan guardrail caps any fix at two changed resources.
**Why:** Cutting the first edge denies an outsider the whole chain in one change. Over-broad patches that break legitimate access are the most common failure in real remediation.

---

## The demo

The judges and the course instructor loved it. What stood out to them was the angle: I'd found a real limit in ADK (agent-to-agent streaming) and designed around it, instead of building another chatbot.

I presented a **screen recording** of a full run rather than going live. Recon reading the project and the Defender's Terraform apply each took long enough to stall a stage demo, so recording it meant the judges saw every step without the waiting.

- **Round 1:** Recon draws the project. The Attacker lights up `public bucket → ci-deployer → org-admin (owner)`. The Referee confirms both links against live GCP. **Score: 2.**
- **Defender proposes:** *"Remove public access from the asset bucket."* The diff appears on screen. I click approve.
- **Round 2:** The bucket is private. The Attacker finds no way in. The Referee confirms. **Score: 0. The graph goes dark.**

![Approval card and patch diff](docs/approval.png)


---

## What broke and how I fixed it

| What happened | Cause | Fix |
|---|---|---|
| Referee and Defender reads failed against the live project | My event queries combined a filter with `order_by`, which Firestore rejects without a composite index | Query one auto-indexed field, filter the rest in Python. The log is tiny |
| After the patch, the graph **didn't** go dark | The Attacker treated "any node with no incoming edge" as an entry point, so the stranded CI service account came back as a phantom way in | An entry point is now only something an outsider can touch with **no credentials**: a public bucket or an exposed instance |
| The game couldn't reach "secured" | In a clean round the Attacker finds nothing and the Referee has nothing to rule on, so there are no events to tell the runner what's next | A small step cursor tracks whose turn it is. Firestore stays the source of truth for data and approvals |
| Terraform couldn't plant MC-01 | Org policies blocked key creation and `allUsers` (the guardrails doing their job) | Project-scoped exceptions with an undo script |
| The first dashboard had live data and dead buttons | The UI read Firestore but nothing could drive the agents | A local step runner + a status banner that narrates each step in plain English |
| The calm design "read as underwhelming" on a projector | I reused my travel app's editorial style | A dark console where colour tracks the phase: mapping, threat, verifying, secured |
| The agents couldn't do the privileged work inside Agent Runtime | Credentials and the Terraform binary don't fit cleanly in the runtime container | Split it: Agent Runtime does the reasoning, a private range engine on Cloud Run holds the credentials, Terraform and guardrails, and the agents' tools call it |
| The dashboard couldn't reach the private engine | The engine refuses unauthenticated calls (on purpose) | The dashboard mints an ID token from its own service account, which holds `run.invoker` on the engine |
| An agent sometimes stopped before finishing its job | LLMs end turns early | The engine tells it once what's missing, then fails the step loudly instead of carrying on with half a result |
| A live run was too slow for a stage | Recon reading live GCP and Terraform applying the fix each take a while | Recorded a full run and presented the recording. Nothing broke on the day |

---

## What I learned

- **Separation of duties is an architecture, not a slide.** The strongest governance control here is that the agent that finds problems can't fix them, the one that fixes them can't approve itself, and the one that scores them can't be lied to.
- **`getIamPolicy` tells you what's allowed, not what's possible.** Policy Troubleshooter is the difference between "there's a binding" and "this principal can actually do it".
- **Let the model choose, let the code decide.** Gemini picks the tool calls; plain code checks every claim, ruling and plan. That's what made it safe to give an LLM a Terraform tool.
- **Keep a deterministic fallback.** The same four roles in fixed logic meant a bad model day couldn't sink the demo.
- **Org policies are friends.** Two of them stopped me planting a public key. That's what they're for.
- **Breaking the first link is usually enough.** One approved change closed the whole chain.

---

## What I'd do next

- **Put an identity in front of the approve button.** The dashboard is public and the approval route checks that a fix was proposed, but not *who* is approving. Next step: Identity-Aware Proxy in front of the dashboard, with the approver's identity written into the event.
- **Score insider paths too.** After round 1, `ci-deployer` can still impersonate the owner. It's no longer reachable from outside, so the score is 0, but it's still a risk. A second scoring mode for "assumed breach" would surface it.
- **Split the engine's identity.** The range engine's service account holds the union of every role (read, verify and write), and the per-agent accounts in `sandbox/iam` aren't used at runtime yet. Next: impersonate a read-only account for Recon/Referee tools and a write account only for an approved apply, with custom roles instead of `securityAdmin` / `storage.admin`.
- **Publish the eval scores.** There's an LLM-as-judge eval (`tests/eval/breach_eval.yaml`) that checks the Referee verifies the real path and rejects the decoy. Next: run it across model and prompt changes and report the numbers.
- **More misconfigurations:** the open SSH firewall rule (MC-03) and the over-privileged VM (MC-04).
- **Faster rounds:** cache the Recon graph within a round and apply patches in the background, so it can run live instead of from a recording.
- **Gray-box mode:** start the Attacker from one stolen low-privilege credential and see how far it gets.

### Where this is going
Breach Range is the safe, config-only version of a pentesting tool I'm building. Most AI pentesting agents make up commands as they go, and in my testing that mostly hit dead ends: they only get far on systems that are already wide open. My approach is a **curated bank of commands, each tagged with metadata** (what it needs, what it reveals, when it applies). One agent reads the current state of the target, and another matches that state against the metadata to pick the next command from the bank. The agent chooses; it doesn't invent.

---

## Repo layout
```
sandbox/            bootstrap, org exceptions, service-account scripts, teardown, Terraform (seeded misconfigs)
agents/             the Gemini agents (agentic/), the ADK app for Agent Runtime (agent.py),
                    the range engine (range_engine.py), verify + Terraform guardrails (tools/)
agents/tests/       guardrails, scoring, path-finding, approval gate, schema drift, eval
range-engine/       Dockerfile + Cloud Build for the engine
deploy.sh           deploys Agent Runtime, the engine and the dashboard
web/                Next.js control room (graph, threat meter, event feed, patch diff, approval)
firestore-schema.json   the data contract both sides follow
firestore.rules         read-only to browsers, no client writes
```

<details><summary>Run it yourself</summary>

```bash
# 1. Sandbox project (needs a billing account; ORG_ID optional)
PROJECT_ID=<your-sandbox> BILLING_ACCOUNT=<id> ./sandbox/bootstrap.sh
terraform -chdir=sandbox init && terraform -chdir=sandbox apply

# 2a. Run locally: step runner + control room
cd agents && pip install -e .[dev] && python -m breach_range.control
cd web && cp .env.example .env.local && npm install && npm run dev

# 2b. Or deploy everything (Agent Runtime, range engine, dashboard)
./deploy.sh

# 3. When you're done
PROJECT_ID=<your-sandbox> ./sandbox/teardown.sh
```
</details>

*Built by Princess Okafor · October 2026 · GDG London AI DevCamp hackathon*
