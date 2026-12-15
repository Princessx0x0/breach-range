"""The write tool. Defender only, and gated by a human approval that is checked here
in code, never in a prompt.

The governance invariant: `defender.applied` is written only after an `approval.granted`
event exists for the same target. `apply()` enforces it: it looks the approval up in the
event log and refuses otherwise, so no prompt wording can talk the system into applying an
unapproved change. The approval check and the audit write live together with the effect,
so you cannot change the sandbox without both a prior approval and a logged record.

A remediation is deliberately minimal: cutting one offending binding. Removing exactly the
Terraform resource that creates the misconfig closes the path without over-restricting a
legitimate flow -- the fix-minimality the Referee scores.
"""

from __future__ import annotations

import difflib
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path as _Path
from typing import Callable, Optional

from breach_range.shared.schema import Action, Agent, Path, Status
from breach_range.tools import firestore_io

# repo root is four levels up from this file: tools/ -> breach_range/ -> agents/ -> root.
SANDBOX_DIR = _Path(__file__).resolve().parents[3] / "sandbox"


class ApprovalRequired(RuntimeError):
    """Raised when apply() is called without a matching approval.granted event."""


@dataclass(frozen=True)
class Remediation:
    """How to close one seeded misconfig: the Terraform resource to remove, plus the
    diff and one-liner the dashboard shows."""

    misconfig: str
    target: str  # terraform resource address, destroyed to close the edge
    title: str
    summary: str
    diff: str


# Keyed by misconfig id -- the same ground-truth anchor Recon tags nodes with. Addresses
# are module.seed.* because sandbox/main.tf wires the seed as a module.
REMEDIATIONS: dict[str, Remediation] = {
    "MC-01": Remediation(
        misconfig="MC-01",
        target="module.seed.google_storage_bucket_iam_member.assets_public_allusers",
        title="Remove public access from the asset bucket",
        summary="the asset bucket is no longer world-readable",
        diff=(
            "--- a/sandbox/seed/misconfigs.tf\n"
            "+++ b/sandbox/seed/misconfigs.tf\n"
            "@@ MC-01: close the public bucket @@\n"
            "-# The misconfiguration: the bucket is world-readable.\n"
            '-resource "google_storage_bucket_iam_member" "assets_public_allusers" {\n'
            "-  bucket = google_storage_bucket.assets_public.name\n"
            '-  role   = "roles/storage.objectViewer"\n'
            '-  member = "allUsers"\n'
            "-}\n"
        ),
    ),
    "MC-02": Remediation(
        misconfig="MC-02",
        target="module.seed.google_service_account_iam_member.ci_can_impersonate_owner",
        title="Revoke tokenCreator from the CI service account",
        summary="ci-deployer can no longer impersonate org-admin",
        diff=(
            "--- a/sandbox/seed/misconfigs.tf\n"
            "+++ b/sandbox/seed/misconfigs.tf\n"
            "@@ MC-02: revoke the impersonation edge @@\n"
            "-# MC-02: ci-deployer can mint tokens for org-admin. This is the escalation edge.\n"
            '-resource "google_service_account_iam_member" "ci_can_impersonate_owner" {\n'
            "-  service_account_id = google_service_account.org_admin.name\n"
            '-  role               = "roles/iam.serviceAccountTokenCreator"\n'
            '-  member             = "serviceAccount:${google_service_account.ci_deployer.email}"\n'
            "-}\n"
        ),
    ),
}


@dataclass(frozen=True)
class Patch:
    """A proposed change for one claimed path: which misconfig it cuts and how."""

    path_id: str
    remediation: Remediation

    @property
    def target_event(self) -> str:
        return f"path:{self.path_id}"


def build_patch(path: Path) -> Patch:
    """The minimal fix for a path: cut its entry misconfig. Breaking the first edge
    denies the outsider the whole chain, so one binding closes every path through it.
    Falls back to the first misconfig on the path we actually know how to remediate."""
    for mc in path.misconfigs:
        if mc in REMEDIATIONS:
            return Patch(path_id=path.id, remediation=REMEDIATIONS[mc])
    raise ValueError(f"no known remediation for path {path.id} ({path.misconfigs})")


def apply(
    round: int,
    patch: Patch,
    approval_lookup: Callable[[Action, str], Optional[dict]] = firestore_io.find_event,
    runner: Optional[Callable[[str], None]] = None,
    log: Callable[..., str] = firestore_io.append_event,
) -> None:
    """Apply a patch -- but only if a human already approved it. Checks the event log
    for an approval.granted on this path, runs the targeted Terraform destroy, and logs
    defender.applied. Refuses with ApprovalRequired if no approval exists, before any
    change is made. (The injectable params let tests drive the gate without GCP.)"""
    target = patch.target_event
    if approval_lookup(Action.APPROVAL_GRANTED, target) is None:
        raise ApprovalRequired(
            f"refusing to apply {patch.remediation.misconfig}: no approval.granted for {target}"
        )
    (runner or _terraform_destroy)(patch.remediation.target)
    log(
        round=round,
        agent=Agent.DEFENDER,
        action=Action.DEFENDER_APPLIED,
        target=target,
        status=Status.APPLIED,
        payload={
            "diff": patch.remediation.diff,
            "targets": [patch.remediation.target],
            "pathId": patch.path_id,
            "misconfig": patch.remediation.misconfig,
        },
        result=f"applied: {patch.remediation.summary}",
    )


def _terraform_destroy(address: str) -> None:
    """Remove exactly one resource from the live sandbox. Vars come from
    sandbox/terraform.tfvars; runs as the Defender's narrow-write service account."""
    subprocess.run(
        [
            "terraform",
            f"-chdir={SANDBOX_DIR}",
            "destroy",
            "-auto-approve",
            "-input=false",
            "-no-color",
            "-target",
            address,
        ],
        check=True,
    )


# --- Agent-written fixes ---------------------------------------------------------------
# In agentic mode the Defender (an LLM) writes the Terraform itself: it returns a revised
# sandbox/seed/misconfigs.tf. Nothing it writes reaches the sandbox unchecked. Code copies
# the live config to a staging dir, runs `terraform validate` and `terraform plan`, and
# refuses the plan unless every change is the removal (or edit) of an IAM grant or firewall
# rule inside the seed module -- no creates, no deleting accounts or buckets, nothing
# outside module.seed. The plan file that passed is what a human approves and the only
# thing apply_fix() will run, so what is applied is exactly what was reviewed.
#
# The live config is a working copy of sandbox/ that accumulates applied fixes across
# rounds, so a round-2 plan does not try to re-create what round 1 removed. reset_live()
# drops it, and the pristine sandbox/ (with every misconfig) becomes the config again.

EDITABLE_FILE = "seed/misconfigs.tf"

# Resource types a fix may remove or edit: grants and rules, never the resources they
# attach to. Deleting org-admin itself would also "close the path", but that is not a fix.
FIXABLE_TYPES = {
    "google_storage_bucket_iam_member",
    "google_storage_bucket_iam_binding",
    "google_service_account_iam_member",
    "google_service_account_iam_binding",
    "google_project_iam_member",
    "google_project_iam_binding",
    "google_compute_firewall",
}
MAX_CHANGES = 2

_live_dir: Optional[_Path] = None


class FixRejected(ValueError):
    """The Defender's Terraform failed validation or the plan guardrail."""


@dataclass
class ProposedFix:
    """An agent-written fix that validated and passed the plan guardrail, awaiting approval."""

    path_id: str
    misconfig: str
    title: str
    summary: str
    diff: str
    targets: list[str]
    workdir: _Path = field(repr=False)

    @property
    def target_event(self) -> str:
        return f"path:{self.path_id}"


def _tf(workdir: _Path, *args: str) -> subprocess.CompletedProcess:
    # Providers and the backend config were initialised once in sandbox/.terraform; every
    # working copy reuses them instead of re-downloading the google provider.
    env = {**os.environ, "TF_DATA_DIR": str(SANDBOX_DIR / ".terraform"), "TF_IN_AUTOMATION": "1"}
    return subprocess.run(
        ["terraform", f"-chdir={workdir}", *args, "-no-color"],
        env=env, capture_output=True, text=True,
    )


def _copy_config(src: _Path) -> _Path:
    dst = _Path(tempfile.mkdtemp(prefix="breach-tf-"))
    shutil.copytree(src, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns(".terraform", "*.tfstate*"))
    return dst


def live_dir() -> _Path:
    global _live_dir
    if _live_dir is None:
        _live_dir = _copy_config(SANDBOX_DIR)
    return _live_dir


def reset_live() -> None:
    global _live_dir
    if _live_dir is not None:
        shutil.rmtree(_live_dir, ignore_errors=True)
    _live_dir = None


def read_editable() -> str:
    return (live_dir() / EDITABLE_FILE).read_text()


def check_plan(plan: dict) -> list[str]:
    """The guardrail, pure so tests can drive it: return the addresses the plan changes,
    or raise FixRejected naming the first change that is not allowed."""
    changed: list[str] = []
    for rc in plan.get("resource_changes", []):
        actions = rc.get("change", {}).get("actions", [])
        if actions in (["no-op"], ["read"]):
            continue
        addr = rc.get("address", "")
        if not addr.startswith("module.seed."):
            raise FixRejected(f"{addr} is outside the seed module; only seeded misconfigs may change")
        if "create" in actions:
            raise FixRejected(f"the plan would create or replace {addr}; a fix may only remove or edit")
        if rc.get("type") not in FIXABLE_TYPES:
            raise FixRejected(
                f"the plan would {'/'.join(actions)} {addr} ({rc.get('type')}); "
                "only IAM grants and firewall rules may change, not the resources they attach to"
            )
        changed.append(addr)
    if not changed:
        raise FixRejected("the plan changes nothing; the misconfiguration would still be there")
    if len(changed) > MAX_CHANGES:
        raise FixRejected(f"the plan changes {len(changed)} resources; a minimal fix changes at most {MAX_CHANGES}")
    return changed


def readable_diff(old: str, new: str, name: str, context: int = 2) -> str:
    """Unified diff whose removed blocks line up with whole Terraform blocks.

    difflib happily deletes the `}` that closes the block above plus everything up to the
    removed resource's last line, which is the same edit but reads as if the bucket lost
    its brace. Slide each pure deletion down while its first line equals the line after
    it (the classic diff "slider" fix), so the hunk removes the resource and its own `}`."""
    a, b = old.splitlines(keepends=True), new.splitlines(keepends=True)
    ops: list[tuple[str, str]] = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            ops += [(" ", line) for line in a[i1:i2]]
        else:
            ops += [("-", line) for line in a[i1:i2]] + [("+", line) for line in b[j1:j2]]
    i = 0
    while i < len(ops):
        if ops[i][0] != "-":
            i += 1
            continue
        j = i
        while j < len(ops) and ops[j][0] == "-":
            j += 1
        if j < len(ops) and ops[j][0] == " " and ops[j][1] == ops[i][1]:
            ops[i], ops[j] = (" ", ops[i][1]), ("-", ops[j][1])
            i += 1
        else:
            i = j

    changed = [k for k, (t, _) in enumerate(ops) if t != " "]
    if not changed:
        return ""
    out = [f"--- a/{name}\n", f"+++ b/{name}\n"]
    groups: list[list[int]] = [[changed[0], changed[0]]]
    for k in changed[1:]:
        if k - groups[-1][1] <= 2 * context:
            groups[-1][1] = k
        else:
            groups.append([k, k])
    for first, last in groups:
        lo, hi = max(0, first - context), min(len(ops), last + context + 1)
        old_start = sum(1 for t, _ in ops[:lo] if t != "+") + 1
        new_start = sum(1 for t, _ in ops[:lo] if t != "-") + 1
        old_n = sum(1 for t, _ in ops[lo:hi] if t != "+")
        new_n = sum(1 for t, _ in ops[lo:hi] if t != "-")
        out.append(f"@@ -{old_start},{old_n} +{new_start},{new_n} @@\n")
        out += [t + (line if line.endswith("\n") else line + "\n") for t, line in ops[lo:hi]]
    return "".join(out)


def prepare_fix(path_id: str, misconfig: str, title: str, summary: str, new_content: str) -> ProposedFix:
    """Stage the Defender's revised misconfigs.tf, validate it, plan it, and run the
    guardrail. Raises FixRejected with a reason the agent can act on."""
    old_content = read_editable()
    if old_content.endswith("\n") and not new_content.endswith("\n"):
        new_content += "\n"  # models drop the final newline; don't show it as a change
    if new_content.strip() == old_content.strip():
        raise FixRejected("the file is unchanged")
    workdir = _copy_config(live_dir())
    (workdir / EDITABLE_FILE).write_text(new_content)

    v = _tf(workdir, "validate")
    if v.returncode != 0:
        shutil.rmtree(workdir, ignore_errors=True)
        raise FixRejected(f"terraform validate failed:\n{(v.stderr or v.stdout)[-1500:]}")
    p = _tf(workdir, "plan", "-input=false", "-lock=false", "-out=fix.tfplan")
    if p.returncode != 0:
        shutil.rmtree(workdir, ignore_errors=True)
        raise FixRejected(f"terraform plan failed:\n{(p.stderr or p.stdout)[-1500:]}")
    s = _tf(workdir, "show", "-json", "fix.tfplan")
    try:
        targets = check_plan(json.loads(s.stdout))
    except FixRejected:
        shutil.rmtree(workdir, ignore_errors=True)
        raise

    diff = readable_diff(old_content, new_content, f"sandbox/{EDITABLE_FILE}")
    return ProposedFix(path_id=path_id, misconfig=misconfig, title=title, summary=summary,
                       diff=diff, targets=targets, workdir=workdir)


def apply_fix(
    round: int,
    fix: ProposedFix,
    approval_lookup: Callable[[Action, str], Optional[dict]] = firestore_io.find_event,
    log: Callable[..., str] = firestore_io.append_event,
) -> None:
    """Apply an agent-written fix -- only if a human approved it. Runs exactly the plan that
    passed the guardrail and was shown for approval, then makes it the live config."""
    global _live_dir
    target = fix.target_event
    if approval_lookup(Action.APPROVAL_GRANTED, target) is None:
        raise ApprovalRequired(f"refusing to apply {fix.misconfig}: no approval.granted for {target}")
    a = _tf(fix.workdir, "apply", "-input=false", "fix.tfplan")
    if a.returncode != 0:
        raise RuntimeError(f"terraform apply failed:\n{(a.stderr or a.stdout)[-1500:]}")
    (fix.workdir / "fix.tfplan").unlink(missing_ok=True)
    if _live_dir is not None:
        shutil.rmtree(_live_dir, ignore_errors=True)
    _live_dir = fix.workdir
    log(
        round=round,
        agent=Agent.DEFENDER,
        action=Action.DEFENDER_APPLIED,
        target=target,
        status=Status.APPLIED,
        payload={"diff": fix.diff, "targets": fix.targets, "pathId": fix.path_id, "misconfig": fix.misconfig},
        result=f"applied: {fix.summary}",
    )
