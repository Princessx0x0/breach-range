"""Offline tests for the guardrails that keep the agentic mode honest and safe.

The models choose their tool calls, so these checks are the safety story: the Attacker
can only claim real chains, the Referee can only rule the way its checks came out, and
the Defender's Terraform plan can only remove a grant. Firestore writes are stubbed; the
live GCP checks themselves are exercised end-to-end against the sandbox, not here.
"""

import pytest

from breach_range.agentic import tools
from breach_range.shared.schema import Edge, Graph, Node, NodeKind, Relation
from breach_range.tools import terraform


def _graph() -> Graph:
    return Graph(
        round=1,
        score=0,
        nodes=[
            Node("bucket:assets-public", NodeKind.BUCKET, "proj-assets-public",
                 fromMisconfig="MC-01", labels={"iamPublic": True}),
            Node("sa:ci-deployer", NodeKind.SERVICE_ACCOUNT, "ci-deployer@proj.iam",
                 labels={"roles": []}),
            Node("sa:org-admin", NodeKind.SERVICE_ACCOUNT, "org-admin@proj.iam",
                 labels={"roles": ["roles/owner"]}),
        ],
        edges=[
            Edge("e1", "bucket:assets-public", "sa:ci-deployer", Relation.LEAKS_KEY, viaMisconfig="MC-01"),
            Edge("e2", "sa:ci-deployer", "sa:org-admin", Relation.TOKEN_CREATOR, viaMisconfig="MC-02"),
        ],
    )


@pytest.fixture
def stage(monkeypatch):
    events = []
    monkeypatch.setattr(tools.firestore_io, "append_event", lambda **kw: events.append(kw) or "id")
    monkeypatch.setattr(tools.firestore_io, "write_graph", lambda g: None)
    ctx = tools.begin(1)
    ctx.graph = _graph()
    ctx.events = events
    return ctx


# --- Attacker ----------------------------------------------------------------------------

def test_attacker_claims_a_real_chain(stage):
    out = tools.claim_path(["e1", "e2"], "leaked key, then impersonate the owner")
    assert out["status"] == "claimed"
    assert stage.claims[0].misconfigs == ["MC-01", "MC-02"]
    assert stage.events[0]["status"].value == "claimed"


def test_attacker_cannot_claim_a_broken_chain(stage):
    assert tools.claim_path(["e2", "e1"], "x")["status"] == "error"


def test_attacker_cannot_start_from_an_inside_account(stage):
    out = tools.claim_path(["e2"], "x")
    assert out["status"] == "error" and "outsider" in out["message"]


def test_attacker_cannot_claim_a_path_to_nothing(stage):
    out = tools.claim_path(["e1"], "x")
    assert out["status"] == "error" and "owner/editor" in out["message"]


# --- Referee -----------------------------------------------------------------------------

def _claim(stage):
    tools.claim_path(["e1", "e2"], "x")
    stage.events.clear()


def test_referee_cannot_verify_without_checking(stage):
    _claim(stage)
    stage.checks["e1"] = (True, "public object exposes credentials")
    out = tools.rule_on_claim("p1", "verified", "looks bad")
    assert out["status"] == "error" and "e2" in out["message"]
    assert not stage.events


def test_referee_cannot_reject_a_path_that_checks_out(stage):
    _claim(stage)
    stage.checks.update({"e1": (True, "ok"), "e2": (True, "GRANTED")})
    assert tools.rule_on_claim("p1", "rejected", "decoy")["status"] == "error"


def test_referee_rejects_on_a_failed_check_and_cites_it(stage):
    _claim(stage)
    stage.checks.update({"e1": (True, "ok"), "e2": (False, "condition blocks it")})
    assert tools.rule_on_claim("p1", "rejected", "decoy")["status"] == "rejected"
    assert stage.events[0]["result"] == "rejected: condition blocks it"


def test_referee_verifies_when_every_edge_holds(stage):
    _claim(stage)
    stage.checks.update({"e1": (True, "ok"), "e2": (True, "GRANTED")})
    assert tools.rule_on_claim("p1", "verified", "real")["status"] == "verified"
    assert stage.events[0]["status"].value == "verified"


# --- Defender plan guardrail -------------------------------------------------------------

def _rc(address, rtype, actions):
    return {"address": address, "type": rtype, "change": {"actions": actions}}


def test_plan_may_remove_a_grant():
    plan = {"resource_changes": [
        _rc("module.seed.google_storage_bucket_iam_member.assets_public_allusers",
            "google_storage_bucket_iam_member", ["delete"]),
        _rc("module.seed.google_storage_bucket.assets_public", "google_storage_bucket", ["no-op"]),
    ]}
    assert terraform.check_plan(plan) == ["module.seed.google_storage_bucket_iam_member.assets_public_allusers"]


@pytest.mark.parametrize("change, why", [
    (_rc("module.seed.google_service_account.org_admin", "google_service_account", ["delete"]),
     "not the resources they attach to"),
    (_rc("module.seed.google_storage_bucket.assets_public", "google_storage_bucket", ["delete"]),
     "not the resources they attach to"),
    (_rc("module.seed.google_project_iam_member.x", "google_project_iam_member", ["create"]),
     "create or replace"),
    (_rc("module.seed.google_project_iam_member.x", "google_project_iam_member", ["delete", "create"]),
     "create or replace"),
    (_rc("module.iam.google_project_iam_member.recon", "google_project_iam_member", ["delete"]),
     "outside the seed module"),
])
def test_plan_guardrail_refuses(change, why):
    with pytest.raises(terraform.FixRejected, match=why):
        terraform.check_plan({"resource_changes": [change]})


def test_plan_guardrail_refuses_a_no_op_and_a_sweeping_change():
    with pytest.raises(terraform.FixRejected, match="changes nothing"):
        terraform.check_plan({"resource_changes": []})
    many = [_rc(f"module.seed.google_project_iam_member.r{i}", "google_project_iam_member", ["delete"])
            for i in range(3)]
    with pytest.raises(terraform.FixRejected, match="at most"):
        terraform.check_plan({"resource_changes": many})


def test_apply_fix_refuses_without_approval(tmp_path):
    fix = terraform.ProposedFix(path_id="p1", misconfig="MC-01", title="t", summary="s",
                                diff="", targets=[], workdir=tmp_path)
    with pytest.raises(terraform.ApprovalRequired):
        terraform.apply_fix(1, fix, approval_lookup=lambda action, target: None)


def test_diff_removes_the_resource_with_its_own_brace():
    old = (
        'resource "a" "bucket" {\n  name = "b"\n}\n\n'
        '# public\nresource "m" "public" {\n  member = "allUsers"\n}\n\n'
        'resource "k" "key" {\n}\n'
    )
    new = 'resource "a" "bucket" {\n  name = "b"\n}\n\nresource "k" "key" {\n}\n'
    removed = [line for line in terraform.readable_diff(old, new, "f.tf").splitlines()
               if line.startswith("-") and not line.startswith("---")]
    assert removed == ['-# public', '-resource "m" "public" {', '-  member = "allUsers"', '-}', '-']


# --- Engine /tools gate (agents on Agent Runtime) -----------------------------------------

def test_tools_refuse_calls_outside_a_step():
    tools.end()
    assert "no step is running" in tools.call_tool("read_attack_graph", {})["message"]


def test_tools_refuse_another_steps_tools(stage):
    tools.begin(1, "attacker")
    try:
        out = tools.call_tool("list_service_accounts", {})
        assert out["status"] == "error" and "not one of the attacker step's tools" in out["message"]
        out = tools.call_tool("propose_fix", {"path_id": "p1", "misconfig": "MC-01", "title": "t",
                                              "summary": "s", "updated_file": ""})
        assert out["status"] == "error"
    finally:
        tools.end()


def test_tools_run_the_current_steps_tool(stage, monkeypatch):
    monkeypatch.setattr(tools.firestore_io, "get_graph", lambda: _graph())
    tools.begin(1, "attacker")
    try:
        assert len(tools.call_tool("read_attack_graph", {})["edges"]) == 2
        assert "bad arguments" in tools.call_tool("claim_path", {"nope": 1})["message"]
    finally:
        tools.end()
