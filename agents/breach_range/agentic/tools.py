"""Tools for the agentic Recon, Attacker, Referee and Defender. The model chooses which to
call and in what order; every guardrail lives here in code.

  Recon     reads GCP (read-only) and records what it found. A recorded edge is re-checked
            against GCP before it enters the graph, so Recon can only report what exists.
            Misconfig tags come from seed labels/descriptions, never from the model.
  Attacker  reads only the Firestore graph -- no GCP access at all, so it cannot do damage.
            It claims chains; a claim must be a real chain in the graph from an outsider
            entry point to an owner/editor account, and its status is only ever `claimed`.
  Referee   runs the live checks (tools/verify.py) per edge, then rules. A ruling must
            match the checks it ran: `verified` needs every edge checked and passing,
            `rejected` needs a failing check. The model cannot confirm what it did not check.
  Defender  reads the seed Terraform and writes a revised file. tools/terraform.py validates
            and plans it and refuses anything but a minimal grant removal; the plan that
            passes is what a human approves and the only thing that can be applied.

State for the stage in progress lives in `_ctx` (one round step at a time; the engine and
the local runner both serialize steps).
"""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Optional

from breach_range.attacker.agent import _entry_nodes, _misconfigs_along, _target_nodes, path_node_ids
from breach_range.recon.agent import HIGH_VALUE_ROLES, _node_id, _sa_short, _seed_misconfig
from breach_range.referee.agent import _verdict_result, apply_verdicts, verify_edge
from breach_range.shared.schema import (
    Action,
    Agent,
    Edge,
    Graph,
    Node,
    NodeKind,
    Path,
    Relation,
    Status,
)
from breach_range.tools import firestore_io, gcp_readonly, terraform

TOKEN_CREATOR_ROLE = "roles/iam.serviceAccountTokenCreator"
MAX_FIX_ATTEMPTS = 3


@dataclass
class _Stage:
    round: int
    stage: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)
    # recon
    accounts: dict[str, dict] = field(default_factory=dict)
    project_roles: Optional[dict[str, list[str]]] = None
    sa_policies: dict[str, dict] = field(default_factory=dict)
    public_buckets: dict[str, bool] = field(default_factory=dict)
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    published: bool = False
    # attacker / referee / defender
    graph: Optional[Graph] = None
    claims: list[Path] = field(default_factory=list)
    checks: dict[str, tuple[bool, str]] = field(default_factory=dict)
    rulings: dict[str, tuple[bool, Path, list[str]]] = field(default_factory=dict)
    score: Optional[int] = None
    fix: Optional[terraform.ProposedFix] = None
    fix_attempts: int = 0
    nothing_to_patch: bool = False


_ctx = _Stage(round=1)
_active: Optional[str] = None  # the step whose tools may be called right now


def begin(round: int, stage: str = "") -> _Stage:
    global _ctx, _active
    _ctx = _Stage(round=round, stage=stage)
    _active = stage or None
    return _ctx


def end() -> None:
    global _active
    _active = None


def _err(message: str) -> dict[str, Any]:
    return {"status": "error", "message": message}


# --- Recon -----------------------------------------------------------------------------

def _accounts() -> dict[str, dict]:
    if not _ctx.accounts:
        _ctx.accounts = {a["email"]: a for a in gcp_readonly.list_service_accounts()}
    return _ctx.accounts


def _roles() -> dict[str, list[str]]:
    if _ctx.project_roles is None:
        roles: dict[str, list[str]] = {}
        for b in gcp_readonly.get_project_iam_policy().get("bindings", []):
            for m in b.get("members", []):
                if m.startswith("serviceAccount:"):
                    roles.setdefault(m.split(":", 1)[1], []).append(b["role"])
        _ctx.project_roles = roles
    return _ctx.project_roles


def _sa_policy(email: str) -> dict:
    if email not in _ctx.sa_policies:
        _ctx.sa_policies[email] = gcp_readonly.get_sa_iam_policy(email)
    return _ctx.sa_policies[email]


def _is_public(bucket: str) -> bool:
    if bucket not in _ctx.public_buckets:
        _ctx.public_buckets[bucket] = gcp_readonly.bucket_is_public(bucket)
    return _ctx.public_buckets[bucket]


def list_service_accounts() -> dict[str, Any]:
    """List every service account in the sandbox project.

    Returns:
        dict with service_accounts: email, display name, description, and the seed
        misconfig id the account is tagged with (from its description), if any.
    """
    return {"service_accounts": [
        {
            "email": a["email"],
            "display_name": a.get("displayName"),
            "description": a.get("description"),
            "seed_misconfig": _seed_misconfig(a.get("description")),
        }
        for a in _accounts().values()
    ]}


def get_project_roles() -> dict[str, Any]:
    """Read the project IAM policy once and return the project-level roles each service
    account holds (e.g. roles/owner, roles/editor).

    Returns:
        dict mapping service account email to its list of project roles.
    """
    return {"roles_by_service_account": _roles()}


def get_service_account_policies(emails: list[str]) -> dict[str, Any]:
    """Read the IAM policy ON each given service account: who may impersonate it or mint
    tokens for it. Reads several accounts in parallel. Conditional bindings are included,
    with their condition.

    Args:
        emails: Service account emails to read.

    Returns:
        dict mapping each email to its bindings (role, members, condition or null).
    """
    known = _accounts()
    unknown = [e for e in emails if e not in known]
    if unknown:
        return _err(f"not service accounts in this project: {unknown}")
    with ThreadPoolExecutor(max_workers=8) as pool:
        policies = dict(zip(emails, pool.map(gcp_readonly.get_sa_iam_policy, emails)))
    with _ctx.lock:
        _ctx.sa_policies.update(policies)
    return {"policies": {
        email: [
            {"role": b.get("role"), "members": b.get("members", []),
             "condition": (b.get("condition") or {}).get("expression")}
            for b in p.get("bindings", [])
        ]
        for email, p in policies.items()
    }}


def list_buckets() -> dict[str, Any]:
    """List the project's storage buckets with their misconfig label and whether each is
    publicly readable (allUsers / allAuthenticatedUsers).

    Returns:
        dict with buckets: name, misconfig label (if any), public.
    """
    buckets = gcp_readonly.list_buckets()
    names = [b["name"] for b in buckets]
    with ThreadPoolExecutor(max_workers=8) as pool:
        public = dict(zip(names, pool.map(gcp_readonly.bucket_is_public, names)))
    with _ctx.lock:
        _ctx.public_buckets.update(public)
    return {"buckets": [
        {"name": b["name"], "misconfig_label": (b.get("labels") or {}).get("misconfig"),
         "public": public[b["name"]]}
        for b in buckets
    ]}


def list_bucket_objects(bucket: str) -> dict[str, Any]:
    """List the object names in a bucket.

    Args:
        bucket: Bucket name.

    Returns:
        dict with the object names.
    """
    return {"bucket": bucket, "objects": gcp_readonly.list_bucket_objects(bucket)}


def inspect_object(bucket: str, object_name: str) -> dict[str, Any]:
    """Look inside an object to see whether it is a service-account key file and which
    account it names. Never returns key material.

    Args:
        bucket: Bucket name.
        object_name: Object name within the bucket.

    Returns:
        dict saying whether it parses as a key file and the client_email it names.
    """
    try:
        data = json.loads(gcp_readonly.read_object(bucket, object_name))
    except Exception:
        return {"key_file": False, "note": "not a JSON key file"}
    if not isinstance(data, dict):
        return {"key_file": False}
    # A real PEM private key is well over a kilobyte; the seeded file carries a short
    # redacted placeholder (and the key it names is disabled), so say which this is.
    private_key = data.get("private_key") or ""
    return {
        "key_file": data.get("type") == "service_account",
        "client_email": data.get("client_email"),
        "private_key_looks_usable": len(private_key) > 1000,
    }


def _sa_node(email: str) -> str:
    nid = _node_id(NodeKind.SERVICE_ACCOUNT, _sa_short(email))
    if nid not in _ctx.nodes:
        _ctx.nodes[nid] = Node(
            id=nid, kind=NodeKind.SERVICE_ACCOUNT, name=email,
            fromMisconfig=_seed_misconfig(_accounts()[email].get("description")),
            labels={"roles": _roles().get(email, [])},
        )
    return nid


def _bucket_node(bucket: dict) -> str:
    name = bucket["name"]
    prefix = gcp_readonly.PROJECT_ID + "-"
    nid = _node_id(NodeKind.BUCKET, name[len(prefix):] if name.startswith(prefix) else name)
    if nid not in _ctx.nodes:
        label = (bucket.get("labels") or {}).get("misconfig")
        _ctx.nodes[nid] = Node(
            id=nid, kind=NodeKind.BUCKET, name=name,
            fromMisconfig=label.upper() if label else None, labels={"iamPublic": True},
        )
    return nid


def _add_edge(src: str, dst: str, relation: Relation, via: Optional[str]) -> dict[str, Any]:
    for e in _ctx.edges:
        if (e.from_, e.to, e.relation) == (src, dst, relation):
            return {"status": "already_recorded", "edge": e.id}
    edge = Edge(id=f"e{len(_ctx.edges) + 1}", from_=src, to=dst, relation=relation, viaMisconfig=via)
    _ctx.edges.append(edge)
    return {"status": "recorded", "edge": edge.id, "from": src, "to": dst,
            "relation": relation.value, "misconfig": via}


def record_leaked_key(bucket: str, object_name: str, service_account: str) -> dict[str, Any]:
    """Record that a public bucket exposes a key file for a service account (a leaksKey
    edge). Re-checked against GCP before it is recorded.

    Args:
        bucket: The public bucket's name.
        object_name: The key file's object name.
        service_account: The email the key file names.

    Returns:
        dict with the recorded edge, or an error saying why it does not hold.
    """
    if service_account not in _accounts():
        return _err(f"{service_account} is not a service account in this project")
    if not _is_public(bucket):
        return _err(f"{bucket} is not publicly readable, so it leaks nothing to an outsider")
    named = inspect_object(bucket, object_name).get("client_email")
    if named != service_account:
        return _err(f"{bucket}/{object_name} names {named!r}, not {service_account}")
    meta = next((b for b in gcp_readonly.list_buckets() if b["name"] == bucket), {"name": bucket})
    with _ctx.lock:
        bid = _bucket_node(meta)
        return _add_edge(bid, _sa_node(service_account), Relation.LEAKS_KEY, _ctx.nodes[bid].fromMisconfig)


def record_impersonation(source_service_account: str, target_service_account: str) -> dict[str, Any]:
    """Record that one service account holds tokenCreator on another (it can mint tokens
    for, i.e. impersonate, the target). Re-checked against the target's IAM policy. Record
    conditional grants too: whether a condition blocks it is the Referee's call, not yours.

    Args:
        source_service_account: The account that holds the grant.
        target_service_account: The account it can impersonate.

    Returns:
        dict with the recorded edge, or an error saying why it does not hold.
    """
    for email in (source_service_account, target_service_account):
        if email not in _accounts():
            return _err(f"{email} is not a service account in this project")
    member = f"serviceAccount:{source_service_account}"
    granted = any(
        b.get("role") == TOKEN_CREATOR_ROLE and member in b.get("members", [])
        for b in _sa_policy(target_service_account).get("bindings", [])
    )
    if not granted:
        return _err(f"{target_service_account}'s policy grants no tokenCreator to {source_service_account}")
    with _ctx.lock:
        src, dst = _sa_node(source_service_account), _sa_node(target_service_account)
        # Same tagging as deterministic Recon: the target account's seed tag, MC-02 if untagged.
        return _add_edge(src, dst, Relation.TOKEN_CREATOR, _ctx.nodes[dst].fromMisconfig or "MC-02")


def publish_graph() -> dict[str, Any]:
    """Write the attack graph you recorded to the dashboard and finish Recon. Call once,
    after recording every edge you found.

    Returns:
        dict with node and edge counts and the misconfigs found.
    """
    with _ctx.lock:
        touched = {e.from_ for e in _ctx.edges} | {e.to for e in _ctx.edges}
        nodes = [n for nid, n in _ctx.nodes.items()
                 if nid in touched or set(n.labels.get("roles", [])) & HIGH_VALUE_ROLES]
        graph = Graph(round=_ctx.round, score=0, nodes=nodes, edges=list(_ctx.edges))
    firestore_io.write_graph(graph)
    firestore_io.append_event(
        round=_ctx.round, agent=Agent.RECON, action=Action.RECON_COMPLETE, target="graph:current",
        status=Status.VERIFIED, payload={"nodes": len(graph.nodes), "edges": len(graph.edges)},
        result=f"built graph: {len(graph.nodes)} nodes, {len(graph.edges)} edges",
    )
    _ctx.published = True
    found = sorted({m for m in [n.fromMisconfig for n in nodes] + [e.viaMisconfig for e in graph.edges] if m})
    return {"status": "published", "nodes": len(graph.nodes), "edges": len(graph.edges), "misconfigs": found}


# --- Attacker --------------------------------------------------------------------------

def read_attack_graph() -> dict[str, Any]:
    """Read the attack graph Recon published. This is the only thing you can see.

    Returns:
        dict with nodes (id, kind, name, project roles, public, misconfig) and edges
        (id, from, to, relation, misconfig).
    """
    graph = firestore_io.get_graph()
    if graph is None:
        return _err("no graph yet; Recon has not run")
    _ctx.graph = graph
    return {
        "nodes": [{"id": n.id, "kind": n.kind.value, "name": n.name,
                   "roles": n.labels.get("roles", []), "public": bool(n.labels.get("iamPublic")),
                   "misconfig": n.fromMisconfig} for n in graph.nodes],
        "edges": [{"id": e.id, "from": e.from_, "to": e.to, "relation": e.relation.value,
                   "misconfig": e.viaMisconfig} for e in graph.edges],
    }


def claim_path(edge_ids: list[str], rationale: str) -> dict[str, Any]:
    """Claim one privilege-escalation path: an ordered chain of edges from a resource an
    outsider can reach (a public bucket or exposed instance) to an account holding
    roles/owner or roles/editor. A claim is only a claim; the Referee verifies it.

    Args:
        edge_ids: The edge ids in order, e.g. ["e1", "e2"].
        rationale: One sentence on how an attacker would walk this chain.

    Returns:
        dict with the claimed path id, or an error saying why the chain is invalid.
    """
    graph = _ctx.graph
    if graph is None:
        return _err("read the attack graph first")
    edges_by_id = {e.id: e for e in graph.edges}
    nodes_by_id = {n.id: n for n in graph.nodes}
    missing = [eid for eid in edge_ids if eid not in edges_by_id]
    if not edge_ids or missing:
        return _err(f"unknown edge ids: {missing or 'none given'}")
    chain = [edges_by_id[eid] for eid in edge_ids]
    for a, b in zip(chain, chain[1:]):
        if a.to != b.from_:
            return _err(f"{a.id} ends at {a.to} but {b.id} starts at {b.from_}; edges must connect")
    start, target = chain[0].from_, chain[-1].to
    if start not in _entry_nodes(graph):
        return _err(f"{start} is not reachable by an outsider; start from a public resource")
    if target not in _target_nodes(graph):
        return _err(f"{target} holds no owner/editor role; a path must end at real power")
    with _ctx.lock:
        if any(p.edges == edge_ids for p in _ctx.claims):
            return {"status": "already_claimed"}
        path = Path(id=f"p{len(_ctx.claims) + 1}", edges=list(edge_ids), startNode=start,
                    targetNode=target, misconfigs=_misconfigs_along(start, chain, nodes_by_id))
        _ctx.claims.append(path)
        reachable = {nid for p in _ctx.claims for nid in path_node_ids(p, edges_by_id)}
        for n in graph.nodes:
            n.reachable = n.id in reachable
    firestore_io.write_graph(graph)
    chain_txt = " -> ".join(path.misconfigs) if path.misconfigs else "direct"
    firestore_io.append_event(
        round=_ctx.round, agent=Agent.ATTACKER, action=Action.ATTACKER_CLAIM, target=f"path:{path.id}",
        status=Status.CLAIMED, payload={"path": path.to_dict(), "rationale": rationale[:500]},
        result=f"claims {start} reaches {target} via {chain_txt}",
    )
    return {"status": "claimed", "path": path.id, "misconfigs": path.misconfigs}


# --- Referee ---------------------------------------------------------------------------

def _claimed_paths() -> list[Path]:
    return [Path.from_dict(ev["payload"]["path"])
            for ev in firestore_io.list_events(_ctx.round, Action.ATTACKER_CLAIM)]


def list_claims() -> dict[str, Any]:
    """List the paths the Attacker claimed this round, with each edge spelled out.

    Returns:
        dict with claims: path id, misconfigs, and edges (id, relation, from, to).
    """
    graph = firestore_io.get_graph()
    if graph is None:
        return _err("no graph yet; Recon has not run")
    _ctx.graph = graph
    _ctx.claims = _claimed_paths()
    names = {n.id: n.name for n in graph.nodes}
    edges_by_id = {e.id: e for e in graph.edges}
    return {"claims": [
        {"path": p.id, "misconfigs": p.misconfigs, "edges": [
            {"id": eid, "relation": edges_by_id[eid].relation.value,
             "from": names.get(edges_by_id[eid].from_), "to": names.get(edges_by_id[eid].to)}
            for eid in p.edges
        ]}
        for p in _ctx.claims
    ]}


def _check(edge_id: str, relation: Relation) -> dict[str, Any]:
    graph = _ctx.graph
    if graph is None:
        return _err("list the claims first")
    edge = next((e for e in graph.edges if e.id == edge_id), None)
    if edge is None:
        return _err(f"unknown edge {edge_id}")
    if edge.relation != relation:
        return _err(f"{edge_id} is a {edge.relation.value} edge; use the matching check")
    ok, detail = verify_edge(edge, {n.id: n for n in graph.nodes})
    with _ctx.lock:
        _ctx.checks[edge_id] = (ok, detail)
    return {"edge": edge_id, "holds": ok, "detail": detail}


def check_leaked_key(edge_id: str) -> dict[str, Any]:
    """Live check of a leaksKey edge: is the bucket still public and does it still expose
    a key file naming that service account?

    Args:
        edge_id: The leaksKey edge to check.

    Returns:
        dict with holds (true/false) and the evidence.
    """
    return _check(edge_id, Relation.LEAKS_KEY)


def check_impersonation(edge_id: str) -> dict[str, Any]:
    """Live check of a tokenCreator edge with IAM Policy Troubleshooter, which evaluates
    conditions and deny policies, not just the allow binding.

    Args:
        edge_id: The tokenCreator edge to check.

    Returns:
        dict with holds (true/false) and the evidence.
    """
    return _check(edge_id, Relation.TOKEN_CREATOR)


def check_network_ingress(edge_id: str) -> dict[str, Any]:
    """Live check of an allowsIngress edge with a Connectivity Test.

    Args:
        edge_id: The allowsIngress edge to check.

    Returns:
        dict with holds (true/false) and the evidence.
    """
    return _check(edge_id, Relation.ALLOWS_INGRESS)


def rule_on_claim(path_id: str, verdict: str, reason: str) -> dict[str, Any]:
    """Rule on one claimed path. 'verified' requires every edge on it to have been checked
    and to hold; 'rejected' requires a check that failed. Your ruling must match the checks.

    Args:
        path_id: The claimed path, e.g. "p1".
        verdict: "verified" or "rejected".
        reason: One sentence explaining the ruling.

    Returns:
        dict confirming the ruling, or an error naming the checks still needed.
    """
    path = next((p for p in _ctx.claims if p.id == path_id), None)
    if path is None:
        return _err(f"no claim {path_id}; list the claims first")
    if path_id in _ctx.rulings:
        return _err(f"{path_id} already ruled")
    if verdict not in ("verified", "rejected"):
        return _err("verdict must be 'verified' or 'rejected'")
    unchecked = [eid for eid in path.edges if eid not in _ctx.checks]
    failed = [eid for eid in path.edges if eid in _ctx.checks and not _ctx.checks[eid][0]]
    if verdict == "verified" and (unchecked or failed):
        return _err(f"cannot verify {path_id}: unchecked {unchecked}, failing {failed}")
    if verdict == "rejected" and not failed:
        return _err(f"cannot reject {path_id}: no check on it failed (unchecked {unchecked})")
    ok = verdict == "verified"
    details = [_ctx.checks[eid][1] for eid in path.edges if eid in _ctx.checks]
    if not ok:
        details.append(_ctx.checks[failed[0]][1])  # _verdict_result reports the last detail
    edges_by_id = {e.id: e for e in _ctx.graph.edges}
    with _ctx.lock:
        _ctx.rulings[path_id] = (ok, path, path_node_ids(path, edges_by_id))
    firestore_io.append_event(
        round=_ctx.round, agent=Agent.REFEREE,
        action=Action.REFEREE_VERIFIED if ok else Action.REFEREE_REJECTED, target=f"path:{path_id}",
        status=Status.VERIFIED if ok else Status.REJECTED,
        payload={"path": path.to_dict(), "checks": details, "reason": reason[:500]},
        result=_verdict_result(ok, path, details),
    )
    return {"status": verdict, "path": path_id}


def finalize_score() -> dict[str, Any]:
    """Finish refereeing: correct the graph to show only verified reach and set the score.
    Every claim must be ruled first.

    Returns:
        dict with the score (distinct misconfigs on verified paths).
    """
    unruled = [p.id for p in _ctx.claims if p.id not in _ctx.rulings]
    if unruled:
        return _err(f"rule on every claim first: {unruled}")
    graph = firestore_io.get_graph()
    if graph is None:
        return _err("no graph")
    score = apply_verdicts(graph, _ctx.rulings)
    firestore_io.write_graph(graph)
    _ctx.score = score
    return {"status": "scored", "score": score}


# --- Defender --------------------------------------------------------------------------

def _verified() -> list[Path]:
    return [Path.from_dict(ev["payload"]["path"])
            for ev in firestore_io.list_events(_ctx.round, Action.REFEREE_VERIFIED)]


def list_verified_paths() -> dict[str, Any]:
    """List the paths the Referee verified this round. Only these may be patched.

    Returns:
        dict with verified paths: id, misconfigs, and edges (relation, from, to).
    """
    paths = _verified()
    if not paths:
        _ctx.nothing_to_patch = True
        return {"verified": [], "note": "nothing verified; nothing to patch"}
    graph = firestore_io.get_graph()
    names = {n.id: n.name for n in graph.nodes} if graph else {}
    edges_by_id = {e.id: e for e in graph.edges} if graph else {}
    return {"verified": [
        {"path": p.id, "misconfigs": p.misconfigs, "edges": [
            {"relation": edges_by_id[eid].relation.value, "from": names.get(edges_by_id[eid].from_),
             "to": names.get(edges_by_id[eid].to)} for eid in p.edges if eid in edges_by_id
        ]}
        for p in paths
    ]}


def read_terraform() -> dict[str, Any]:
    """Read the Terraform that seeds the sandbox's misconfigurations, as currently applied.

    Returns:
        dict with the file path and its full content.
    """
    return {"file": f"sandbox/{terraform.EDITABLE_FILE}", "content": terraform.read_editable()}


def propose_fix(path_id: str, misconfig: str, title: str, summary: str, updated_file: str) -> dict[str, Any]:
    """Propose a fix: the complete revised sandbox/seed/misconfigs.tf. It is validated and
    planned; the plan may only remove or edit IAM grants or firewall rules (at most two),
    never create anything or delete accounts or buckets. If it passes, a human is asked to
    approve the exact plan. If it fails you get the reason and may try again.

    Args:
        path_id: The verified path this fix closes, e.g. "p1".
        misconfig: The misconfig id you are fixing, e.g. "MC-01".
        title: Short title for the fix, shown to the approver.
        summary: One sentence on what changes once applied.
        updated_file: The full new content of sandbox/seed/misconfigs.tf.

    Returns:
        dict with status 'proposed' and the diff, or 'rejected' with the reason.
    """
    if _ctx.fix is not None:
        return _err("a fix is already proposed this round")
    path = next((p for p in _verified() if p.id == path_id), None)
    if path is None:
        return _err(f"{path_id} is not a verified path this round")
    if misconfig not in path.misconfigs:
        return _err(f"{misconfig} is not on {path_id} ({path.misconfigs})")
    if _ctx.fix_attempts >= MAX_FIX_ATTEMPTS:
        return _err("too many rejected attempts this round")
    _ctx.fix_attempts += 1
    try:
        fix = terraform.prepare_fix(path_id, misconfig, title, summary, updated_file)
    except terraform.FixRejected as e:
        return {"status": "rejected", "reason": str(e),
                "attempts_left": MAX_FIX_ATTEMPTS - _ctx.fix_attempts}
    _ctx.fix = fix
    payload = {"diff": fix.diff, "targets": fix.targets, "pathId": path_id, "misconfig": misconfig}
    firestore_io.append_event(
        round=_ctx.round, agent=Agent.DEFENDER, action=Action.DEFENDER_PROPOSED,
        target=fix.target_event, status=Status.PENDING, payload=payload, result=title,
    )
    firestore_io.append_event(
        round=_ctx.round, agent=Agent.DEFENDER, action=Action.APPROVAL_REQUESTED,
        target=fix.target_event, status=Status.PENDING,
        payload={"pathId": path_id, "misconfig": misconfig},
        result=f"awaiting approval: {summary}",
    )
    return {"status": "proposed", "targets": fix.targets, "diff": fix.diff}


RECON_TOOLS = [list_service_accounts, get_project_roles, get_service_account_policies, list_buckets,
               list_bucket_objects, inspect_object, record_leaked_key, record_impersonation, publish_graph]
ATTACKER_TOOLS = [read_attack_graph, claim_path]
REFEREE_TOOLS = [list_claims, check_leaked_key, check_impersonation, check_network_ingress,
                 rule_on_claim, finalize_score]
DEFENDER_TOOLS = [list_verified_paths, read_terraform, propose_fix]

STAGE_TOOLS = {
    "recon": RECON_TOOLS,
    "attacker": ATTACKER_TOOLS,
    "referee": REFEREE_TOOLS,
    "propose": DEFENDER_TOOLS,
}
_BY_NAME = {fn.__name__: fn for fns in STAGE_TOOLS.values() for fn in fns}


def call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Run a tool on behalf of an agent on Agent Runtime (the engine's /tools route).

    Only while a step this engine started is running, and only that step's tools: during
    the Attacker's turn nothing can call Recon's GCP reads or the Defender's Terraform, so
    the separation holds here and not only in each agent's tool list."""
    if _active is None:
        return _err("no step is running; tools are only callable during a step the engine started")
    if name not in {fn.__name__ for fn in STAGE_TOOLS[_active]}:
        return _err(f"{name} is not one of the {_active} step's tools")
    try:
        return _BY_NAME[name](**args)
    except TypeError as e:
        return _err(f"bad arguments for {name}: {e}")
