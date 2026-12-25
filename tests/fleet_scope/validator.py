"""Read-only validation of in-memory E09top fixtures, not a CT controller."""

import re
from copy import deepcopy


SYNTHETIC = "synthetic-only"
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
_DECIMAL = re.compile(r"0|[1-9][0-9]*")
_BINDING = {"chainId", "nodeId", "assignmentId", "generation"}
_DIRECTION = ("role", "activation", "position", "nextHop")
_ROUTE = _BINDING | set(_DIRECTION)


class FixtureError(ValueError):
    """Invalid synthetic input. Messages never include submitted values."""


def _require(condition, message):
    if not condition:
        raise FixtureError(message)


def _fields(obj, fields):
    _require(type(obj) is dict and obj.keys() == fields, "unexpected or missing fields")


def _uuid(value):
    _require(type(value) is str and _UUID.fullmatch(value), "invalid CT identity")
    return value


def _decimal(value):
    _require(type(value) is str and _DECIMAL.fullmatch(value), "invalid CT decimal string")
    return value


def _counter_key(value):
    # Inputs are canonical decimal strings; no float or platform limit on int conversion.
    return len(value), value


def _check_binding(obj):
    for key in ("chainId", "nodeId", "assignmentId"):
        _uuid(obj[key])
    _decimal(obj["generation"])


def _direction(obj):
    position, next_hop = obj["position"], obj["nextHop"]
    _require(position is None or (type(position) is int and position >= 0), "invalid position")
    if next_hop is not None:
        _uuid(next_hop)
    return tuple(obj[key] for key in _DIRECTION)


def _check_chain(chain, seen_nodes, seen_assignments):
    _fields(chain, {"chainId", "desiredRevision", "publishedRevision", "activePath",
                    "assignments", "issuedThrough"})
    chain_id = _uuid(chain["chainId"])
    _decimal(chain["desiredRevision"])
    if chain["publishedRevision"] is not None:
        _decimal(chain["publishedRevision"])
    path = chain["activePath"]
    _require(type(path) is list and len(path) >= 3, "require edge, bridge and real in active path")
    path_nodes = {_uuid(node) for node in path}
    _require(len(path_nodes) == len(path), "repeated node in active path")
    _require(type(chain["assignments"]) is list, "invalid assignment list")
    members = {}
    local_ids = set()
    for assignment in chain["assignments"]:
        _fields(assignment, _ROUTE | {"status", "localHopId"})
        _check_binding(assignment)
        _require(assignment["chainId"] == chain_id, "assignment outside chain scope")
        _require(assignment["status"] == "ACTIVE", "fixture requires effective assignments")
        node, assignment_id = assignment["nodeId"], assignment["assignmentId"]
        _require(node not in seen_nodes, "duplicate node")
        _require(assignment_id not in seen_assignments, "duplicate assignment identity")
        seen_nodes.add(node)
        seen_assignments.add(assignment_id)
        members[node] = assignment
        local_id = assignment["localHopId"]
        if local_id is not None:
            _decimal(local_id)
            _require(node != path[-1] and local_id not in local_ids, "invalid panel-local hop ID")
            local_ids.add(local_id)

    _require(path_nodes <= members.keys(), "active path contains a nonmember")
    _fields(chain["issuedThrough"], members.keys())
    # Compare each supplied route to the pinned direction; do not discover or rewrite a graph.
    expected = {path[0]: ("EDGE", "ACTIVE", None, path[1]), path[-1]: ("REAL", None, None, None)}
    expected.update({node: ("BRIDGE", None, i, next_hop)
                     for i, (node, next_hop) in enumerate(zip(path[1:-1], path[2:]))})
    for node, assignment in members.items():
        generation = _decimal(chain["issuedThrough"][node])
        _require(_counter_key(generation) >= _counter_key(assignment["generation"]),
                 "generation watermark predates current binding")
        _require(_direction(assignment) == expected.get(node, ("EDGE", "STANDBY", None, path[1])),
                 "invalid assignment direction or activation")


def _check_inventory(inventory):
    _fields(inventory, {"scope", "chains"})
    _require(inventory["scope"] == SYNTHETIC, "synthetic scope required")
    _require(type(inventory["chains"]) is list and inventory["chains"], "invalid chain list")
    chains, nodes, assignments = {}, set(), set()
    for chain in inventory["chains"]:
        _check_chain(chain, nodes, assignments)
        chain_id = chain["chainId"]
        _require(chain_id not in chains, "duplicate chain identity")
        chains[chain_id] = chain
    return chains


def _selected(chains, chain_id):
    chain = chains.get(_uuid(chain_id))
    _require(chain is not None, "unknown chain scope")
    return chain


def select_chain(inventory, *, chain_id):
    """Validate the synthetic fixture and return a detached single-chain view."""
    return deepcopy(_selected(_check_inventory(inventory), chain_id))


def _current(chain, binding):
    _check_binding(binding)
    _require(binding["chainId"] == chain["chainId"], "assignment outside selected scope")
    current = next((a for a in chain["assignments"] if a["nodeId"] == binding["nodeId"]), None)
    _require(current is not None and binding["assignmentId"] == current["assignmentId"],
             "assignment outside selected scope")
    _require(binding["generation"] == current["generation"], "stale assignment generation")
    return current


def _revision(chain, expected):
    _require(_decimal(expected) == chain["desiredRevision"], "stale chain revision")


def _check_assign(plan, source):
    _fields(plan, {"kind", "expectedRevision", "assignment"})
    _fields(plan["assignment"], _ROUTE)
    current = _current(source, plan["assignment"])
    _revision(source, plan["expectedRevision"])
    _require(_direction(plan["assignment"]) == _direction(current), "invalid planned direction")


def _check_move_sequence(plan, *, replace_active, published):
    # A checklist of required phases and gates, not a phase transition or evidence oracle.
    steps = ["PLAN", "RESERVED", "STAGED"]
    gates = {"RESERVED": {"freshTargetCredential"},
             "STAGED": {"targetStaged", "targetNoListener"},
             "SOURCE_FENCED": {"sourceStopped", "sourceScopeRevoked", "sourceMembershipRevoked",
                               "oldGenerationRestartBlocked", "revocationVerified"},
             "TARGET_APPLIED": {"sourceFenceProven", "targetRuntimeAck"},
             "TARGET_VERIFIED": {"targetIndependentProbes", "targetEgressVerified"}}
    if replace_active:
        steps.append("SOURCE_REPLACED")
        gates["SOURCE_REPLACED"] = {"replacementApplied", "replacementVerified"}
        if published:
            gates["SOURCE_REPLACED"].add("sourcePublicationSwitched")
    steps.extend(("SOURCE_STOPPED", "SOURCE_FENCED", "TARGET_APPLIED", "TARGET_VERIFIED", "COMMITTED"))
    _require(plan["steps"] == steps, "invalid move steps: target must follow source fence")
    actual = plan["gates"]
    _require(type(actual) is dict and actual.keys() == gates.keys(), "missing or unexpected move gates")
    for phase, expected in gates.items():
        requirements = actual[phase]
        _require(type(requirements) is list and len(requirements) == len(expected)
                 and all(type(item) is str for item in requirements) and set(requirements) == expected,
                 "invalid move gates: requirements only, not evidence")


def _check_move(plan, source, target, chains):
    _fields(plan, {"kind", "source", "target", "sourceReplacementNodeId", "expectedSourceRevision",
                   "expectedTargetRevision", "steps", "gates"})
    _fields(plan["source"], _BINDING)
    _fields(plan["target"], _ROUTE)
    moving = _current(source, plan["source"])
    proposed = plan["target"]
    _check_binding(proposed)
    node = moving["nodeId"]
    _require(proposed["chainId"] == target["chainId"] and proposed["nodeId"] == node,
             "target outside selected move scope")
    _revision(source, plan["expectedSourceRevision"])
    _revision(target, plan["expectedTargetRevision"])
    _require(moving["role"] == "EDGE", "only an edge can move")
    _require(_direction(proposed) == ("EDGE", "STANDBY", None, target["activePath"][1]),
             "target must be a standby edge pointing to its own first bridge")
    _require(all(proposed["assignmentId"] != a["assignmentId"] for c in chains.values()
                 for a in c["assignments"]), "target requires a fresh assignment identity")
    _require(_counter_key(proposed["generation"]) > _counter_key(source["issuedThrough"][node]),
             "target requires a fresh generation")

    replace_active = moving["activation"] == "ACTIVE"
    replacement = plan["sourceReplacementNodeId"]
    if replace_active:
        _require(any(a["nodeId"] == replacement and a["role"] == "EDGE" and a["activation"] == "STANDBY"
                     for a in source["assignments"]), "active move needs a source standby replacement")
    else:
        _require(replacement is None, "standby move must not specify a replacement")
    _check_move_sequence(plan, replace_active=replace_active, published=source["publishedRevision"] is not None)


def validate_plan(inventory, plan, *, chain_id, target_chain_id=None):
    """Check intent against selected fixture bindings without performing any action."""
    chains = _check_inventory(inventory)
    source = _selected(chains, chain_id)
    kind = plan.get("kind") if type(plan) is dict else None
    result = dict(scope=SYNTHETIC, kind=kind, runtime_proven=False, executed=False)
    if kind == "ASSIGN":
        _require(target_chain_id is None, "assignment must select only one scope")
        _check_assign(plan, source)
    elif kind == "EDGE_MOVE":
        _require(target_chain_id is not None and target_chain_id != chain_id,
                 "move requires explicit distinct source and target scopes")
        target = _selected(chains, target_chain_id)
        _check_move(plan, source, target, chains)
        result["fence_proven"] = False
    else:
        raise FixtureError("unsupported plan kind")
    return result
