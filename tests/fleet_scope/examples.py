"""Synthetic CT examples projected from the existing O93 offline L1 plan."""

import json
from pathlib import Path
from runpy import run_path
from uuid import UUID

LAB = Path(__file__).resolve().parents[1] / "lab"
REVISION = "9007199254740993"
GENERATION = "9007199254740998"
ISSUED = "9007199254740999"
NEXT_GENERATION = "9007199254741000"


def fixture_id(number):
    return str(UUID(int=number, version=4))


A, B = fixture_id(1), fixture_id(11)


def inventory():
    # Reuse the lab projection only: no CLI, preflight, exercise or staging.
    lab_plan = run_path(str(LAB / "bootstrap.py"))["plan"]
    labs = json.loads((LAB / "fixtures" / "l1.json").read_text(encoding="utf-8"))
    chains = []
    for scope, lab in zip((A, B), lab_plan(labs)["chains"], strict=True):
        base = {"A": 100, "B": 200}[lab["chain"]]
        nodes = {lab["nodes"][label]["id"]: fixture_id(base + offset)
                 for offset, label in enumerate(("proxy", "bridge", "real"), 1)}
        edge, bridge, real = path = [nodes[name] for name in lab["path"]]
        assignments = []
        for offset, (node, role, activation, position, next_hop, local_id) in enumerate((
                (edge, "EDGE", "ACTIVE", None, bridge, "1"),
                (bridge, "BRIDGE", None, 0, real, "2"),
                (real, "REAL", None, None, None, None),
                (fixture_id(base + 4), "EDGE", "STANDBY", None, bridge, "3")), 1):
            assignments.append(dict(chainId=scope, nodeId=node,
                                    assignmentId=fixture_id(base + 10 + offset),
                                    generation=GENERATION, role=role, activation=activation,
                                    position=position, nextHop=next_hop, status="ACTIVE",
                                    localHopId=local_id))
        chains.append(dict(chainId=scope, desiredRevision=REVISION, publishedRevision=None,
                           activePath=path, assignments=assignments,
                           issuedThrough={a["nodeId"]: ISSUED for a in assignments}))
    return dict(scope="synthetic-only", chains=chains)


def route(assignment):
    return {key: value for key, value in assignment.items() if key not in ("status", "localHopId")}


def assign(chain, index=0):
    return dict(kind="ASSIGN", expectedRevision=chain["desiredRevision"],
                assignment=route(chain["assignments"][index]))


def move(source, target, index=0):
    moving = source["assignments"][index]
    binding = {key: moving[key] for key in ("chainId", "nodeId", "assignmentId", "generation")}
    active = moving["activation"] == "ACTIVE"
    gates = {"RESERVED": ["freshTargetCredential"],
             "STAGED": ["targetStaged", "targetNoListener"],
             "SOURCE_FENCED": ["sourceStopped", "sourceScopeRevoked", "sourceMembershipRevoked",
                               "oldGenerationRestartBlocked", "revocationVerified"],
             "TARGET_APPLIED": ["sourceFenceProven", "targetRuntimeAck"],
             "TARGET_VERIFIED": ["targetIndependentProbes", "targetEgressVerified"]}
    steps = ["PLAN", "RESERVED", "STAGED"]
    if active:
        steps.append("SOURCE_REPLACED")
        gates["SOURCE_REPLACED"] = ["replacementApplied", "replacementVerified"]
        if source["publishedRevision"] is not None:
            gates["SOURCE_REPLACED"].append("sourcePublicationSwitched")
    steps.extend(("SOURCE_STOPPED", "SOURCE_FENCED", "TARGET_APPLIED", "TARGET_VERIFIED", "COMMITTED"))
    return dict(kind="EDGE_MOVE", source=binding,
                target=dict(chainId=target["chainId"], nodeId=moving["nodeId"],
                            assignmentId=fixture_id(999), generation=NEXT_GENERATION,
                            role="EDGE", activation="STANDBY", position=None,
                            nextHop=target["activePath"][1]),
                sourceReplacementNodeId=source["assignments"][3]["nodeId"] if active else None,
                expectedSourceRevision=source["desiredRevision"], expectedTargetRevision=target["desiredRevision"],
                steps=steps, gates=gates)
