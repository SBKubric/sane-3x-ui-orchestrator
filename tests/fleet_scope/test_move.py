import copy
import unittest

from examples import A, B, GENERATION, ISSUED, fixture_id, inventory, move
from validator import FixtureError, validate_plan


class MoveTest(unittest.TestCase):
    def setUp(self):
        self.data = inventory()
        self.a, self.b = self.data["chains"]

    def check(self, plan, *, source=A, target=B):
        before = copy.deepcopy((self.data, plan))
        try:
            return validate_plan(self.data, plan, chain_id=source, target_chain_id=target)
        finally:
            self.assertEqual(before, (self.data, plan))

    def test_move_has_scoped_staging_intent_but_proves_nothing(self):
        for direction, source, target in (("A→B", self.a, self.b), ("B→A", self.b, self.a)):
            for activation, index in (("ACTIVE", 0), ("STANDBY", 3)):
                with self.subTest(direction=direction, activation=activation):
                    plan = move(source, target, index=index)
                    self.assertCountEqual(plan["gates"]["TARGET_VERIFIED"],
                                          ["targetIndependentProbes", "targetEgressVerified"])
                    result = self.check(plan, source=source["chainId"], target=target["chainId"])
                    self.assertEqual(dict(scope="synthetic-only", kind="EDGE_MOVE", runtime_proven=False,
                                          executed=False, fence_proven=False), result)
                    for flag in ("runtime_proven", "executed", "fence_proven"):
                        self.assertIs(result[flag], False)
        # Generation is compared only within the moving node's fence scope.
        self.b["issuedThrough"][self.b["activePath"][0]] = "99999999999999999999999"
        self.assertFalse(self.check(move(self.a, self.b))["fence_proven"])

    def test_move_from_standby_skips_replacement_in_reverse_scope(self):
        plan = move(self.b, self.a, index=3)
        self.assertEqual(fixture_id(102), plan["target"]["nextHop"])
        self.assertNotIn("SOURCE_REPLACED", plan["steps"])
        self.assertFalse(self.check(plan, source=B, target=A)["executed"])
        plan["sourceReplacementNodeId"] = self.b["activePath"][0]
        with self.assertRaisesRegex(FixtureError, "replacement"):
            self.check(plan, source=B, target=A)

    def test_move_requires_explicit_distinct_chain_selection(self):
        plan = move(self.a, self.b)
        for source, target in ((A, None), (A, A), (A, fixture_id(3)), (B, A)):
            with self.subTest(source=source, target=target), self.assertRaises(FixtureError):
                self.check(plan, source=source, target=target)
        plan["target"]["chainId"] = A
        with self.assertRaisesRegex(FixtureError, "scope"):
            self.check(plan)

    def test_move_checks_both_revisions_even_when_their_values_match(self):
        self.assertEqual(self.a["desiredRevision"], self.b["desiredRevision"])
        for key in ("expectedSourceRevision", "expectedTargetRevision"):
            with self.subTest(key=key), self.assertRaisesRegex(FixtureError, "stale chain revision"):
                plan = move(self.a, self.b)
                plan[key] = "9007199254740992"
                self.check(plan)

    def test_move_cannot_rebind_source_or_move_a_non_edge(self):
        for key, value in (("assignmentId", self.b["assignments"][0]["assignmentId"]),
                           ("nodeId", self.b["activePath"][0]), ("generation", ISSUED)):
            with self.subTest(key=key), self.assertRaises(FixtureError):
                plan = move(self.a, self.b)
                plan["source"][key] = value
                self.check(plan)
        for index in (1, 2):
            with self.subTest(index=index), self.assertRaisesRegex(FixtureError, "edge"):
                self.check(move(self.a, self.b, index=index))

    def test_move_target_is_same_node_fresh_assignment_newer_generation_and_standby(self):
        for change, message in (
                (dict(nodeId=self.b["activePath"][0]), "scope"),
                (dict(assignmentId=self.a["assignments"][0]["assignmentId"]), "fresh assignment"),
                (dict(assignmentId=self.b["assignments"][3]["assignmentId"]), "fresh assignment"),
                (dict(generation=GENERATION), "fresh generation"),
                (dict(generation=ISSUED), "fresh generation"),
                (dict(generation=9007199254741000), "decimal string"),
                (dict(role="BRIDGE"), "standby"), (dict(activation="ACTIVE"), "standby"),
                (dict(nextHop=self.a["activePath"][1]), "standby"),
                (dict(nextHop=self.b["activePath"][-1]), "standby"),
                (dict(localHopId="1"), "fields")):
            with self.subTest(change=change), self.assertRaisesRegex(FixtureError, message):
                plan = move(self.a, self.b)
                plan["target"].update(change)
                self.check(plan)

    def test_active_move_needs_source_standby_replacement(self):
        for replacement in (None, self.a["activePath"][0], self.a["activePath"][1],
                            self.b["assignments"][3]["nodeId"]):
            with self.subTest(replacement=replacement), self.assertRaisesRegex(FixtureError, "replacement"):
                plan = move(self.a, self.b)
                plan["sourceReplacementNodeId"] = replacement
                self.check(plan)

    def test_publication_switch_only_required_for_a_published_source(self):
        unpublished = move(self.a, self.b)
        self.a["publishedRevision"] = self.a["desiredRevision"]
        with self.assertRaisesRegex(FixtureError, "gates"):
            self.check(unpublished)
        published = move(self.a, self.b)
        self.assertFalse(self.check(published)["runtime_proven"])
        self.a["publishedRevision"] = None
        with self.assertRaisesRegex(FixtureError, "gates"):
            self.check(published)

    def test_target_apply_cannot_precede_stop_and_fence(self):
        plan = move(self.a, self.b)
        for offset in (3, 4, 5):
            with self.subTest(offset=offset), self.assertRaisesRegex(FixtureError, "steps"):
                broken = copy.deepcopy(plan)
                broken["steps"].remove("TARGET_APPLIED")
                broken["steps"].insert(offset, "TARGET_APPLIED")
                self.check(broken)
        with self.assertRaisesRegex(FixtureError, "steps"):
            plan["steps"].remove("SOURCE_FENCED")
            self.check(plan)

    def test_fence_gate_needs_stop_revocation_and_restart_block_not_claims(self):
        plan = move(self.a, self.b)
        for requirement in plan["gates"]["SOURCE_FENCED"]:
            with self.subTest(requirement=requirement), self.assertRaisesRegex(FixtureError, "gates"):
                broken = copy.deepcopy(plan)
                broken["gates"]["SOURCE_FENCED"].remove(requirement)
                self.check(broken)
        for fake in (None, True, ["heartbeatLost"], ["membershipDeleted"]):
            with self.subTest(fake=fake), self.assertRaisesRegex(FixtureError, "gates"):
                broken = copy.deepcopy(plan)
                broken["gates"]["SOURCE_FENCED"] = fake
                self.check(broken)

    def test_active_and_standby_moves_require_disabled_staging_and_verified_revocation(self):
        for activation, index in (("ACTIVE", 0), ("STANDBY", 3)):
            for phase, requirement in (("STAGED", "targetStaged"), ("STAGED", "targetNoListener"),
                                       ("SOURCE_FENCED", "revocationVerified")):
                with self.subTest(activation=activation, phase=phase, requirement=requirement):
                    plan = move(self.a, self.b, index=index)
                    plan["gates"][phase].remove(requirement)
                    with self.assertRaisesRegex(FixtureError, "gates"):
                        self.check(plan)

    def test_move_rejects_invalid_target_verification_requirements(self):
        probes, egress = "targetIndependentProbes", "targetEgressVerified"
        for direction, source, target in (("A→B", self.a, self.b), ("B→A", self.b, self.a)):
            for activation, index in (("ACTIVE", 0), ("STANDBY", 3)):
                for label, other, substitute in ((probes, egress, "independentTargetProbes"),
                                                 (egress, probes, "targetRuntimeAck")):
                    for invalid, requirements in (("omitted", [other]),
                                                  ("substituted", [other, substitute]),
                                                  ("duplicate", [other, label, label]),
                                                  ("wrong_phase", [other])):
                        with self.subTest(direction=direction, activation=activation, label=label, invalid=invalid):
                            plan = move(source, target, index=index)
                            plan["gates"]["TARGET_VERIFIED"] = requirements
                            if invalid == "wrong_phase":
                                plan["gates"]["TARGET_APPLIED"].append(label)
                            with self.assertRaisesRegex(FixtureError, "invalid move gates"):
                                self.check(plan, source=source["chainId"], target=target["chainId"])

    def test_move_cannot_smuggle_writes_or_omit_target_prerequisites(self):
        for key, value in (("actions", ["prune"]), ("outputPath", "/deployment/hosts.yml"),
                           ("fence_proven", True), ("runtime_proven", True), ("executed", True)):
            with self.subTest(key=key), self.assertRaisesRegex(FixtureError, "fields"):
                self.check(dict(move(self.a, self.b), **{key: value}))
        for gate in ("RESERVED", "STAGED", "SOURCE_REPLACED", "SOURCE_FENCED", "TARGET_APPLIED", "TARGET_VERIFIED"):
            with self.subTest(gate=gate), self.assertRaisesRegex(FixtureError, "gates"):
                plan = move(self.a, self.b)
                del plan["gates"][gate]
                self.check(plan)
