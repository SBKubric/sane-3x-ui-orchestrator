import copy
import unittest

from examples import A, B, assign, fixture_id, inventory
from validator import FixtureError, select_chain, validate_plan


class ScopeTest(unittest.TestCase):
    def setUp(self):
        self.data = inventory()
        self.a, self.b = self.data["chains"]

    def test_selects_second_chain_by_ct_id_with_reused_local_hop_ids(self):
        a_edge = self.a["assignments"][0]
        selected = select_chain(self.data, chain_id=B)
        b_edge = selected["assignments"][0]
        self.assertEqual(self.b, selected)
        self.assertEqual(a_edge["localHopId"], b_edge["localHopId"])
        self.assertNotEqual(a_edge["nodeId"], b_edge["nodeId"])
        self.assertEqual(fixture_id(202), b_edge["nextHop"])
        self.assertEqual(fixture_id(203), selected["activePath"][-1])
        self.data["chains"].reverse()
        self.assertEqual(selected, select_chain(self.data, chain_id=B))
        selected["assignments"].clear()
        self.assertEqual(4, len(self.b["assignments"]))

    def test_selection_rejects_missing_unknown_or_local_selector(self):
        with self.assertRaises(TypeError):
            select_chain(self.data)
        for selector in (None, "B", "1", fixture_id(3), B.upper()):
            with self.subTest(selector=selector), self.assertRaises(FixtureError):
                select_chain(self.data, chain_id=selector)

    def test_inventory_rejects_cross_chain_and_noncanonical_assignments(self):
        a_edge = self.a["assignments"][0]
        for change in (
                dict(activation="STANDBY"), dict(chainId=A), dict(nextHop=a_edge["nextHop"]),
                dict(assignmentId=a_edge["assignmentId"]), dict(generation=8),
                dict(generation="08"), dict(generation="8\n"), dict(generation=True),
                dict(localHopId="2"), dict(role="REAL"), dict(status="JOINED"),
                dict(ssh_host="example.invalid")):
            with self.subTest(change=change), self.assertRaises(FixtureError):
                data = copy.deepcopy(self.data)
                data["chains"][1]["assignments"][0].update(change)
                select_chain(data, chain_id=B)

    def test_inventory_rejects_duplicate_active_and_physical_node(self):
        standby = self.b["assignments"][3]
        standby["activation"] = "ACTIVE"
        with self.assertRaisesRegex(FixtureError, "direction"):
            select_chain(self.data, chain_id=B)
        standby["activation"] = "STANDBY"
        old = standby["nodeId"]
        standby["nodeId"] = self.a["activePath"][0]
        self.b["issuedThrough"][standby["nodeId"]] = self.b["issuedThrough"].pop(old)
        with self.assertRaisesRegex(FixtureError, "duplicate node"):
            select_chain(self.data, chain_id=B)

    def test_inventory_rejects_non_synthetic_marker_and_incomplete_fence_watermark(self):
        with self.assertRaisesRegex(FixtureError, "synthetic scope"):
            select_chain(dict(self.data, scope="deployment"), chain_id=B)
        node = self.b["activePath"][0]
        self.b["issuedThrough"][node] = "0"
        with self.assertRaisesRegex(FixtureError, "watermark"):
            select_chain(self.data, chain_id=B)
        del self.b["issuedThrough"][node]
        with self.assertRaisesRegex(FixtureError, "fields"):
            select_chain(self.data, chain_id=B)

    def test_positions_follow_the_pinned_path_from_edge_to_real(self):
        new_bridge = fixture_id(205)
        first, real = self.b["assignments"][1:3]
        self.b["activePath"].insert(2, new_bridge)
        second = dict(first, assignmentId=fixture_id(215), nodeId=new_bridge, localHopId="4",
                      position=1, nextHop=real["nodeId"])
        first["nextHop"] = new_bridge
        self.b["assignments"].append(second)
        self.b["issuedThrough"][new_bridge] = second["generation"]
        for index in range(len(self.b["assignments"])):
            with self.subTest(index=index):
                self.assertFalse(validate_plan(self.data, assign(self.b, index), chain_id=B)["executed"])
        first["position"], second["position"] = second["position"], first["position"]
        with self.assertRaisesRegex(FixtureError, "direction"):
            select_chain(self.data, chain_id=B)

    def test_validates_scoped_assignment_without_mutations(self):
        plan = assign(self.b, 1)
        before = copy.deepcopy((self.data, plan))
        result = validate_plan(self.data, plan, chain_id=B)
        self.assertEqual(dict(scope="synthetic-only", kind="ASSIGN", runtime_proven=False,
                              executed=False), result)
        self.assertEqual(before, (self.data, plan))

    def test_assignment_rejects_foreign_or_stale_bindings_without_mutations(self):
        for change, message in (
                (dict(chainId=A), "scope"),
                (dict(assignmentId=self.a["assignments"][1]["assignmentId"]), "scope"),
                (dict(nodeId=self.a["activePath"][1]), "scope"),
                (dict(generation="9007199254740997"), "generation"),
                (dict(nextHop=self.a["activePath"][-1]), "direction"),
                (dict(nextHop=self.b["activePath"][0]), "direction"),
                (dict(position=False), "position"),
                (dict(localHopId="2"), "fields")):
            with self.subTest(change=change), self.assertRaisesRegex(FixtureError, message):
                plan = assign(self.b, 1)
                plan["assignment"].update(change)
                before = copy.deepcopy((self.data, plan))
                try:
                    validate_plan(self.data, plan, chain_id=B)
                finally:
                    self.assertEqual(before, (self.data, plan))

    def test_equal_chain_revisions_do_not_authorize_assignment_in_wrong_scope(self):
        plan = assign(self.b)
        self.assertEqual(self.a["desiredRevision"], plan["expectedRevision"])
        with self.assertRaisesRegex(FixtureError, "scope"):
            validate_plan(self.data, plan, chain_id=A)
        with self.assertRaisesRegex(FixtureError, "scope"):
            validate_plan(self.data, plan, chain_id=B, target_chain_id=A)
        plan["expectedRevision"] = "0"
        with self.assertRaisesRegex(FixtureError, "stale chain revision"):
            validate_plan(self.data, plan, chain_id=B)
