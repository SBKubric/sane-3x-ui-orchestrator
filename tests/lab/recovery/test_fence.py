"""Synthetic E16 reconciliation checks. No external state."""

import runpy
import unittest
from copy import deepcopy
from pathlib import Path


verify = runpy.run_path(str(Path(__file__).with_name("fence.py")))["verify"]


def snapshot():
    return {
        "sequence": 7,
        "accounts": {
            "a": dict(spent_bytes=15, quota_bytes=40, revoked=False, revision=3),
            "b": dict(spent_bytes=5, quota_bytes=0, revoked=True, revision=1),
        },
    }


class FenceTest(unittest.TestCase):
    def setUp(self):
        self.backup = snapshot()
        self.final = snapshot()
        self.restored = snapshot()

    def reject(self, category, mode="replay"):
        with self.assertRaises(ValueError) as error:
            verify(mode, self.backup, self.final, self.restored)
        self.assertEqual(error.exception.args, (category,))

    def test_freeze_compares_individual_accounts_not_totals(self):
        self.assertIsNone(verify("freeze", self.backup, self.final, self.restored))
        self.restored["accounts"]["a"]["spent_bytes"] -= 1
        self.restored["accounts"]["b"]["spent_bytes"] += 1
        self.reject("restore_mismatch", "freeze")

    def test_only_exact_modes(self):
        for mode in ("invalid-synthetic-mode", "Freeze", None, [], b"freeze"):
            with self.subTest(mode=mode):
                self.reject("invalid_mode", mode)

    def test_freeze_forbids_changes_even_if_restored_matches(self):
        for change in ("sequence", "quota"):
            with self.subTest(change=change):
                self.final = snapshot()
                if change == "sequence":
                    self.final["sequence"] += 1
                else:
                    self.final["accounts"]["a"]["quota_bytes"] = 0
                self.restored = deepcopy(self.final)
                self.reject("freeze_changed", "freeze")

    def invalid_snapshot(self, bad):
        for role in ("backup", "final", "restored"):
            with self.subTest(role=role):
                inputs = dict(backup=snapshot(), final=snapshot(), restored=snapshot())
                inputs[role] = bad
                with self.assertRaises(ValueError) as error:
                    verify("replay", **inputs)
                self.assertEqual(error.exception.args, ("invalid_snapshot",))

    def test_strict_counters_and_flags_before_equality(self):
        class Number(int):
            pass

        for field in ("sequence", "spent_bytes", "quota_bytes", "revision"):
            for value in (False, True, 0.0, 1.0, -1, "0", None, Number(1)):
                with self.subTest(field=field, value=value):
                    bad = snapshot()
                    target = bad if field == "sequence" else bad["accounts"]["b"]
                    target[field] = value
                    self.invalid_snapshot(bad)
        for value in (0, 1, 1.0, "true", None):
            bad = snapshot()
            bad["accounts"]["b"]["revoked"] = value
            self.invalid_snapshot(bad)

    def test_exact_snapshot_shape_and_opaque_ids(self):
        class Mapping(dict):
            pass

        class Label(str):
            pass

        for bad in (None, [], {}, Mapping(snapshot()), dict(snapshot(), extra=0)):
            self.invalid_snapshot(bad)
        for accounts in ({}, [], None, Mapping(snapshot()["accounts"])):
            self.invalid_snapshot(dict(snapshot(), accounts=accounts))
        for key in (None, 1, False, "", "  ", b"id", Label("b")):
            bad = snapshot()
            bad["accounts"][key] = bad["accounts"].pop("b")
            self.invalid_snapshot(bad)
        row = snapshot()["accounts"]["b"]
        for record in (None, [], {}, Mapping(row), dict(row, extra="synthetic")):
            bad = snapshot()
            bad["accounts"]["b"] = record
            self.invalid_snapshot(bad)
        for field in ("accounts", "sequence", *row):
            bad = snapshot()
            target = bad if field in bad else bad["accounts"]["b"]
            value = target.pop(field)
            self.invalid_snapshot(bad)
            target[Label(field)] = value
            self.invalid_snapshot(bad)

    def reject_transition(self, category):
        self.restored = deepcopy(self.final)
        self.reject(category)

    def test_replay_sequence_must_cover_all_changes(self):
        self.assertIsNone(verify("replay", self.backup, self.final, self.restored))
        self.final["sequence"] -= 1
        self.reject_transition("invalid_sequence")
        self.final = snapshot()
        self.final["accounts"]["a"]["revision"] += 1
        self.reject_transition("invalid_sequence")
        self.final = snapshot()
        self.final["accounts"]["new"] = dict(self.final["accounts"]["a"])
        self.reject_transition("invalid_sequence")
        self.final = snapshot()
        self.final["sequence"] += 1
        self.assertIsNone(verify("replay", self.backup, self.final, deepcopy(self.final)))

    def test_replay_requires_tombstones_even_for_revoked_accounts(self):
        for key in ("a", "b"):
            with self.subTest(key=key):
                self.final = snapshot()
                self.final["sequence"] += 1
                self.final["accounts"]["replacement"] = self.final["accounts"].pop(key)
                self.reject_transition("missing_account")

    def test_replay_cannot_revive_revoked_account(self):
        self.final["sequence"] += 1
        self.final["accounts"]["b"].update(revoked=False, revision=2)
        self.reject_transition("revocation_lost")

    def test_replay_cannot_refund_bytes_on_unlimited_revoked_account(self):
        self.final["sequence"] += 1
        self.final["accounts"]["a"].update(spent_bytes=16, revision=4)
        self.final["accounts"]["b"].update(spent_bytes=4, revision=2)
        self.reject_transition("spent_regressed")

    def test_changed_row_requires_its_own_newer_revision(self):
        for change in (dict(revision=2), dict(spent_bytes=16), dict(quota_bytes=0),
                       dict(revoked=True), dict(quota_bytes=1, revision=1)):
            with self.subTest(change=change):
                self.final = snapshot()
                self.final["sequence"] += 1
                self.final["accounts"]["b"]["revision"] += 1
                self.final["accounts"]["a"].update(change)
                self.reject_transition("stale_revision")

    def test_replay_matches_each_post_backup_update(self):
        self.final["sequence"] += 4
        self.final["accounts"]["a"].update(
            spent_bytes=2**53 + 1, quota_bytes=0, revoked=True, revision=6
        )
        self.restored = deepcopy(self.final)
        self.restored["accounts"] = dict(reversed(self.restored["accounts"].items()))
        inputs = (self.backup, self.final, self.restored)
        original = deepcopy(inputs)
        self.assertIsNone(verify("replay", *inputs))
        self.assertEqual(inputs, original)
        for field in ("sequence", "spent_bytes", "quota_bytes", "revoked", "revision"):
            with self.subTest(field=field):
                self.restored = deepcopy(self.final)
                if field == "sequence":
                    self.restored[field] = self.backup[field]
                else:
                    self.restored["accounts"]["a"][field] = self.backup["accounts"]["a"][field]
                self.reject("restore_mismatch")

    def test_new_account_must_be_restored_in_full(self):
        self.backup["sequence"] = 0
        self.final["sequence"] = 1
        self.final["accounts"]["Δ-01"] = dict(
            spent_bytes=0, quota_bytes=20, revoked=False, revision=0
        )
        self.restored = deepcopy(self.final)
        self.assertIsNone(verify("replay", self.backup, self.final, self.restored))
        self.restored["accounts"]["Δ-01"]["quota_bytes"] = 0
        self.reject("restore_mismatch")
        del self.restored["accounts"]["Δ-01"]
        self.reject("restore_mismatch")
        self.restored["accounts"]["extra"] = dict(self.final["accounts"]["Δ-01"])
        self.reject("restore_mismatch")


if __name__ == "__main__":
    unittest.main()
