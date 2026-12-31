"""Offline tests for tests/lab/isolation.py (E01/O88 L1 symmetric bridge isolation).

Everything here uses an in-memory fake backend; no process, socket or file is touched.
"""

import ast
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import bootstrap  # noqa: E402
import isolation  # noqa: E402

EXPECTED = {
    "runtime_proven": False,
    "trials": [
        {"cut": "A", "survivor": "B", "received": {"A": 2, "B": 4}},
        {"cut": "B", "survivor": "A", "received": {"A": 4, "B": 2}},
    ],
}
CLEAN = {"running": 0, "listening": 0, "temp_files": 0, "reaped": 9}
FPS = {"A": (11, 12, 13, 14), "B": (21, 22, 23, 24)}


def l1_plan(slot=1, profile="stand-chain"):
    return bootstrap.plan([{"level": "L1", "profile": profile, "slot": slot}])


def boom(exc):
    def raiser(lab, *args):
        raise exc("injected")
    return raiser


def on_mode(mode, value):
    """exchange fault: wrong answer only for one mode."""
    return lambda lab, streams, m: value if m == mode else set(streams)


class Pair:
    def __init__(self, lab):
        self.lab = lab

    def __enter__(self):
        lab = self.lab
        lab.n["pair"] += 1
        lab.current = lab._f("pair", None, lab.n["pair"])
        if lab.current is None:
            lab.current = {"A": object(), "B": object()}
        # logged only after a successful entry: __exit__ is never called on a failed __enter__
        lab.log.append((lab.idx, "pair_enter"))
        return lab.current

    def __exit__(self, *exc):
        self.lab.log.append((self.lab.idx, "pair_exit", exc[0] is not None))
        return bool(self.lab.faults.get("pair_suppress"))


class Lab:
    def __init__(self, idx, log, faults):
        self.idx, self.log, self.faults = idx, log, faults
        self.n = {}
        self.victim = None
        self.current = None
        self.n = _Counter()

    def _f(self, name, default, *args):
        self.n[name] += 1 if name != "pair" else 0
        if name in self.faults:
            v = self.faults[name]
            return v(self, *args) if callable(v) else v
        return default

    def _rec(self, name, *args):
        self.log.append((self.idx, name) + args)

    def start(self):
        self._rec("start")
        return self._f("start", 8)

    def pair(self):
        self._rec("pair")
        return Pair(self)

    def exchange(self, streams, mode):
        self._rec("exchange:" + mode, streams, dict(streams))
        return self._f("exchange", set(streams), streams, mode)

    def prove_links(self):
        self._rec("prove_links")
        return self._f("prove_links", {"A": 4, "B": 4})

    def continuity(self, streams, survivor):
        self._rec("continuity", streams, survivor)
        return self._f("continuity", FPS[survivor], streams, survivor)

    def cut(self, victim):
        self._rec("cut", victim)
        self.victim = victim
        return self._f("cut", 7, victim)

    def must_not_deliver(self, victim):
        self._rec("must_not_deliver", victim)
        return self._f("must_not_deliver", "EOF-without-sink", victim)

    def recover(self, victim):
        self._rec("recover", victim)
        return self._f("recover", 8, victim)

    def drain(self):
        self._rec("drain")
        return self._f("drain", 0)

    @property
    def received(self):
        self._rec("received")
        if "received" in self.faults:
            v = self.faults["received"]
            return v(self) if callable(v) else v
        survivor = "B" if self.victim == "A" else "A"
        return {self.victim: 2, survivor: 4}


class _Counter(dict):
    def __missing__(self, key):
        return 0

    def __getitem__(self, key):
        return dict.get(self, key, 0)

    def __setitem__(self, key, value):
        dict.__setitem__(self, key, value)


class Backend:
    def __init__(self, idx, log, faults):
        self.idx, self.log, self.faults = idx, log, faults
        self.lab = Lab(idx, log, faults)
        self.entered = False
        self.exited = False

    def __enter__(self):
        self.entered = True
        self.log.append((self.idx, "enter"))
        return self.lab

    def __exit__(self, *exc):
        self.exited = True
        self.log.append((self.idx, "exit", exc[0] is not None))
        return bool(self.faults.get("suppress"))

    def final(self):
        self.log.append((self.idx, "final", self.exited))
        v = self.faults.get("final", CLEAN)
        return v(self) if callable(v) else v


class Factory:
    def __init__(self, *faults):
        self.faults = faults
        self.log = []
        self.backends = []

    def __call__(self, *args, **kwargs):
        if args or kwargs:
            raise AssertionError("factory must be called without arguments")
        idx = len(self.backends)
        faults = self.faults[idx] if idx < len(self.faults) else {}
        backend = Backend(idx, self.log, faults)
        self.backends.append(backend)
        return backend

    def events(self, idx):
        return [e for e in self.log if e[0] == idx]

    def names(self, idx):
        return [e[1] for e in self.events(idx)]


def is_subsequence(wanted, actual):
    it = iter(actual)
    return all(any(w == a for a in it) for w in wanted)


KEY_ORDER = [
    "enter", "start", "pair_enter", "exchange:both", "prove_links", "cut",
    "must_not_deliver", "exchange:continuity", "recover", "exchange:after",
    "pair_exit", "drain", "pair_enter", "exchange:restored", "prove_links",
    "pair_exit", "drain", "exit", "final",
]


class SuccessTests(unittest.TestCase):
    def test_exact_result(self):
        factory = Factory()
        result = isolation.run(l1_plan(), factory)
        self.assertEqual(result, EXPECTED)
        self.assertIs(type(result), dict)
        self.assertIs(result["runtime_proven"], False)
        self.assertEqual(len(factory.backends), 2)

    def test_result_has_no_identifiers(self):
        result = isolation.run(l1_plan(), Factory())
        text = repr(result)
        self.assertNotIn("object at", text)
        for trial in result["trials"]:
            self.assertEqual(set(trial), {"cut", "survivor", "received"})
            for value in trial["received"].values():
                self.assertIs(type(value), int)

    def test_distinct_backends_and_order(self):
        factory = Factory()
        isolation.run(l1_plan(), factory)
        self.assertIsNot(factory.backends[0], factory.backends[1])
        for idx in (0, 1):
            self.assertTrue(is_subsequence(KEY_ORDER, factory.names(idx)), factory.names(idx))
            self.assertTrue(factory.backends[idx].exited)
        # second backend is created only after the first was fully finished
        first_final = factory.log.index((0, "final", True))
        self.assertLess(first_final, factory.log.index((1, "enter")))

    def test_cut_order_and_survivor(self):
        factory = Factory()
        isolation.run(l1_plan(), factory)
        cuts = [e[2] for e in factory.log if e[1] == "cut"]
        self.assertEqual(cuts, ["A", "B"])
        for idx, (victim, survivor) in enumerate((("A", "B"), ("B", "A"))):
            ev = factory.events(idx)
            self.assertEqual([e[2] for e in ev if e[1] == "must_not_deliver"], [victim])
            self.assertEqual([e[2] for e in ev if e[1] == "recover"], [victim])
            for e in ev:
                if e[1] == "continuity":
                    self.assertEqual(e[3], survivor)

    def test_continuity_checked_at_each_stage(self):
        factory = Factory()
        isolation.run(l1_plan(), factory)
        for idx in (0, 1):
            names = factory.names(idx)
            def between(a, b):
                lo, hi = names.index(a), names.index(b)
                return "continuity" in names[lo:hi]
            self.assertTrue(between("enter", "cut"))
            self.assertTrue(between("exchange:continuity", "recover"))
            self.assertTrue(between("exchange:after", "pair_exit"))

    def test_streams_passed_are_original_objects(self):
        factory = Factory()
        isolation.run(l1_plan(), factory)
        for idx, survivor in ((0, "B"), (1, "A")):
            ev = factory.events(idx)
            both = next(e for e in ev if e[1] == "exchange:both")
            streams = both[2]
            self.assertEqual(set(both[3]), {"A", "B"})
            self.assertIsNot(streams["A"], streams["B"])
            for e in ev:
                if e[1] in ("exchange:continuity", "exchange:after"):
                    self.assertEqual(set(e[3]), {survivor})
                    self.assertIs(e[3][survivor], streams[survivor])
                if e[1] == "continuity":
                    self.assertIs(e[2], streams)

    def test_second_pair_is_fresh(self):
        factory = Factory()
        isolation.run(l1_plan(), factory)
        for idx in (0, 1):
            ev = factory.events(idx)
            firsts = [e for e in ev if e[1] == "exchange:both"]
            seconds = [e for e in ev if e[1] == "exchange:restored"]
            self.assertEqual(len(firsts), 1)
            self.assertEqual(len(seconds), 1)
            self.assertIsNot(firsts[0][2], seconds[0][2])
            for k in "AB":
                self.assertIsNot(firsts[0][2][k], seconds[0][2][k])
            self.assertEqual(set(seconds[0][3]), {"A", "B"})

    def test_received_read_after_final_drain(self):
        factory = Factory()
        isolation.run(l1_plan(), factory)
        for idx in (0, 1):
            names = factory.names(idx)
            last_drain = len(names) - 1 - names[::-1].index("drain")
            self.assertIn("received", names[last_drain:])

    def test_final_after_exit_only(self):
        factory = Factory()
        isolation.run(l1_plan(), factory)
        for idx in (0, 1):
            finals = [e for e in factory.events(idx) if e[1] == "final"]
            self.assertEqual(len(finals), 1)
            self.assertTrue(finals[0][2], "final() called before backend exit")

    def test_plan_not_mutated(self):
        plan = l1_plan()
        before = copy.deepcopy(plan)
        isolation.run(plan, Factory())
        self.assertEqual(plan, before)

    def test_other_slot_accepted(self):
        self.assertEqual(isolation.run(l1_plan(slot=7), Factory()), EXPECTED)

    def test_repeatable(self):
        plan = l1_plan()
        self.assertEqual(isolation.run(plan, Factory()), isolation.run(plan, Factory()))


class PlanRejectionTests(unittest.TestCase):
    def assertRejected(self, plan, factory=None):
        factory = factory or Factory()
        with self.assertRaises(ValueError):
            isolation.run(plan, factory)
        self.assertEqual(factory.backends, [], "factory called before plan was rejected")
        self.assertEqual(factory.log, [])

    def test_l0(self):
        self.assertRejected(bootstrap.plan([{"level": "L0", "profile": "stand-chain", "slot": 1}]))

    def test_stand_full(self):
        self.assertRejected(l1_plan(profile="stand-full"))

    def test_two_labs(self):
        self.assertRejected(bootstrap.plan([
            {"level": "L1", "profile": "stand-chain", "slot": 1},
            {"level": "L1", "profile": "stand-chain", "slot": 2}]))

    def test_l0_plus_l1(self):
        self.assertRejected(bootstrap.plan([
            {"level": "L1", "profile": "stand-chain", "slot": 1},
            {"level": "L0", "profile": "stand-chain", "slot": 2}]))

    def test_modified_node_id(self):
        plan = l1_plan()
        plan["chains"][0]["nodes"]["real"]["id"] = "evil.example.com"
        self.assertRejected(plan)

    def test_modified_path(self):
        plan = l1_plan()
        plan["chains"][1]["path"] = list(reversed(plan["chains"][1]["path"]))
        self.assertRejected(plan)

    def test_extra_key(self):
        plan = l1_plan()
        plan["extra"] = 1
        self.assertRejected(plan)

    def test_published_ports(self):
        plan = l1_plan()
        plan["chains"][0]["published_ports"] = [8080]
        self.assertRejected(plan)

    def test_runtime_proven_true(self):
        plan = l1_plan()
        plan["runtime_proven"] = True
        self.assertRejected(plan)

    def test_monitoring_present(self):
        plan = l1_plan()
        plan["chains"][0]["monitoring"] = {"paths": ["edges"]}
        self.assertRejected(plan)

    def test_dropped_chain(self):
        plan = l1_plan()
        plan["chains"] = plan["chains"][:1]
        self.assertRejected(plan)

    def test_not_a_plan(self):
        for bad in (None, [], "plan", 3, {}, {"labs": []}):
            with self.subTest(bad=bad):
                self.assertRejected(bad)

    def test_non_callable_factory(self):
        with self.assertRaises(ValueError):
            isolation.run(l1_plan(), None)


class FailureTests(unittest.TestCase):
    def expect_failure(self, fault, trial=0, exc=ValueError, **extra):
        faults = [{}, {}]
        faults[trial] = dict(fault, **extra)
        factory = Factory(*faults)
        try:
            result = isolation.run(l1_plan(), factory)
        except exc:
            pass
        except Exception as err:  # noqa: BLE001
            self.fail(f"expected {exc.__name__}, got {err!r}")
        else:
            self.fail(f"run returned success {result!r} for {fault!r}")
        # cleanup is mandatory
        self.assertGreaterEqual(len(factory.backends), trial + 1)
        self.assertLessEqual(len(factory.backends), trial + 1, "later trial ran after failure")
        for backend in factory.backends:
            if backend.entered:
                self.assertTrue(backend.exited, "backend not exited")
        for idx in range(len(factory.backends)):
            names = factory.names(idx)
            self.assertEqual(names.count("pair_enter"), names.count("pair_exit"))
        return factory

    def each(self, key, values, trial=0, **extra):
        for value in values:
            with self.subTest(key=key, value=value, trial=trial):
                self.expect_failure({key: value}, trial=trial, **extra)

    def both_trials(self, key, values, **extra):
        for trial in (0, 1):
            self.each(key, values, trial=trial, **extra)

    # --- scalar returns -------------------------------------------------
    def test_start(self):
        self.both_trials("start", [7, 9, 0, True, 8.0, None, "8"])

    def test_cut(self):
        self.both_trials("cut", [8, 0, True, 7.0, None])

    def test_recover(self):
        self.both_trials("recover", [7, 0, True, 8.0, None])

    def test_must_not_deliver(self):
        self.both_trials("must_not_deliver",
                         ["timeout", "delivered", "EOF", "", None, True, "EOF-without-sink "])

    def test_drain(self):
        self.both_trials("drain", [1, -1, False, 0.0, None, "0"])

    def test_drain_only_second_time(self):
        self.both_trials("drain", [lambda lab: 0 if lab.n["drain"] < 2 else 3])

    def test_drain_only_first_time(self):
        self.both_trials("drain", [lambda lab: 2 if lab.n["drain"] < 2 else 0])

    # --- structured returns ------------------------------------------------
    def test_prove_links(self):
        self.both_trials("prove_links", [
            {"A": 4, "B": 3}, {"A": 3, "B": 4}, {"A": 4}, {"B": 4},
            {"A": 4, "B": 4, "C": 4}, {"A": True, "B": 4}, {"A": 4, "B": 4.0},
            [("A", 4), ("B", 4)], None, {"A": "4", "B": 4}, {},
        ])

    def test_prove_links_second_pair(self):
        self.both_trials("prove_links", [lambda lab: {"A": 4, "B": 4 if lab.n["prove_links"] < 2 else 2}])

    def test_exchange_both(self):
        self.both_trials("exchange", [
            on_mode("both", {"A"}), on_mode("both", {"B"}), on_mode("both", set()),
            on_mode("both", {"A", "B", "C"}), on_mode("both", ["A", "B"]),
            on_mode("both", None), on_mode("both", ("A", "B")),
        ])

    def test_exchange_restored(self):
        self.both_trials("exchange", [
            on_mode("restored", {"A"}), on_mode("restored", set()),
            on_mode("restored", {"A", "B", "X"}), on_mode("restored", None),
        ])

    def test_false_outage_and_wrong_survivor(self):
        # survivor traffic lost, or only the victim answers
        for mode in ("continuity", "after"):
            for trial, (victim, survivor) in enumerate((("A", "B"), ("B", "A"))):
                for value in (set(), {victim}, {"A", "B"}, [survivor], None, {survivor, "Z"}):
                    with self.subTest(mode=mode, trial=trial, value=value):
                        self.expect_failure({"exchange": on_mode(mode, value)}, trial=trial)

    # --- fingerprints ------------------------------------------------------
    def test_fingerprint_shape(self):
        survivor_bad = [
            [11, 12, 13, 14], (11, 12, 13), (11, 12, 13, 14, 15), (11, 11, 13, 14),
            (0, 12, 13, 14), (-1, 12, 13, 14), (True, 12, 13, 14), (11.0, 12, 13, 14),
            ("11", 12, 13, 14), (), None, (11, 12, 13, None),
        ]
        for bad in survivor_bad:
            with self.subTest(bad=bad):
                self.expect_failure({"continuity": lambda lab, s, sv, bad=bad: bad})

    def test_fingerprint_bool_everywhere(self):
        for pos in range(4):
            with self.subTest(pos=pos):
                vals = [5, 6, 7, 8]
                vals[pos] = True
                self.expect_failure({"continuity": lambda lab, s, sv, v=tuple(vals): v})

    def test_fingerprint_changes(self):
        def changed_from(k, new):
            return lambda lab, s, sv: FPS[sv] if lab.n["continuity"] < k else new(FPS[sv])
        variants = {
            "one_id": lambda fp: (fp[0], fp[1], fp[2], fp[3] + 100),
            "reversed": lambda fp: tuple(reversed(fp)),
            "rotated": lambda fp: fp[1:] + fp[:1],
            "other_route": lambda fp: tuple(x + 1000 for x in fp),
        }
        for name, new in variants.items():
            for k in (2, 3):
                for trial in (0, 1):
                    with self.subTest(variant=name, k=k, trial=trial):
                        self.expect_failure({"continuity": changed_from(k, new)}, trial=trial)

    def test_fingerprint_changes_back_and_forth(self):
        alt = lambda lab, s, sv: FPS[sv] if lab.n["continuity"] % 2 else tuple(x + 50 for x in FPS[sv])  # noqa: E731
        self.expect_failure({"continuity": alt})

    # --- swapped / replaced sessions ---------------------------------------
    def test_swapped_streams_in_place(self):
        def swap(lab, *args):
            s = lab.current
            s["A"], s["B"] = s["B"], s["A"]
        for hook, ret in (("cut", 7), ("recover", 8), ("must_not_deliver", "EOF-without-sink")):
            for trial in (0, 1):
                def fault(lab, v, swap=swap, ret=ret):
                    swap(lab)
                    return ret
                with self.subTest(hook=hook, trial=trial):
                    self.expect_failure({hook: fault}, trial=trial)

    def test_swapped_streams_during_exchange(self):
        # during continuity the streams mapping is a singleton holding only the survivor;
        # replace that survivor with a new object (never touch the missing key)
        for trial, survivor in ((0, "B"), (1, "A")):
            def fault(lab, streams, mode, survivor=survivor):
                if mode == "continuity":
                    self.assertEqual(set(streams), {survivor})
                    streams[survivor] = object()
                return set(streams)
            with self.subTest(trial=trial):
                self.expect_failure({"exchange": fault}, trial=trial, exc=ValueError)

    def test_survivor_replaced_by_new_object(self):
        for trial, survivor in ((0, "B"), (1, "A")):
            def fault(lab, v, survivor=survivor):
                lab.current[survivor] = object()
                return 8
            self.expect_failure({"recover": fault}, trial=trial)

    def test_survivor_replaced_after_exchange(self):
        for trial, survivor in ((0, "B"), (1, "A")):
            def fault(lab, streams, mode, survivor=survivor):
                if mode == "after":
                    lab.current[survivor] = object()
                return set(streams)
            self.expect_failure({"exchange": fault}, trial=trial)

    def test_streams_key_set_changed(self):
        def fault(lab, v):
            lab.current["C"] = object()
            return 7
        self.expect_failure({"cut": fault})

    def test_pair_shapes(self):
        o = object
        bad = [
            [],
            {"A": o()},
            {"B": o()},
            {"A": o(), "B": o(), "C": o()},
            {"a": o(), "b": o()},
            {},
            ("A", "B"),
        ]
        for value in bad:
            with self.subTest(value=value):
                self.expect_failure({"pair": lambda lab, n, v=value: v if n == 1 else None})
                self.expect_failure({"pair": lambda lab, n, v=value: v if n == 2 else None})

    def test_pair_values_not_distinct(self):
        shared = object()
        self.expect_failure({"pair": lambda lab, n: {"A": shared, "B": shared} if n == 1 else None})
        self.expect_failure({"pair": lambda lab, n: {"A": shared, "B": shared} if n == 2 else None})

    def test_second_pair_not_fresh(self):
        saved = {}

        def reuse_dict(lab, n):
            if n == 1:
                saved["d"] = {"A": object(), "B": object()}
            return saved["d"]
        self.expect_failure({"pair": reuse_dict})

        def reuse_one(lab, n):
            if n == 1:
                saved["a"] = object()
                return {"A": saved["a"], "B": object()}
            return {"A": saved["a"], "B": object()}
        self.expect_failure({"pair": reuse_one})

        def reuse_cross(lab, n):
            if n == 1:
                saved["a"], saved["b"] = object(), object()
                return {"A": saved["a"], "B": saved["b"]}
            return {"A": saved["b"], "B": object()}
        self.expect_failure({"pair": reuse_cross})

    def test_second_pair_same_dict_object_rejected(self):
        # pair objects must be fresh even if the streams inside were replaced
        saved = {}

        def reuse(lab, n):
            if n == 1:
                saved["d"] = {"A": object(), "B": object()}
                return saved["d"]
            saved["d"]["A"], saved["d"]["B"] = object(), object()
            return saved["d"]
        self.expect_failure({"pair": reuse})

    # --- counters / direction ------------------------------------------------
    def test_received(self):
        bad_a = [  # victim A, survivor B
            {"A": 4, "B": 2}, {"A": 2, "B": 2}, {"A": 4, "B": 4}, {"A": 0, "B": 4},
            {"A": 2, "B": 3}, {"A": 2, "B": 5}, {"A": 3, "B": 4},
            {"A": 2}, {"B": 4}, {"A": 2, "B": 4, "C": 0}, {},
            {"A": True, "B": 4}, {"A": 2.0, "B": 4}, {"A": 2, "B": 4.0},
            {"A": 2, "B": True}, {"A": "2", "B": 4}, None, [("A", 2), ("B", 4)],
            {"A": 2, "B": 4, 1: 1},
        ]
        for value in bad_a:
            with self.subTest(trial=0, value=value):
                self.expect_failure({"received": value}, trial=0)
        bad_b = [
            {"A": 2, "B": 4}, {"A": 2, "B": 2}, {"A": 4, "B": 4}, {"A": 4, "B": 0},
            {"A": 3, "B": 2}, {"A": 5, "B": 2},
            {"A": 4}, {"B": 2}, {"A": 4, "B": 2, "C": 0}, {},
            {"A": 4, "B": True}, {"A": 4.0, "B": 2}, {"A": 4, "B": 2.0},
            {"A": "4", "B": 2}, None,
        ]
        for value in bad_b:
            with self.subTest(trial=1, value=value):
                self.expect_failure({"received": value}, trial=1)

    def test_received_from_same_trial_not_reused(self):
        # trial 2 gets trial-1 shaped counters
        self.expect_failure({"received": {"A": 2, "B": 4}}, trial=1)

    # --- final / cleanliness -------------------------------------------------
    def test_final(self):
        bad = [
            {"running": 1, "listening": 0, "temp_files": 0, "reaped": 9},
            {"running": 0, "listening": 1, "temp_files": 0, "reaped": 9},
            {"running": 0, "listening": 0, "temp_files": 1, "reaped": 9},
            {"running": 0, "listening": 0, "temp_files": 0, "reaped": 8},
            {"running": 0, "listening": 0, "temp_files": 0, "reaped": 10},
            {"running": 0, "listening": 0, "temp_files": 0, "reaped": 0},
            {"running": False, "listening": 0, "temp_files": 0, "reaped": 9},
            {"running": 0, "listening": False, "temp_files": 0, "reaped": 9},
            {"running": 0, "listening": 0, "temp_files": False, "reaped": 9},
            {"running": 0, "listening": 0, "temp_files": 0, "reaped": 9.0},
            {"running": 0.0, "listening": 0, "temp_files": 0, "reaped": 9},
            {"running": 0, "listening": 0, "temp_files": 0, "reaped": True},
            {"running": 0, "listening": 0, "temp_files": 0},
            {"running": 0, "listening": 0, "reaped": 9},
            {"running": 0, "listening": 0, "temp_files": 0, "reaped": 9, "extra": 0},
            {"running": 0, "listening": 0, "temp_files": 0, "reaped": 9, "leaked": []},
            {}, None, [], "clean", 0,
        ]
        self.both_trials("final", bad)

    def test_final_called_after_exit_not_during(self):
        # If final were read inside the with-block, 'exited' would be False in the log.
        factory = Factory()
        isolation.run(l1_plan(), factory)
        self.assertTrue(all(e[2] for e in factory.log if e[1] == "final"))

    def test_failure_in_second_trial_keeps_first_cleaned(self):
        factory = self.expect_failure({"start": 7}, trial=1)
        self.assertEqual(len(factory.backends), 2)
        self.assertTrue(factory.backends[0].exited)
        self.assertIn("final", factory.names(0))

    def test_first_trial_failure_never_creates_second(self):
        factory = self.expect_failure({"prove_links": {"A": 4, "B": 0}}, trial=0)
        self.assertEqual(len(factory.backends), 1)

    # --- backend exceptions --------------------------------------------------
    def test_backend_exceptions_propagate_with_cleanup(self):
        for name in ("start", "exchange", "prove_links", "continuity", "cut",
                     "must_not_deliver", "recover", "drain", "pair"):
            for trial in (0, 1):
                for exc in (RuntimeError, TimeoutError, OSError):
                    with self.subTest(name=name, trial=trial, exc=exc.__name__):
                        self.expect_failure({name: boom(exc)}, trial=trial, exc=exc)

    def test_exception_in_second_pair(self):
        def fault(lab, streams, mode):
            if mode == "restored":
                raise RuntimeError("late")
            return set(streams)
        self.expect_failure({"exchange": fault}, exc=RuntimeError)

    def test_received_raising(self):
        self.expect_failure({"received": boom(KeyError)}, exc=KeyError)

    def test_final_raising(self):
        self.expect_failure({"final": boom(RuntimeError)}, exc=RuntimeError)

    def test_timeout_is_not_success(self):
        self.expect_failure({"must_not_deliver": boom(TimeoutError)}, exc=TimeoutError)
        self.expect_failure({"must_not_deliver": "timeout"})

    # --- suppression -----------------------------------------------------------
    def _assert_never_success(self, faults):
        factory = Factory(*faults)
        try:
            result = isolation.run(l1_plan(), factory)
        except Exception:  # noqa: BLE001
            pass
        else:
            self.fail(f"success despite failure and suppressing context: {result!r}")
        for backend in factory.backends:
            if backend.entered:
                self.assertTrue(backend.exited)
        for idx in range(len(factory.backends)):
            names = factory.names(idx)
            self.assertEqual(names.count("pair_enter"), names.count("pair_exit"))
        return factory

    def test_suppressing_backend_does_not_turn_failure_into_success(self):
        cases = [
            {"start": 7}, {"cut": 8}, {"recover": 7}, {"drain": 1},
            {"prove_links": {"A": 4, "B": 1}},
            {"exchange": on_mode("both", {"A"})},
            {"exchange": on_mode("continuity", set())},
            {"must_not_deliver": "timeout"},
            {"continuity": lambda lab, s, sv: FPS[sv] if lab.n["continuity"] < 2 else (1, 2, 3, 4)},
            {"received": {"A": 3, "B": 3}},
            {"exchange": boom(RuntimeError)},
            {"cut": boom(TimeoutError)},
        ]
        for fault in cases:
            for trial in (0, 1):
                with self.subTest(fault=sorted(fault), trial=trial):
                    faults = [{}, {}]
                    faults[trial] = dict(fault, suppress=True)
                    f = self._assert_never_success(faults)
                    self.assertEqual(len(f.backends), trial + 1)

    def test_suppressing_pair_does_not_turn_failure_into_success(self):
        cases = [
            {"exchange": on_mode("both", {"A"})},
            {"exchange": on_mode("after", set())},
            {"exchange": on_mode("restored", set())},
            {"prove_links": {"A": 4, "B": 1}},
            {"cut": 8},
            {"drain": 1},
            {"exchange": boom(RuntimeError)},
            {"continuity": lambda lab, s, sv: (1, 2, 3, 4) if lab.n["continuity"] > 1 else FPS[sv]},
        ]
        for fault in cases:
            for trial in (0, 1):
                with self.subTest(fault=sorted(fault), trial=trial):
                    faults = [{}, {}]
                    faults[trial] = dict(fault, pair_suppress=True)
                    f = self._assert_never_success(faults)
                    self.assertEqual(len(f.backends), trial + 1)

    def test_both_suppressing(self):
        faults = [{"suppress": True, "pair_suppress": True, "cut": 99}, {}]
        f = self._assert_never_success(faults)
        self.assertEqual(len(f.backends), 1)

    def test_suppressing_but_valid_still_succeeds(self):
        # A suppressing context that never sees an exception must not break success.
        factory = Factory({"suppress": True, "pair_suppress": True},
                          {"suppress": True, "pair_suppress": True})
        self.assertEqual(isolation.run(l1_plan(), factory), EXPECTED)

    # --- false clean claims ------------------------------------------------------
    def test_false_clean_claims(self):
        # drain says clean but final reports leftovers, and vice versa
        self.both_trials("final", [{"running": 1, "listening": 0, "temp_files": 0, "reaped": 9}])
        self.both_trials("drain", [3])

    def test_failure_does_not_depend_on_final_clean(self):
        # Even with a perfect final(), a failed proof must not be success.
        self.expect_failure({"cut": 8, "final": CLEAN}, trial=0)
        self.expect_failure({"cut": 8, "final": CLEAN}, trial=1)


class FactoryTests(unittest.TestCase):
    def test_factory_called_without_args_twice(self):
        factory = Factory()
        isolation.run(l1_plan(), factory)
        self.assertEqual(len(factory.backends), 2)

    def test_same_backend_instance_rejected(self):
        shared = Backend(0, [], {})
        calls = []

        def factory():
            calls.append(1)
            return shared
        with self.assertRaises(ValueError):
            isolation.run(l1_plan(), factory)
        self.assertLessEqual(len(calls), 2)
        if shared.entered:
            self.assertTrue(shared.exited)

    def test_distinct_backends_but_lab_reused_rejected(self):
        log = []
        shared_lab = Lab(0, log, {})
        backends = []

        def factory():
            backend = Backend(len(backends), log, {})
            backend.lab = shared_lab
            backends.append(backend)
            return backend
        with self.assertRaises(ValueError):
            isolation.run(l1_plan(), factory)
        self.assertLessEqual(len(backends), 2)
        for backend in backends:
            if backend.entered:
                self.assertTrue(backend.exited)

    def test_reverse_mapping_insertion_order_accepted(self):
        def received(lab):
            survivor = "B" if lab.victim == "A" else "A"
            return {survivor: 4, lab.victim: 2}
        variants = {
            "pair": lambda lab, n: {"B": object(), "A": object()},
            "prove_links": {"B": 4, "A": 4},
            "received": received,
        }
        for key, value in variants.items():
            with self.subTest(key=key):
                factory = Factory({key: value}, {key: value})
                self.assertEqual(isolation.run(l1_plan(), factory), EXPECTED)
        both = Factory(*[dict(variants)] * 2)
        self.assertEqual(isolation.run(l1_plan(), both), EXPECTED)

    def test_factory_exception_propagates(self):
        def factory():
            raise RuntimeError("no backend")
        with self.assertRaises(RuntimeError):
            isolation.run(l1_plan(), factory)

    def test_second_factory_exception_propagates_after_first_cleanup(self):
        log = []
        made = []

        def factory():
            if made:
                raise RuntimeError("second")
            backend = Backend(0, log, {})
            made.append(backend)
            return backend
        with self.assertRaises(RuntimeError):
            isolation.run(l1_plan(), factory)
        self.assertTrue(made[0].exited)


class SourceHygieneTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = Path(isolation.__file__).read_text(encoding="utf-8")
        cls.tree = ast.parse(cls.source)

    def test_no_assert_statements(self):
        # python -O strips asserts; checks must be real raises
        self.assertEqual([n.lineno for n in ast.walk(self.tree) if isinstance(n, ast.Assert)], [])

    def test_imports_are_stdlib_or_bootstrap(self):
        allowed = set(sys.stdlib_module_names) | {"bootstrap"}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                names = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0, "relative import")
                names = [(node.module or "").split(".")[0]]
            else:
                continue
            for name in names:
                self.assertIn(name, allowed)

    def test_no_dynamic_import_or_execution(self):
        banned = {"__import__", "eval", "exec", "compile", "import_module", "system",
                  "Popen", "run_subprocess", "urlopen", "socket", "create_connection"}
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call):
                fn = node.func
                name = fn.id if isinstance(fn, ast.Name) else getattr(fn, "attr", None)
                if name == "run" and isinstance(fn, ast.Attribute):
                    self.fail("subprocess-style run call")
                self.assertNotIn(name, banned)

    def test_no_import_time_side_effects(self):
        for node in self.tree.body:
            self.assertIsInstance(
                node,
                (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef, ast.Assign,
                 ast.AnnAssign, ast.Expr),
            )
            if isinstance(node, ast.Expr):
                self.assertIsInstance(node.value, ast.Constant)  # docstring only
            if isinstance(node, ast.If):
                self.fail("module-level if (CLI entry?)")

    def test_public_run_exists(self):
        self.assertTrue(callable(isolation.run))

    def test_no_claims_of_runtime_proof(self):
        self.assertIs(isolation.run(l1_plan(), Factory())["runtime_proven"], False)


if __name__ == "__main__":
    unittest.main()
