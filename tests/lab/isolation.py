"""E01/O88: L1 symmetric bridge isolation driver (test-only library).

The backend factory is a trusted programmatic callable. Nothing here touches
live resources itself; every proof must come from the backend and any failed
or missing proof raises ValueError. Checks never rely on ``assert``.
"""

import bootstrap

ROUTES = ("A", "B")
OUTCOME = "EOF-without-sink"


def _fail(message):
    raise ValueError("isolation proof failed: " + message)


def _same(value, expected):
    """Exact type-and-value equality: no bool-as-int, no float, no subclasses."""
    if type(value) is not type(expected):
        return False
    if type(expected) is dict:
        return (set(value) == set(expected)
                and all(_same(value[key], expected[key]) for key in expected))
    return value == expected


def _expect(name, value, expected):
    if not _same(value, expected):
        _fail(name)
    return value


def _checked_topology(plan):
    try:
        checked = bootstrap.checked_plan(plan)
    except ValueError:
        raise
    except Exception:
        raise ValueError("invalid plan") from None
    labs = checked["labs"]
    if len(labs) != 1 or labs[0]["level"] != "L1" or labs[0]["profile"] != "stand-chain":
        raise ValueError("expected exactly one L1 stand-chain lab")
    chains = checked["chains"]
    if [chain["chain"] for chain in chains] != list(ROUTES):
        raise ValueError("expected canonical chains A,B")
    for chain in chains:
        nodes = chain["nodes"]
        if chain["monitoring"] is not None or set(nodes) != {"proxy", "bridge", "real"}:
            raise ValueError("unexpected chain roles")
        if chain["path"] != [nodes[name]["id"] for name in ("proxy", "bridge", "real")]:
            raise ValueError("unexpected chain path")
    return checked


def _check_streams(streams, snapshot):
    """The original mapping and its values must be the very same objects."""
    if (streams is not snapshot["mapping"] or type(streams) is not dict
            or set(streams) != set(ROUTES)
            or any(streams[route] is not snapshot["values"][route] for route in ROUTES)):
        _fail("session mapping or identity changed")


def _singleton_exchange(lab, streams, snapshot, survivor, mode):
    only = {survivor: streams[survivor]}
    got = lab.exchange(only, mode)
    if (type(only) is not dict or set(only) != {survivor}
            or only[survivor] is not snapshot["values"][survivor]):
        _fail("singleton mapping changed")
    _check_streams(streams, snapshot)
    _expect("singleton exchange " + mode, got, {survivor})


def _new_pair(streams, seen):
    if type(streams) is not dict or set(streams) != set(ROUTES):
        _fail("pair must be a dict keyed A,B")
    values = [streams[route] for route in ROUTES]
    fresh = [streams] + values
    if values[0] is values[1]:
        _fail("pair values must be distinct")
    for old in seen:
        if any(item is previous for item in fresh for previous in old):
            _fail("pair objects must be fresh")
    seen.append(fresh)  # keep references so identities cannot be recycled
    return {"mapping": streams, "values": dict(zip(ROUTES, values))}


def _continuity(lab, streams, snapshot, survivor, baseline):
    _check_streams(streams, snapshot)
    link = lab.continuity(streams, survivor)
    _check_streams(streams, snapshot)
    if (type(link) is not tuple or len(link) != 4
            or any(type(item) is not int or item <= 0 for item in link)
            or len(set(link)) != 4):
        _fail("continuity fingerprint")
    if baseline is not None and link != baseline:
        _fail("continuity fingerprint changed")
    return link


def _exchange(lab, streams, snapshot, mode, routes):
    _check_streams(streams, snapshot)
    got = lab.exchange(streams, mode)
    _check_streams(streams, snapshot)
    _expect("exchange " + mode, got, set(routes))


def _first_pair(lab, streams, snapshot, victim, survivor):
    _exchange(lab, streams, snapshot, "both", ROUTES)
    _expect("links", lab.prove_links(), {"A": 4, "B": 4})
    link = _continuity(lab, streams, snapshot, survivor, None)

    _expect("cut", lab.cut(victim), 7)
    _expect("negative proof", lab.must_not_deliver(victim), OUTCOME)
    _singleton_exchange(lab, streams, snapshot, survivor, "continuity")
    _continuity(lab, streams, snapshot, survivor, link)

    _expect("recover", lab.recover(victim), 8)
    _check_streams(streams, snapshot)
    _singleton_exchange(lab, streams, snapshot, survivor, "after")
    _continuity(lab, streams, snapshot, survivor, link)


def _run_lab(lab, victim, survivor):
    seen = []
    _expect("start", lab.start(), 8)

    finished = False
    with lab.pair() as streams:
        snapshot = _new_pair(streams, seen)
        _first_pair(lab, streams, snapshot, victim, survivor)
        finished = True
    if not finished:
        _fail("first pair error was suppressed")
    _expect("drain", lab.drain(), 0)

    finished = False
    with lab.pair() as streams:
        snapshot = _new_pair(streams, seen)
        _exchange(lab, streams, snapshot, "restored", ROUTES)
        _expect("restored links", lab.prove_links(), {"A": 4, "B": 4})
        _check_streams(streams, snapshot)
        finished = True
    if not finished:
        _fail("restored pair error was suppressed")
    _expect("final drain", lab.drain(), 0)

    received = lab.received
    expected = {victim: 2, survivor: 4}
    _expect("received", received, expected)
    return {route: received[route] for route in ROUTES}  # detached copy


def _trial(factory, victim, survivor, backends, labs):
    backend = factory()
    if not (hasattr(backend, "__enter__") and hasattr(backend, "__exit__")):
        raise ValueError("factory must return a context manager")
    if any(backend is previous for previous in backends):
        raise ValueError("each trial needs a distinct backend")
    backends.append(backend)

    received = None
    with backend as lab:
        if any(lab is previous for previous in labs):
            _fail("each trial needs a distinct lab")
        labs.append(lab)
        received = _run_lab(lab, victim, survivor)
    if received is None:
        _fail("backend error was suppressed")
    _expect("final", backend.final(),
            {"running": 0, "listening": 0, "temp_files": 0, "reaped": 9})
    return {"cut": victim, "survivor": survivor, "received": received}


def run(plan, factory):
    _checked_topology(plan)
    if not callable(factory):
        raise ValueError("factory must be callable")
    backends = []
    labs = []
    trials = [_trial(factory, victim, survivor, backends, labs)
              for victim, survivor in (("A", "B"), ("B", "A"))]
    return {"runtime_proven": False, "trials": trials}
