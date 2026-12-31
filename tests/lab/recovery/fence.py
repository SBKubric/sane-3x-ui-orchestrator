"""Local E16 snapshot comparison; no I/O or restore operations."""


_COUNTERS = ("spent_bytes", "quota_bytes", "revision")


def _fields(value, expected):
    if (
        type(value) is not dict
        or any(type(key) is not str for key in value)
        or value.keys() != expected
    ):
        raise ValueError("invalid_snapshot")


def _counter(value):
    # Python otherwise considers True, 1 and 1.0 equal.
    if type(value) is not int or value < 0:
        raise ValueError("invalid_snapshot")


def _validate(snapshot):
    _fields(snapshot, {"sequence", "accounts"})
    _counter(snapshot["sequence"])
    accounts = snapshot["accounts"]
    if type(accounts) is not dict or not accounts:
        raise ValueError("invalid_snapshot")
    for key, row in accounts.items():
        if type(key) is not str or not key.strip():
            raise ValueError("invalid_snapshot")
        _fields(row, {*_COUNTERS, "revoked"})
        for field in _COUNTERS:
            _counter(row[field])
        if type(row["revoked"]) is not bool:
            raise ValueError("invalid_snapshot")


def verify(mode, backup, final, restored):
    """Return None on agreement; otherwise raise a data-free ValueError."""
    if type(mode) is not str or mode not in ("freeze", "replay"):
        raise ValueError("invalid_mode")
    for snapshot in (backup, final, restored):
        _validate(snapshot)
    if mode == "freeze" and final != backup:
        raise ValueError("freeze_changed")
    if mode == "replay":
        if final["sequence"] < backup["sequence"] or (
            final["sequence"] == backup["sequence"] and final != backup
        ):
            raise ValueError("invalid_sequence")
        for key, before in backup["accounts"].items():
            if key not in final["accounts"]:
                raise ValueError("missing_account")
            after = final["accounts"][key]
            if before["revoked"] and not after["revoked"]:
                raise ValueError("revocation_lost")
            if after["spent_bytes"] < before["spent_bytes"]:
                raise ValueError("spent_regressed")
            if after != before and after["revision"] <= before["revision"]:
                raise ValueError("stale_revision")
    if restored != final:
        raise ValueError("restore_mismatch")
