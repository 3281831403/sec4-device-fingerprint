from pytest import approx

from engine.devfp import (
    check_drift,
    compare,
    fp_batch,
    parse_signals,
    stable_signals,
)

POLICY = {
    "weights": {
        "os": 0.35,
        "canvas": 0.25,
        "browser": 0.20,
        "screen": 0.15,
        "fonts": 0.05,
    },
    "stable": ["os", "canvas"],
    "same_threshold": 0.85,
    "suspect_threshold": 0.55,
    "drift_limit": 0.15,
    "require_auth": True,
}


def signal(value, weight, stable=False):
    return {"value": value, "weight": weight, "stable": stable}


def base_signals():
    return {
        "os": signal("windows 11", 0.35, True),
        "canvas": signal("9f2a", 0.25, True),
        "browser": signal("chrome 120", 0.20, False),
        "screen": signal("1920x1080", 0.15, False),
        "fonts": signal("arial", 0.05, False),
    }


def test_parse_signals_normalizes_names_and_case():
    parsed = parse_signals(
        {
            "OS": {"value": " Windows 11 ", "weight": "0.35", "stable": True},
            "Canvas": {"value": " 9F2A ", "weight": 0.25, "stable": True},
        }
    )

    assert set(parsed) == {"os", "canvas"}
    assert parsed["os"]["value"] == "windows 11"
    assert parsed["canvas"]["value"] == "9f2a"
    assert parsed["os"]["weight"] == 0.35


def test_stable_signals_returns_only_stable_entries():
    stable = stable_signals(base_signals())

    assert set(stable) == {"os", "canvas"}


def test_compare_uses_signal_weights():
    a = {
        "os": signal("windows", 0.6, True),
        "canvas": signal("abc", 0.2, True),
        "browser": signal("chrome", 0.2, False),
    }
    b = {
        "os": signal("windows", 0.6, True),
        "canvas": signal("abc", 0.2, True),
        "browser": signal("edge", 0.2, False),
    }
    policy = {
        "weights": {"os": 0.6, "canvas": 0.2, "browser": 0.2},
        "stable": ["os", "canvas"],
        "same_threshold": 0.85,
        "suspect_threshold": 0.55,
        "drift_limit": 0.15,
        "require_auth": True,
    }

    assert compare(a, b, policy) == approx(0.8, abs=1e-9)


def test_check_drift_rejects_zero_similarity():
    assert check_drift(0.0, {"drift_limit": 0.15}) is False


def test_fp_batch_keeps_requests_independent():
    known = {"subject": "acct-1", "signals": base_signals()}
    same = {
        "subject": "acct-1",
        "signals": base_signals(),
        "auth": True,
    }

    changed = base_signals()
    changed["os"] = signal("linux", 0.35, True)
    other = {
        "subject": "acct-1",
        "signals": changed,
        "auth": True,
    }

    result = fp_batch(
        [
            {"request_id": "first", "known": known, "presented": same},
            {"request_id": "second", "known": known, "presented": other},
        ],
        POLICY,
    )

    assert result["first"] == "same_device"
    assert result["second"] == "new_device"