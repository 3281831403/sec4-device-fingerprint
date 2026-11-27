"""Contract tests for the device fingerprint engine.

These pin every guarantee from the module contract:
weighted stable signals, bounded drift, auditability, the requirement that
a fingerprint never authenticates by itself, change history and batch
independence.
"""

import pytest

from engine.devfp import (
    ALERT_AUTH_REQUIRED,
    ALERT_DRIFT_EXCEEDED,
    NEW_DEVICE,
    SAME_DEVICE,
    SUSPECT,
    VERDICTS,
    changes,
    check_drift,
    compare,
    decide,
    evaluate,
    fingerprint_changed,
    fp_batch,
    parse_signals,
    record_change,
    stable_signals,
    validate_policy,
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


def sig(value, weight=1.0, stable=False):
    return {"value": value, "weight": weight, "stable": stable}


def base_signals():
    return {
        "os": sig("windows 11", 0.35, True),
        "canvas": sig("9f2a", 0.25, True),
        "browser": sig("chrome 120", 0.20),
        "screen": sig("1920x1080", 0.15),
        "fonts": sig("arial", 0.05),
    }


def presented(signals, auth=True):
    return {"subject": "acct-1", "signals": signals, "auth": auth}


def known(signals=None):
    return {"subject": "acct-1", "signals": signals or base_signals()}


# ---------------------------------------------------------------------------
# Parsing and normalization
# ---------------------------------------------------------------------------


class TestParsing:
    def test_names_and_text_values_are_case_insensitive_and_trimmed(self):
        parsed = parse_signals(
            {
                " OS ": {"value": " Windows 11 ", "weight": 0.35, "stable": True},
                "Browser": {"value": " Chrome 120 ", "weight": 0.2},
            }
        )
        assert set(parsed) == {"os", "browser"}
        assert parsed["os"]["value"] == "windows 11"
        assert parsed["browser"]["value"] == "chrome 120"

    def test_non_text_values_are_not_folded(self):
        parsed = parse_signals({"tz": sig(480), "ratio": sig(1.5)})
        assert parsed["tz"]["value"] == 480
        assert parsed["ratio"]["value"] == 1.5

    def test_bare_values_get_default_weight_and_unstable(self):
        parsed = parse_signals({"fonts": "arial"})
        assert parsed["fonts"] == {"value": "arial", "weight": 1.0, "stable": False}

    def test_invalid_and_negative_weights_become_zero(self):
        parsed = parse_signals(
            {"a": sig("x", "nope"), "b": sig("y", -2), "c": sig("z", 0.5)}
        )
        assert parsed["a"]["weight"] == 0.0
        assert parsed["b"]["weight"] == 0.0
        assert parsed["c"]["weight"] == 0.5

    def test_blank_signal_names_are_dropped(self):
        parsed = parse_signals({"  ": sig("x")})
        assert parsed == {}

    def test_non_mapping_raises_type_error(self):
        with pytest.raises(TypeError):
            parse_signals([("os", "windows")])


# ---------------------------------------------------------------------------
# Stable set
# ---------------------------------------------------------------------------


class TestStableSet:
    def test_filters_to_stable_records_only(self):
        stable = stable_signals(base_signals())
        assert set(stable) == {"os", "canvas"}
        assert all(record["stable"] for record in stable.values())

    def test_empty_when_nothing_stable(self):
        unstable = {"browser": sig("chrome 120"), "screen": sig("1920x1080")}
        assert stable_signals(unstable) == {}


# ---------------------------------------------------------------------------
# Weighted similarity
# ---------------------------------------------------------------------------


class TestCompare:
    def test_policy_weights_drive_the_score(self):
        a = {
            "os": sig("windows", 0.6, True),
            "canvas": sig("abc", 0.2, True),
            "browser": sig("chrome", 0.2),
        }
        b = {
            "os": sig("windows", 0.6, True),
            "canvas": sig("abc", 0.2, True),
            "browser": sig("edge", 0.2),
        }
        policy = {
            "weights": {"os": 0.6, "canvas": 0.2, "browser": 0.2},
            "stable": ["os", "canvas"],
            "same_threshold": 0.85,
            "suspect_threshold": 0.55,
            "drift_limit": 0.15,
        }
        assert compare(a, b, policy) == pytest.approx(0.8)

    def test_missing_signal_keeps_its_weight_in_the_denominator(self):
        a = {"os": sig("windows", 0.7, True), "canvas": sig("abc", 0.3, True)}
        b = {"os": sig("windows", 0.7, True)}
        policy = {
            "weights": {"os": 0.7, "canvas": 0.3},
            "stable": ["os", "canvas"],
            "same_threshold": 0.85,
            "suspect_threshold": 0.55,
            "drift_limit": 0.15,
        }
        assert compare(a, b, policy) == pytest.approx(0.7)

    def test_policy_weight_overrides_record_weight(self):
        a = {"os": sig("windows", 0.1, True)}
        b = {"os": sig("linux", 0.1, True)}
        # Policy declares a real weight despite the bogus record weight.
        policy = {
            "weights": {"os": 1.0},
            "stable": ["os"],
            "same_threshold": 0.85,
            "suspect_threshold": 0.55,
            "drift_limit": 0.15,
        }
        assert compare(a, b, policy) == pytest.approx(0.0)

    def test_identical_fingerprints_score_one(self):
        assert compare(base_signals(), base_signals(), POLICY) == pytest.approx(1.0)

    def test_empty_inputs_score_zero(self):
        assert compare({}, {}, POLICY) == 0.0

    def test_case_and_whitespace_differences_still_match(self):
        a = {"browser": sig("Chrome 120")}
        b = {"browser": sig("  chrome 120 ")}
        assert compare(a, b, POLICY) == pytest.approx(1.0)


# ---------------------------------------------------------------------------
# Drift budget
# ---------------------------------------------------------------------------


class TestDrift:
    def test_zero_similarity_is_never_within_budget(self):
        assert check_drift(0.0, POLICY) is False

    @pytest.mark.parametrize("bad", [None, "x", float("nan"), float("inf"), -0.1, 1.5])
    def test_invalid_scores_rejected(self, bad):
        assert check_drift(bad, POLICY) is False

    def test_drift_at_or_under_limit_is_allowed(self):
        # drift = 1 - 0.9 = 0.1 <= 0.15
        assert check_drift(0.9, POLICY) is True
        # boundary: drift exactly at the limit
        assert check_drift(0.85, POLICY) is True

    def test_drift_over_limit_rejected(self):
        assert check_drift(0.5, POLICY) is False

    def test_stable_drift_over_limit_forces_new_device_and_alert(self):
        changed = base_signals()
        changed["os"] = sig("linux", 0.35, True)  # 0.35 of stable weight drifts
        result = evaluate(known(), presented(changed), POLICY)
        assert result["verdict"] == NEW_DEVICE
        assert result["stable_drift"] == pytest.approx(0.35 / 0.6)
        assert result["stable_drift"] > result["drift_limit"]
        assert any(alert["code"] == ALERT_DRIFT_EXCEEDED for alert in result["alerts"])

    def test_stable_drift_over_limit_wins_even_with_high_similarity(self):
        # Tamper with a heavy stable signal but keep every volatile signal:
        # overall similarity stays high, yet stable drift is out of budget.
        changed = base_signals()
        changed["canvas"] = sig("deadbeef", 0.25, True)
        result = evaluate(known(), presented(changed), POLICY)
        assert result["verdict"] == NEW_DEVICE
        assert any(alert["code"] == ALERT_DRIFT_EXCEEDED for alert in result["alerts"])


# ---------------------------------------------------------------------------
# Headline scenario: bounded drift is tolerated
# ---------------------------------------------------------------------------


class TestBoundedDrift:
    def test_browser_minor_upgrade_is_not_a_new_device(self):
        upgraded = base_signals()
        upgraded["browser"] = sig("chrome 121", 0.20)  # volatile signal only
        result = evaluate(known(), presented(upgraded), POLICY)
        assert result["stable_drift"] == pytest.approx(0.0)
        assert result["verdict"] != NEW_DEVICE

    def test_volatile_signals_all_changing_but_stable_intact_stays_suspect_or_better(self):
        changed = base_signals()
        for name in ("browser", "screen", "fonts"):
            changed[name] = sig(f"{name}-v2", changed[name]["weight"])
        result = evaluate(known(), presented(changed), POLICY)
        # Invariant: stable signals unchanged -> never a new device.
        assert result["verdict"] in (SAME_DEVICE, SUSPECT)
        assert result["verdict"] != NEW_DEVICE

    def test_invariant_unchanged_stable_signals_never_new_device(self):
        # Even with a very low score the stable-set invariant holds.
        changed = {
            "os": base_signals()["os"],
            "canvas": base_signals()["canvas"],
            "browser": sig("lynx", 0.2),
            "screen": sig("640x480", 0.15),
            "fonts": sig("times", 0.05),
        }
        result = evaluate(known(), presented(changed), POLICY)
        assert result["verdict"] == SUSPECT
        assert result["stable_drift"] == pytest.approx(0.0)


# ---------------------------------------------------------------------------
# Fingerprint is never an authentication factor on its own
# ---------------------------------------------------------------------------


class TestAuthentication:
    def test_same_device_requires_independent_auth(self):
        result = evaluate(known(), presented(base_signals(), auth=False), POLICY)
        assert result["verdict"] == SUSPECT
        assert any(alert["code"] == ALERT_AUTH_REQUIRED for alert in result["alerts"])
        assert result["authenticated"] is False

    def test_same_device_with_auth_succeeds(self):
        result = evaluate(known(), presented(base_signals(), auth=True), POLICY)
        assert result["verdict"] == SAME_DEVICE
        assert result["alerts"] == []

    def test_fingerprint_cannot_supply_its_own_auth(self):
        # No top-level auth field -> treated as unauthenticated even though
        # signals are identical.
        forged = {"subject": "acct-1", "signals": base_signals()}
        result = evaluate(known(), forged, POLICY)
        assert result["verdict"] == SUSPECT

    def test_require_auth_false_allows_same_device_without_auth(self):
        policy = dict(POLICY, require_auth=False)
        result = evaluate(known(), presented(base_signals(), auth=False), policy)
        assert result["verdict"] == SAME_DEVICE

    def test_new_device_is_not_rescued_by_auth(self):
        changed = base_signals()
        changed["os"] = sig("linux", 0.35, True)
        result = evaluate(known(), presented(changed, auth=True), POLICY)
        assert result["verdict"] == NEW_DEVICE


# ---------------------------------------------------------------------------
# Audit trail
# ---------------------------------------------------------------------------


class TestAudit:
    def test_evaluate_exposes_full_evidence(self):
        upgraded = base_signals()
        upgraded["browser"] = sig("chrome 121", 0.2)
        result = evaluate(known(), presented(upgraded), POLICY)
        assert result["verdict"] in VERDICTS
        assert 0.0 <= result["score"] <= 1.0
        assert set(result["stable_signals"]) == {"canvas", "os"}
        assert "browser" in result["mismatched"]
        assert "os" in result["matched"] and "canvas" in result["matched"]
        assert len(result["signal_details"]) == 5
        assert result["reasons"]

    def test_drift_details_name_the_changed_stable_signal(self):
        changed = base_signals()
        changed["canvas"] = sig("zzzz", 0.25, True)
        result = evaluate(known(), presented(changed), POLICY)
        drift = {item["name"]: item for item in result["drift_details"]}
        assert drift["canvas"]["matched"] is False
        assert drift["os"]["matched"] is True


# ---------------------------------------------------------------------------
# Change history
# ---------------------------------------------------------------------------


class TestHistory:
    def test_record_change_appends_and_returns_entry(self):
        store: dict = {}
        entry = record_change(store, "acct-1", presented(base_signals()), now=1234)
        assert entry["subject"] == "acct-1"
        assert entry["at"] == 1234
        assert entry["fingerprint"]["os"]["value"] == "windows 11"
        assert changes(store) == [entry]

    def test_history_keeps_every_change_in_order(self):
        store: dict = {}
        record_change(store, "acct-1", presented(base_signals()), now=1)
        upgraded = base_signals()
        upgraded["browser"] = sig("chrome 121", 0.2)
        record_change(store, "acct-1", presented(upgraded), now=2)
        history = changes(store)
        assert [entry["at"] for entry in history] == [1, 2]
        assert history[1]["fingerprint"]["browser"]["value"] == "chrome 121"

    def test_record_change_snapshots_values(self):
        store: dict = {}
        signals = base_signals()
        record_change(store, "acct-1", presented(signals), now=1)
        signals["browser"]["value"] = "mutated"
        assert changes(store)[0]["fingerprint"]["browser"]["value"] == "chrome 120"

    def test_fingerprint_changed_detects_value_and_set_differences(self):
        upgraded = base_signals()
        upgraded["browser"] = sig("chrome 121", 0.2)
        assert fingerprint_changed(known(), presented(upgraded)) is True
        assert fingerprint_changed(known(), presented(base_signals())) is False
        missing = dict(base_signals())
        del missing["fonts"]
        assert fingerprint_changed(known(), presented(missing)) is True

    def test_batch_records_only_actual_changes(self):
        store: dict = {}
        upgraded = base_signals()
        upgraded["browser"] = sig("chrome 121", 0.2)
        fp_batch(
            [
                {"request_id": "r1", "known": known(), "presented": presented(base_signals())},
                {"request_id": "r2", "known": known(), "presented": presented(upgraded)},
            ],
            POLICY,
            store=store,
            now=99,
        )
        history = changes(store)
        assert len(history) == 1
        assert history[0]["request_id"] == "r2"
        assert history[0]["at"] == 99
        assert history[0]["verdict"] in (SAME_DEVICE, SUSPECT)

    def test_batch_history_includes_drift_alert_on_new_device(self):
        store: dict = {}
        changed = base_signals()
        changed["os"] = sig("linux", 0.35, True)
        fp_batch(
            [{"request_id": "r1", "known": known(), "presented": presented(changed)}],
            POLICY,
            store=store,
            now=1,
        )
        entry = changes(store)[0]
        assert entry["verdict"] == NEW_DEVICE
        assert any(alert["code"] == ALERT_DRIFT_EXCEEDED for alert in entry["alerts"])


# ---------------------------------------------------------------------------
# Batch independence
# ---------------------------------------------------------------------------


class TestBatch:
    def test_each_request_evaluated_independently(self):
        changed = base_signals()
        changed["os"] = sig("linux", 0.35, True)
        results = fp_batch(
            [
                {"request_id": "first", "known": known(), "presented": presented(base_signals())},
                {"request_id": "second", "known": known(), "presented": presented(changed)},
                {"request_id": "third", "known": known(), "presented": presented(base_signals())},
            ],
            POLICY,
        )
        assert results == {
            "first": SAME_DEVICE,
            "second": NEW_DEVICE,
            "third": SAME_DEVICE,
        }

    def test_request_ids_are_string_keys_and_inputs_are_not_mutated(self):
        signals = base_signals()
        snapshot = repr(signals)
        results = fp_batch(
            [{"request_id": 7, "known": known(), "presented": presented(signals)}],
            POLICY,
        )
        assert "7" in results
        assert repr(signals) == snapshot

    def test_malformed_requests_are_skipped_not_shared(self):
        results = fp_batch(
            [
                "not-a-mapping",
                {"request_id": "ok", "known": known(), "presented": presented(base_signals())},
            ],
            POLICY,
        )
        assert results == {"ok": SAME_DEVICE}

    def test_verdict_values_match_contract_strings(self):
        for verdict in decide(known(), presented(base_signals()), POLICY), :
            assert verdict in ("same_device", "suspect", "new_device")


# ---------------------------------------------------------------------------
# Policy validation
# ---------------------------------------------------------------------------


class TestPolicyValidation:
    def test_valid_policy_has_no_issues(self):
        assert validate_policy(POLICY) == []

    def test_non_mapping_rejected(self):
        assert validate_policy({})  # empty dict -> multiple field issues
        assert "policy must be a mapping" in validate_policy([])

    def test_weights_must_be_non_empty_non_negative(self):
        policy = dict(POLICY, weights={})
        assert any("weights" in issue for issue in validate_policy(policy))
        policy = dict(POLICY, weights={"os": -1, "canvas": 0.25})
        assert any("weight for os" in issue for issue in validate_policy(policy))

    def test_stable_signals_must_have_weights(self):
        policy = dict(POLICY, stable=["os", "motherboard"])
        assert any("motherboard" in issue for issue in validate_policy(policy))

    def test_thresholds_must_be_in_unit_interval(self):
        for key in ("same_threshold", "suspect_threshold", "drift_limit"):
            policy = dict(POLICY, **{key: 1.5})
            assert any(key in issue for issue in validate_policy(policy))

    def test_same_threshold_must_not_be_below_suspect(self):
        policy = dict(POLICY, same_threshold=0.4, suspect_threshold=0.6)
        assert any("same_threshold" in issue for issue in validate_policy(policy))

    def test_require_auth_must_be_boolean(self):
        policy = dict(POLICY, require_auth="yes")
        assert any("require_auth" in issue for issue in validate_policy(policy))
