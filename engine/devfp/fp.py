"""Device fingerprint policy engine.

A fingerprint is a mapping of signal name to a record carrying the observed
value, the contribution weight and a stability marker.  The engine never
treats a fingerprint as an authentication factor on its own:

* signals are normalized (case-insensitive names and text values, trimmed
  whitespace) so cosmetic casing changes do not create "new" devices;
* similarity is weighted, and policy weights take precedence over the
  weights carried by individual signal records;
* stable signals own a separate drift budget -- when their weighted drift
  exceeds ``drift_limit`` the verdict is forced to ``new_device`` with an
  audit alert, while bounded drift (e.g. a browser minor upgrade) is tolerated;
* ``same_device`` additionally requires an independent authentication when
  the policy asks for one, otherwise the verdict is downgraded to ``suspect``;
* every observed fingerprint change is appended to an auditable change log.
"""

from __future__ import annotations

import math
import time
from collections.abc import Mapping
from typing import Any, Callable

SAME_DEVICE = "same_device"
SUSPECT = "suspect"
NEW_DEVICE = "new_device"

VERDICTS = (SAME_DEVICE, SUSPECT, NEW_DEVICE)

# Audit alert codes.
ALERT_DRIFT_EXCEEDED = "stable_drift_exceeded"
ALERT_AUTH_REQUIRED = "authentication_required"

_DEFAULT_SAME_THRESHOLD = 0.85
_DEFAULT_SUSPECT_THRESHOLD = 0.55
_DEFAULT_DRIFT_LIMIT = 0.15
_DEFAULT_WEIGHT = 1.0

# Float tolerance so a drift landing exactly on the configured limit is
# treated as within budget rather than rejected by binary rounding noise.
_EPSILON = 1e-9

_HISTORY_KEY = "history"


# ---------------------------------------------------------------------------
# Primitive coercion helpers
# ---------------------------------------------------------------------------


def _as_float(value: Any, default: float | None = 0.0) -> float | None:
    """Convert a value to a finite float, falling back to ``default``."""

    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return number


def _threshold(policy: Mapping[str, Any] | None, key: str, default: float) -> float:
    if not isinstance(policy, Mapping):
        return default
    value = _as_float(policy.get(key, default), default)
    return default if value is None else value


def _name(value: Any) -> str:
    """Normalize a signal name: trimmed and case-insensitive."""

    return str(value).strip().lower()


def _normalize_value(value: Any) -> Any:
    """Normalize a signal value; only text values are folded."""

    if isinstance(value, str):
        return value.strip().lower()
    return value


def _extract_signals(record: Any) -> Mapping[str, Any]:
    if isinstance(record, Mapping) and "signals" in record:
        signals = record["signals"]
        return signals if isinstance(signals, Mapping) else {}
    if isinstance(record, Mapping):
        return record
    return {}


def _extract_auth(record: Any) -> bool:
    """Return the independently established authentication flag.

    Only top-level record fields are consulted; a fingerprint can never fill
    its own authentication slot.
    """

    if not isinstance(record, Mapping):
        return False
    for key in ("auth", "authenticated", "second_factor"):
        if key in record:
            return bool(record[key])
    return False


# ---------------------------------------------------------------------------
# Parsing and stable set
# ---------------------------------------------------------------------------


def parse_signals(signals: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Parse signal records into a normalized mapping.

    Names and text values are trimmed and lower-cased.  Weights are coerced
    to finite non-negative floats and the stability marker to a plain bool.
    """

    if not isinstance(signals, Mapping):
        raise TypeError("signals must be a mapping")

    parsed: dict[str, dict[str, Any]] = {}
    for raw_name, raw in signals.items():
        name = _name(raw_name)
        if not name:
            continue
        if isinstance(raw, Mapping):
            value = _normalize_value(raw.get("value"))
            if "weight" in raw:
                # An explicitly supplied but unusable weight disqualifies the
                # signal from contributing; a missing key keeps the default.
                weight = _as_float(raw.get("weight"), 0.0)
            else:
                weight = _DEFAULT_WEIGHT
            stable = bool(raw.get("stable", False))
        else:
            value = _normalize_value(raw)
            weight = _DEFAULT_WEIGHT
            stable = False
        if weight is None or weight < 0.0:
            weight = 0.0
        parsed[name] = {"value": value, "weight": weight, "stable": stable}
    return parsed


def stable_signals(signals: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Return only the stable entries of the parsed signals."""

    return {
        name: record
        for name, record in parse_signals(signals).items()
        if record["stable"]
    }


def _policy_weights(policy: Mapping[str, Any] | None) -> dict[str, float]:
    if not isinstance(policy, Mapping):
        return {}
    raw = policy.get("weights")
    if not isinstance(raw, Mapping):
        return {}
    weights: dict[str, float] = {}
    for name, value in raw.items():
        number = _as_float(value, None)
        if number is None or number < 0.0:
            continue
        weights[_name(name)] = number
    return weights


def _stable_names(
    policy: Mapping[str, Any] | None,
    left: Mapping[str, dict[str, Any]],
    right: Mapping[str, dict[str, Any]],
) -> list[str]:
    """Resolve the authoritative stable set for a comparison.

    Policy-declared stable signals win; when the policy carries none, the
    stability markers on the signal records are used as a fallback.
    """

    declared: list[str] = []
    if isinstance(policy, Mapping) and isinstance(policy.get("stable"), (list, tuple, set)):
        declared = [_name(name) for name in policy["stable"] if _name(name)]
    if declared:
        observed = set(left) | set(right)
        return [name for name in dict.fromkeys(declared) if name in observed]
    return [
        name
        for name in dict.fromkeys([*left.keys(), *right.keys()])
        if left.get(name, right.get(name, {})).get("stable")
    ]


def _effective_weight(
    name: str,
    left: Mapping[str, dict[str, Any]],
    right: Mapping[str, dict[str, Any]],
    policy_weights: Mapping[str, float],
) -> float:
    if name in policy_weights:
        return float(policy_weights[name])
    if name in left:
        return float(left[name]["weight"])
    if name in right:
        return float(right[name]["weight"])
    return _DEFAULT_WEIGHT


# ---------------------------------------------------------------------------
# Weighted similarity and drift
# ---------------------------------------------------------------------------


def compare(a: Mapping[str, Any], b: Mapping[str, Any], policy: Mapping[str, Any]) -> float:
    """Return the weighted similarity of two signal maps.

    The score is the share of total effective weight carried by signals that
    are present on both sides with equal normalized values.  Signals missing
    on either side contribute their weight to the denominator only.
    """

    left = parse_signals(_extract_signals(a))
    right = parse_signals(_extract_signals(b))
    weights = _policy_weights(policy)

    total_weight = 0.0
    matched_weight = 0.0
    for name in set(left) | set(right):
        weight = _effective_weight(name, left, right, weights)
        total_weight += weight
        if (
            name in left
            and name in right
            and left[name]["value"] == right[name]["value"]
        ):
            matched_weight += weight

    if total_weight <= 0.0:
        return 0.0
    return matched_weight / total_weight


def check_drift(score: float, policy: Mapping[str, Any]) -> bool:
    """Return whether a similarity score stays inside the drift budget.

    A zero (or invalid) similarity means every observed signal differs and is
    never accepted regardless of how permissive the budget is.
    """

    value = _as_float(score, None)
    if value is None or not (0.0 < value <= 1.0):
        return False

    limit = _threshold(policy, "drift_limit", _DEFAULT_DRIFT_LIMIT)
    limit = min(1.0, max(0.0, limit))
    return (1.0 - value) <= limit + _EPSILON


def _stable_drift(
    left: Mapping[str, dict[str, Any]],
    right: Mapping[str, dict[str, Any]],
    stable_names: list[str],
    policy_weights: Mapping[str, float],
) -> tuple[float, list[dict[str, Any]]]:
    """Weighted drift over the stable set plus per-signal audit detail."""

    if not stable_names:
        return 0.0, []

    total_weight = 0.0
    drifted_weight = 0.0
    details: list[dict[str, Any]] = []
    for name in stable_names:
        weight = _effective_weight(name, left, right, policy_weights)
        total_weight += weight
        in_left = name in left
        in_right = name in right
        matched = (
            in_left
            and in_right
            and left[name]["value"] == right[name]["value"]
        )
        if not matched:
            drifted_weight += weight
        details.append(
            {
                "name": name,
                "weight": weight,
                "known_value": left[name]["value"] if in_left else None,
                "presented_value": right[name]["value"] if in_right else None,
                "present_in_known": in_left,
                "present_in_presented": in_right,
                "matched": matched,
            }
        )

    if total_weight <= 0.0:
        return 0.0, details
    return drifted_weight / total_weight, details


# ---------------------------------------------------------------------------
# Policy validation
# ---------------------------------------------------------------------------


def validate_policy(policy: Mapping[str, Any]) -> list[str]:
    """Return a list of policy problems; an empty list means valid."""

    if not isinstance(policy, Mapping):
        return ["policy must be a mapping"]

    issues: list[str] = []
    weights = policy.get("weights")
    if not isinstance(weights, Mapping) or not weights:
        issues.append("weights must be a non-empty mapping")
    else:
        for name, value in weights.items():
            number = _as_float(value, None)
            if number is None or number < 0:
                issues.append(f"weight for {name} must be a non-negative number")

    stable = policy.get("stable")
    if not isinstance(stable, (list, tuple, set)) or not stable:
        issues.append("stable must be a non-empty sequence")
    elif isinstance(weights, Mapping):
        weight_names = {_name(name) for name in weights}
        for name in stable:
            if _name(name) not in weight_names:
                issues.append(f"stable signal {name} has no weight")

    thresholds: dict[str, float] = {}
    for key, default in (
        ("same_threshold", _DEFAULT_SAME_THRESHOLD),
        ("suspect_threshold", _DEFAULT_SUSPECT_THRESHOLD),
        ("drift_limit", _DEFAULT_DRIFT_LIMIT),
    ):
        value = policy.get(key, default)
        number = _as_float(value, None)
        if number is None or not 0.0 <= number <= 1.0:
            issues.append(f"{key} must be between zero and one")
        else:
            thresholds[key] = number

    if (
        "same_threshold" in thresholds
        and "suspect_threshold" in thresholds
        and thresholds["same_threshold"] < thresholds["suspect_threshold"]
    ):
        issues.append("same_threshold must be >= suspect_threshold")

    if "require_auth" in policy and not isinstance(policy["require_auth"], bool):
        issues.append("require_auth must be a boolean")

    return issues


# ---------------------------------------------------------------------------
# Evaluation (verdict + full audit trail)
# ---------------------------------------------------------------------------


def _alert(code: str, message: str, **details: Any) -> dict[str, Any]:
    return {"code": code, "message": message, "details": details}


def evaluate(
    known: Mapping[str, Any],
    presented: Mapping[str, Any],
    policy: Mapping[str, Any],
    *,
    request_id: Any = None,
) -> dict[str, Any]:
    """Evaluate one presented record against a known record.

    Returns the verdict together with every piece of evidence used to reach
    it so callers can persist or inspect the full audit trail.
    """

    left = parse_signals(_extract_signals(known))
    right = parse_signals(_extract_signals(presented))
    policy_weights = _policy_weights(policy)
    stable_names = _stable_names(policy, left, right)

    same_threshold = _threshold(policy, "same_threshold", _DEFAULT_SAME_THRESHOLD)
    suspect_threshold = _threshold(policy, "suspect_threshold", _DEFAULT_SUSPECT_THRESHOLD)
    drift_limit = min(1.0, max(0.0, _threshold(policy, "drift_limit", _DEFAULT_DRIFT_LIMIT)))
    require_auth = bool(policy.get("require_auth", False)) if isinstance(policy, Mapping) else False
    authenticated = _extract_auth(presented)

    score = compare(left, right, policy)
    stable_drift, drift_details = _stable_drift(left, right, stable_names, policy_weights)

    signal_details: list[dict[str, Any]] = []
    matched: list[str] = []
    mismatched: list[str] = []
    missing: list[str] = []
    for name in sorted(set(left) | set(right)):
        in_left = name in left
        in_right = name in right
        is_match = (
            in_left
            and in_right
            and left[name]["value"] == right[name]["value"]
        )
        if is_match:
            matched.append(name)
        elif in_left != in_right:
            missing.append(name)
        else:
            mismatched.append(name)
        signal_details.append(
            {
                "name": name,
                "weight": _effective_weight(name, left, right, policy_weights),
                "stable": name in stable_names,
                "known_value": left[name]["value"] if in_left else None,
                "presented_value": right[name]["value"] if in_right else None,
                "present_in_known": in_left,
                "present_in_presented": in_right,
                "matched": is_match,
            }
        )

    alerts: list[dict[str, Any]] = []
    reasons: list[str] = []

    # 1. Hard boundary: stable drift over budget is always a new device.
    if stable_drift > drift_limit + _EPSILON:
        verdict = NEW_DEVICE
        reason = (
            f"stable signal drift {stable_drift:.4f} exceeds limit {drift_limit:.4f}"
        )
        reasons.append(reason)
        alerts.append(
            _alert(
                ALERT_DRIFT_EXCEEDED,
                reason,
                stable_drift=stable_drift,
                drift_limit=drift_limit,
                drifted_signals=[item["name"] for item in drift_details if not item["matched"]],
            )
        )
    else:
        # 2. Weighted similarity bands.
        if score >= same_threshold:
            verdict = SAME_DEVICE
            reasons.append(f"similarity {score:.4f} >= same_threshold {same_threshold:.4f}")
        elif score >= suspect_threshold:
            verdict = SUSPECT
            reasons.append(
                f"similarity {score:.4f} between suspect {suspect_threshold:.4f} "
                f"and same {same_threshold:.4f}"
            )
        else:
            verdict = NEW_DEVICE
            reasons.append(f"similarity {score:.4f} < suspect_threshold {suspect_threshold:.4f}")

        # Invariant: unchanged stable signals can never produce a new device.
        stable_observed = bool(stable_names)
        if verdict == NEW_DEVICE and stable_observed and stable_drift == 0.0:
            verdict = SUSPECT
            reasons.append("stable signals unchanged; new_device lifted to suspect")

        # 3. A fingerprint is never an authentication factor by itself.
        if verdict == SAME_DEVICE and require_auth and not authenticated:
            verdict = SUSPECT
            reasons.append("same_device requires independent authentication; none presented")
            alerts.append(
                _alert(
                    ALERT_AUTH_REQUIRED,
                    "independent authentication required before same_device verdict",
                )
            )

    return {
        "verdict": verdict,
        "request_id": request_id,
        "score": score,
        "stable_drift": stable_drift,
        "drift_limit": drift_limit,
        "same_threshold": same_threshold,
        "suspect_threshold": suspect_threshold,
        "require_auth": require_auth,
        "authenticated": authenticated,
        "stable_signals": stable_names,
        "matched": matched,
        "mismatched": mismatched,
        "missing": missing,
        "signal_details": signal_details,
        "drift_details": drift_details,
        "alerts": alerts,
        "reasons": reasons,
    }


def decide(
    known: Mapping[str, Any],
    presented: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> str:
    """Compare a known device record with a presented device record."""

    return evaluate(known, presented, policy)["verdict"]


# ---------------------------------------------------------------------------
# Change history
# ---------------------------------------------------------------------------


def fingerprint_changed(known: Mapping[str, Any], presented: Mapping[str, Any]) -> bool:
    """Return whether the presented fingerprint differs from the known one."""

    left = parse_signals(_extract_signals(known))
    right = parse_signals(_extract_signals(presented))
    if set(left) != set(right):
        return True
    return any(left[name]["value"] != right[name]["value"] for name in left)


def record_change(
    store: dict[str, Any],
    subject: str,
    fp: Mapping[str, Any],
    now: Any,
    *,
    verdict: str | None = None,
    alerts: list[dict[str, Any]] | None = None,
    request_id: Any = None,
) -> dict[str, Any]:
    """Append a fingerprint change entry to ``store`` and return it.

    The store is a plain dictionary; entries live under its ``history`` key.
    Normalized signal values are snapshotted so the log stays interpretable
    even if the caller mutates the original records afterwards.
    """

    if not isinstance(store, dict):
        raise TypeError("store must be a dict carrying the change history")

    fingerprint = parse_signals(_extract_signals(fp))
    entry = {
        "subject": subject,
        "fingerprint": fingerprint,
        "at": now,
        "verdict": verdict,
        "alerts": list(alerts) if alerts else [],
        "request_id": request_id,
    }
    store.setdefault(_HISTORY_KEY, []).append(entry)
    return entry


def changes(store: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return the recorded fingerprint change history (empty list if none)."""

    if not isinstance(store, Mapping):
        return []
    history = store.get(_HISTORY_KEY)
    return list(history) if isinstance(history, list) else []


# ---------------------------------------------------------------------------
# Batch evaluation
# ---------------------------------------------------------------------------


def _resolve_now(now: Any) -> Any:
    if now is None:
        return time.time()
    if isinstance(now, Callable):
        return now()
    return now


def fp_batch(
    requests: list[Mapping[str, Any]],
    policy: Mapping[str, Any],
    *,
    store: dict[str, Any] | None = None,
    now: Any = None,
) -> dict[str, str]:
    """Decide a batch of fingerprint requests.

    Every request is evaluated independently -- no state, verdict or parsed
    signal leaks between items.  When ``store`` is supplied, each request
    whose presented fingerprint actually changed gets a history entry.
    """

    results: dict[str, str] = {}

    for index, request in enumerate(requests):
        if not isinstance(request, Mapping):
            continue
        request_id = request.get("request_id", request.get("id", str(index)))
        known = request.get("known")
        presented = request.get("presented")

        result = evaluate(known, presented, policy, request_id=request_id)
        results[str(request_id)] = result["verdict"]

        if store is not None and fingerprint_changed(known, presented):
            subject = None
            for record in (presented, known):
                if isinstance(record, Mapping) and record.get("subject") is not None:
                    subject = record["subject"]
                    break
            record_change(
                store,
                subject if subject is not None else str(request_id),
                presented,
                _resolve_now(now),
                verdict=result["verdict"],
                alerts=result["alerts"],
                request_id=request_id,
            )

    return results
