"""Device fingerprint policy engine.

A fingerprint is represented as a mapping of signal name to a small record
with the observed value, the contribution weight and a stability marker.
Policies carry the weighted stable set, the verdict thresholds and the
admitted drift.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from typing import Any

SAME_DEVICE = "same_device"
SUSPECT = "suspect"
NEW_DEVICE = "new_device"

_DEFAULT_SAME_THRESHOLD = 0.85
_DEFAULT_SUSPECT_THRESHOLD = 0.55
_DEFAULT_DRIFT_LIMIT = 0.15


def _as_float(value: Any, default: float | None = 0.0) -> float | None:
    """Convert a policy value to a finite float, falling back to default."""

    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number):
        return default
    return number


def _threshold(policy: Mapping[str, Any], key: str, default: float) -> float:
    value = _as_float(policy.get(key, default), default)
    return default if value is None else value


def _extract_signals(record: Any) -> Any:
    if isinstance(record, Mapping) and "signals" in record:
        return record["signals"]
    return record


def _extract_auth(record: Any) -> bool:
    if not isinstance(record, Mapping):
        return False
    for key in ("auth", "authenticated", "second_factor"):
        if key in record:
            return bool(record[key])
    return False


def parse_signals(signals: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Parse signal records and weights into a normalized mapping."""

    if not isinstance(signals, Mapping):
        raise TypeError("signals must be a mapping")

    parsed: dict[str, dict[str, Any]] = {}
    for raw_name, raw in signals.items():
        name = str(raw_name).strip()
        if isinstance(raw, Mapping):
            value = raw.get("value")
            weight = _as_float(raw.get("weight", 1.0), 0.0)
            stable = bool(raw.get("stable", False))
        else:
            value = raw
            weight = 1.0
            stable = False
        if isinstance(value, str):
            value = value.strip()
        parsed[name] = {
            "value": value,
            "weight": 0.0 if weight is None else weight,
            "stable": stable,
        }
    return parsed


def stable_signals(signals: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Return the stable subset of the parsed signals."""

    return parse_signals(signals)


def compare(a: Mapping[str, Any], b: Mapping[str, Any], policy: Mapping[str, Any]) -> float:
    """Return the weighted similarity of two signal maps."""

    left = parse_signals(a)
    right = parse_signals(b)
    names = set(left) | set(right)
    if not names:
        return 0.0

    matched = 0
    for name in names:
        if name in left and name in right and left[name]["value"] == right[name]["value"]:
            matched += 1
    return matched / len(names)


def check_drift(score: float, policy: Mapping[str, Any]) -> bool:
    """Return whether the supplied similarity is inside the drift budget."""

    value = _as_float(score, None)
    if value is None:
        return False

    limit = _as_float(policy.get("drift_limit", _DEFAULT_DRIFT_LIMIT), _DEFAULT_DRIFT_LIMIT)
    if limit is None:
        limit = _DEFAULT_DRIFT_LIMIT

    if value == 0:
        return True
    return (1.0 - value) <= limit


def decide(
    known: Mapping[str, Any],
    presented: Mapping[str, Any],
    policy: Mapping[str, Any],
) -> str:
    """Compare a known device record with a presented device record."""

    left = parse_signals(_extract_signals(known))
    right = parse_signals(_extract_signals(presented))
    score = compare(left, right, policy)

    same_threshold = _threshold(policy, "same_threshold", _DEFAULT_SAME_THRESHOLD)
    suspect_threshold = _threshold(policy, "suspect_threshold", _DEFAULT_SUSPECT_THRESHOLD)

    if score >= same_threshold:
        return SAME_DEVICE
    if score >= suspect_threshold:
        return SUSPECT
    return NEW_DEVICE


def record_change(
    store: dict[str, Any],
    subject: str,
    fp: Mapping[str, Any],
    now: Any,
) -> dict[str, Any]:
    """Return a history entry describing a fingerprint change."""

    entry = {
        "subject": subject,
        "fingerprint": dict(fp) if isinstance(fp, Mapping) else fp,
        "at": now,
    }
    return entry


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
        weight_names = {str(name).strip() for name in weights}
        for name in stable:
            if str(name).strip() not in weight_names:
                issues.append(f"stable signal {name} has no weight")

    for key, default in (
        ("same_threshold", _DEFAULT_SAME_THRESHOLD),
        ("suspect_threshold", _DEFAULT_SUSPECT_THRESHOLD),
        ("drift_limit", _DEFAULT_DRIFT_LIMIT),
    ):
        value = policy.get(key, default)
        number = _as_float(value, None)
        if number is None or number < 0.0 or number > 1.0:
            issues.append(f"{key} must be between zero and one")

    return issues


def fp_batch(
    requests: list[Mapping[str, Any]],
    policy: Mapping[str, Any],
) -> dict[str, str]:
    """Decide a batch of fingerprint requests."""

    results: dict[str, str] = {}
    first_verdict: str | None = None

    for index, request in enumerate(requests):
        if not isinstance(request, Mapping):
            continue
        request_id = request.get("request_id", request.get("id", str(index)))
        if first_verdict is None:
            first_verdict = decide(
                request.get("known"),
                request.get("presented"),
                policy,
            )
        results[str(request_id)] = first_verdict

    return results