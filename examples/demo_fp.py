#!/usr/bin/env python3
"""End-to-end walkthrough of the device fingerprint decision module.

Run with:  python3 -I examples/demo_fp.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine.devfp import (
    NEW_DEVICE,
    decide,
    evaluate,
    fp_batch,
    record_change,
    changes,
    fingerprint_changed,
)

POLICY = {
    "weights": {"os": 0.35, "canvas": 0.25, "browser": 0.20, "screen": 0.15, "fonts": 0.05},
    "stable": ["os", "canvas"],
    "same_threshold": 0.85,
    "suspect_threshold": 0.55,
    "drift_limit": 0.15,
    "require_auth": True,
}


def sig(value, weight, stable=False):
    return {"value": value, "weight": weight, "stable": stable}


def base():
    return {
        "os": sig("Windows 11", 0.35, True),
        "canvas": sig("9f2a", 0.25, True),
        "browser": sig("Chrome 120", 0.20),
        "screen": sig("1920x1080", 0.15),
        "fonts": sig("Arial", 0.05),
    }


def show(title, result):
    print(f"\n=== {title} ===")
    print(f"verdict      : {result['verdict']}")
    print(f"similarity   : {result['score']:.4f}")
    print(f"stable drift : {result['stable_drift']:.4f} (limit {result['drift_limit']})")
    print(f"auth         : required={result['require_auth']} presented={result['authenticated']}")
    if result["mismatched"]:
        print(f"mismatched   : {', '.join(result['mismatched'])}")
    if result["missing"]:
        print(f"missing      : {', '.join(result['missing'])}")
    for alert in result["alerts"]:
        print(f"ALERT        : [{alert['code']}] {alert['message']}")
    for reason in result["reasons"]:
        print(f"reason       : {reason}")


def main() -> None:
    known = {"subject": "acct-1", "signals": base()}
    history_store: dict = {}

    # 1. The original bug: a browser minor version bump is a volatile change.
    upgraded = base()
    upgraded["browser"] = sig("Chrome 121", 0.20)
    presented = {"subject": "acct-1", "signals": upgraded, "auth": True}
    show("1. Browser 120 -> 121 minor upgrade (was: false 'new device')",
         evaluate(known, presented, POLICY))

    # 2. Same change but the caller has not run an independent auth flow.
    no_auth = {"subject": "acct-1", "signals": upgraded}
    show("2. Minor upgrade without independent authentication",
         evaluate(known, no_auth, POLICY))

    # 3. Stable signal tampered: canvas hash changes -> drift over budget.
    tampered = base()
    tampered["canvas"] = sig("deadbeef", 0.25, True)
    show("3. Canvas hash spoofed (stable drift over limit)",
         evaluate(known, {"subject": "acct-1", "signals": tampered, "auth": True}, POLICY))

    # 4. Completely different machine: OS changes, score collapses.
    foreign = {
        "os": sig("Linux", 0.35, True),
        "canvas": sig("0000", 0.25, True),
        "browser": sig("Firefox 130", 0.20),
        "screen": sig("1366x768", 0.15),
        "fonts": sig("dejavu", 0.05),
    }
    show("4. Unrelated device",
         evaluate(known, {"subject": "acct-1", "signals": foreign, "auth": True}, POLICY))

    # 5. Change history: only genuine changes are logged, with verdict+alerts.
    record_change(history_store, "acct-1", presented, "2026-11-28T10:00:00Z",
                  verdict=decide(known, presented, POLICY))
    record_change(history_store, "acct-1",
                  {"subject": "acct-1", "signals": tampered, "auth": True},
                  "2026-11-28T10:05:00Z",
                  verdict=NEW_DEVICE,
                  alerts=[{"code": "stable_drift_exceeded", "message": "...", "details": {}}])
    print("\n=== 5. Change history ===")
    print(f"entries      : {len(changes(history_store))}")
    print(json.dumps(changes(history_store), ensure_ascii=False, indent=2, default=str))

    # 6. Batch independence: a shared known record, mixed presented devices.
    requests = [
        {"request_id": "r-upgrade", "known": known, "presented": presented},
        {"request_id": "r-tamper", "known": known,
         "presented": {"subject": "acct-1", "signals": tampered, "auth": True}},
        {"request_id": "r-identical", "known": known,
         "presented": {"subject": "acct-1", "signals": base(), "auth": True}},
    ]
    batch_store: dict = {}
    verdicts = fp_batch(requests, POLICY, store=batch_store, now="2026-11-28T11:00:00Z")
    print("\n=== 6. Batch (independent per request) ===")
    print(f"verdicts     : {json.dumps(verdicts, ensure_ascii=False)}")
    print(f"history rows : {len(changes(batch_store))} "
          f"(identical fingerprint produces no entry: "
          f"{fingerprint_changed(known, {'signals': base()})})")


if __name__ == "__main__":
    main()
