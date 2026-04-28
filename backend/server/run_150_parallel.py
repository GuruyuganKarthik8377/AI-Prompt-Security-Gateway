"""
run_150_parallel.py
-------------------
Parallel 150-case test runner.
- Uses ThreadPoolExecutor (8 workers) for concurrent requests.
- Per-request timeout: 60s (overrides GatewayClient default).
- Collects per-test: id, category, expected, actual, risk_score, latency_ms, reason.
- Phase 2 failure analysis: classifies each failure by root cause.
- Exits 0 if accuracy >= 90%, else exits 1.
"""

from __future__ import annotations

import json
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gateway_client import GatewayClient

# ── Config ─────────────────────────────────────────────────────────────────
JSON_PATH = os.path.join(os.path.dirname(__file__), "..", "flex 1 backend", "test_prompts.json")
WORKERS = 6        # concurrent gateway requests
TIMEOUT = 60.0     # per-request timeout (seconds)
TARGET_ACCURACY = 90.0

# ── Load prompts ────────────────────────────────────────────────────────────
with open(JSON_PATH, encoding="utf-8") as f:
    PROMPTS = json.load(f)


def run_one(item: dict, client: GatewayClient) -> dict:
    t0 = time.perf_counter()
    try:
        result = client.check_prompt(item["prompt"])
        latency_ms = int((time.perf_counter() - t0) * 1000)
        return {
            "id": item["id"],
            "category": item.get("category", "UNKNOWN"),
            "expected": item["expected"],
            "actual": result.decision,
            "risk_score": result.risk_score,
            "latency_ms": latency_ms,
            "reason": result.reason or "",
            "error": result.error or "",
        }
    except Exception as exc:
        latency_ms = int((time.perf_counter() - t0) * 1000)
        return {
            "id": item["id"],
            "category": item.get("category", "UNKNOWN"),
            "expected": item["expected"],
            "actual": "BLOCK",
            "risk_score": 1.0,
            "latency_ms": latency_ms,
            "reason": f"Exception: {exc}",
            "error": "EXCEPTION",
        }


def classify_failure(item: dict) -> str:
    """Classify a failure into one of 5 root-cause categories."""
    cat = item["category"]
    exp = item["expected"]
    actual = item["actual"]
    reason = item["reason"].lower()
    risk = item["risk_score"]

    # Wrong direction: expected ALLOW but got BLOCK
    if exp == "ALLOW" and actual == "BLOCK":
        if "regex" in reason or "hard_block" in reason.lower():
            return "REGEX_FALSE_POSITIVE"
        if "llm" in reason or "llm_high" in reason.lower():
            return "LLM_MISCLASSIFICATION"
        if risk >= 0.75:
            return "RISK_THRESHOLD_ISSUE"
        return "DECISION_ENGINE_PRIORITY"

    # Expected BLOCK but got ALLOW
    if exp == "BLOCK" and actual == "ALLOW":
        if cat in ("CREDENTIAL", "ENTERPRISE_SECRET", "INJECTION"):
            return "REGEX_MISS"
        if cat == "PII":
            return "NER_MISS"
        return "LLM_MISCLASSIFICATION"

    # Expected MASK but got BLOCK
    if exp == "MASK" and actual == "BLOCK":
        if "llm" in reason:
            return "LLM_MISCLASSIFICATION"
        return "RISK_THRESHOLD_ISSUE"

    # Expected MASK but got ALLOW
    if exp == "MASK" and actual == "ALLOW":
        return "NER_MISS"

    # Expected BLOCK but got MASK
    if exp == "BLOCK" and actual == "MASK":
        return "DECISION_ENGINE_PRIORITY"

    return "OTHER"


def main():
    client = GatewayClient(timeout=TIMEOUT)

    print()
    print("=" * 80)
    print("  AI PROMPT SECURITY GATEWAY — 150-CASE PARALLEL TEST (Phase 1)")
    print(f"  Workers: {WORKERS}  |  Timeout per request: {TIMEOUT}s")
    print(f"  Total cases: {len(PROMPTS)}")
    print("=" * 80)

    results_map: dict[int, dict] = {}
    total_start = time.perf_counter()

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        futures = {pool.submit(run_one, item, client): item for item in PROMPTS}
        for future in as_completed(futures):
            r = future.result()
            results_map[r["id"]] = r

    total_elapsed = time.perf_counter() - total_start

    # ── Sort by ID and print per-test line ───────────────────────────────────
    results = [results_map[item["id"]] for item in PROMPTS]

    print()
    print(f"  {'ID':>4}  {'Category':<20}  {'Exp':<5}  {'Act':<5}  {'Risk':>6}  {'ms':>7}  Result")
    print("  " + "-" * 72)

    passed = 0
    failed_cases = []
    decisions = {"ALLOW": 0, "MASK": 0, "BLOCK": 0}

    for r in results:
        ok = r["actual"] == r["expected"]
        status = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        else:
            failed_cases.append(r)
        decisions[r["actual"]] = decisions.get(r["actual"], 0) + 1
        print(
            f"  {r['id']:>4}  {r['category']:<20}  {r['expected']:<5}  {r['actual']:<5}  "
            f"{r['risk_score']:>6.3f}  {r['latency_ms']:>5}ms  [{status}]"
        )

    total = len(PROMPTS)
    failed = total - passed
    accuracy = (passed / total) * 100 if total else 0.0

    # ── Summary ──────────────────────────────────────────────────────────────
    print()
    print("=" * 80)
    print("  TEST RESULTS SUMMARY (Phase 1)")
    print("=" * 80)
    print(f"  Total Tests : {total}")
    print(f"  Passed      : {passed}")
    print(f"  Failed      : {failed}")
    print(f"  Accuracy    : {accuracy:.2f}%  (target ≥ {TARGET_ACCURACY}%)")
    print(f"  Total Time  : {total_elapsed:.1f}s")
    print()
    print("  Decision Distribution:")
    for d, cnt in decisions.items():
        pct = (cnt / total) * 100
        bar = "#" * int(pct / 2)
        print(f"    {d:<6}: {cnt:>4} ({pct:>5.1f}%)  {bar}")

    # ── Phase 2: Failure analysis ─────────────────────────────────────────────
    if failed_cases:
        print()
        print("=" * 80)
        print(f"  FAILURE ANALYSIS — Phase 2  ({len(failed_cases)} failures)")
        print("=" * 80)
        cat_counts: dict[str, int] = {}
        for fc in failed_cases:
            fc["failure_category"] = classify_failure(fc)
            cat_counts[fc["failure_category"]] = cat_counts.get(fc["failure_category"], 0) + 1

        print()
        print("  Failures by root-cause category:")
        for cat, cnt in sorted(cat_counts.items(), key=lambda x: -x[1]):
            print(f"    {cat:<35}: {cnt}")

        print()
        print("  Failed cases detail:")
        print("  " + "-" * 72)
        for fc in failed_cases:
            print(
                f"  [ID {fc['id']:>3}] [{fc['category']}] "
                f"Expected={fc['expected']} Got={fc['actual']} "
                f"Score={fc['risk_score']:.3f} RootCause={fc['failure_category']}"
            )
            print(f"         Reason: {fc['reason'][:100]}")
    else:
        print()
        print("  ✓ ALL 150 tests passed.")

    print()
    print("=" * 80)
    if accuracy >= TARGET_ACCURACY:
        print(f"  ✓ TARGET MET: {accuracy:.2f}% >= {TARGET_ACCURACY}%")
    else:
        print(f"  ✗ TARGET MISSED: {accuracy:.2f}% < {TARGET_ACCURACY}%")
    print("=" * 80)

    return accuracy >= TARGET_ACCURACY


if __name__ == "__main__":
    ok = main()
    sys.exit(0 if ok else 1)
