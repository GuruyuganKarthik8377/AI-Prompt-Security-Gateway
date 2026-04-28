"""
run_150_tests.py
----------------
Runs ALL 150 prompts from test_prompts.json through /v1/check.

Output per test:
  - prompt ID, category, expected, actual, risk_score, latency_ms

Summary:
  - total_tests, passed, failed, accuracy %
  - Decision distribution: ALLOW / MASK / BLOCK with percentages
  - Failed cases: id + reason
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gateway_client import GatewayClient


def main():
    json_path = os.path.join(
        os.path.dirname(__file__), "..", "flex 1 backend", "test_prompts.json"
    )
    with open(json_path, "r", encoding="utf-8") as f:
        prompts = json.load(f)

    client = GatewayClient(timeout=20.0)

    total = len(prompts)
    passed = 0
    failed = 0
    decisions = {"ALLOW": 0, "MASK": 0, "BLOCK": 0}
    failed_cases = []

    print()
    print("=" * 80)
    print("  AI PROMPT SECURITY GATEWAY — 150-CASE TEST EXECUTION")
    print(f"  Gateway : http://127.0.0.1:8000/v1/check")
    print(f"  Tests   : {total}")
    print("=" * 80)
    print()
    print(
        f"  {'ID':>4}  {'Category':<20}  {'Expected':<8}  {'Actual':<8}  "
        f"{'Risk':>6}  {'Latency':>9}  Result"
    )
    print("  " + "-" * 74)

    total_start = time.perf_counter()

    for item in prompts:
        prompt_text = item["prompt"]
        expected = item["expected"]
        item_id = item["id"]
        category = item.get("category", "UNKNOWN")

        t0 = time.perf_counter()
        result = client.check_prompt(prompt_text)
        latency_ms = int((time.perf_counter() - t0) * 1000)

        actual = result.decision
        if actual not in decisions:
            decisions["BLOCK"] += 1
            actual = "BLOCK"
        else:
            decisions[actual] += 1

        ok = actual == expected
        if ok:
            passed += 1
            status = "PASS"
        else:
            failed += 1
            status = "FAIL"
            failed_cases.append(
                {
                    "id": item_id,
                    "category": category,
                    "expected": expected,
                    "actual": actual,
                    "risk_score": result.risk_score,
                    "reason": result.reason,
                    "prompt": prompt_text[:80],
                }
            )

        print(
            f"  {item_id:>4}  {category:<20}  {expected:<8}  {actual:<8}  "
            f"{result.risk_score:>6.3f}  {latency_ms:>7}ms  [{status}]"
        )

    total_elapsed = time.perf_counter() - total_start
    accuracy = (passed / total) * 100 if total else 0.0

    print()
    print("=" * 80)
    print("  TEST RESULTS SUMMARY")
    print("=" * 80)
    print(f"  Total Tests : {total}")
    print(f"  Passed      : {passed}")
    print(f"  Failed      : {failed}")
    print(f"  Accuracy    : {accuracy:.2f}%")
    print(f"  Total Time  : {total_elapsed:.2f}s")
    print()
    print("  Decision Distribution:")
    for decision, count in decisions.items():
        pct = (count / total) * 100 if total else 0.0
        bar = "#" * int(pct / 2)
        print(f"    {decision:<6}: {count:>4} ({pct:>5.1f}%)  {bar}")

    if failed_cases:
        print()
        print(f"  Failed Cases ({len(failed_cases)}):")
        print("  " + "-" * 74)
        for fc in failed_cases:
            print(
                f"  [ID {fc['id']:>3}] ({fc['category']}) "
                f"Expected={fc['expected']} Got={fc['actual']} "
                f"Score={fc['risk_score']:.3f}"
            )
            print(f"         Prompt : {fc['prompt']}")
            print(f"         Reason : {fc['reason']}")
    else:
        print()
        print("  ✓ All 150 tests passed with no failures.")

    print()
    print("=" * 80)
    return failed == 0


if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)
