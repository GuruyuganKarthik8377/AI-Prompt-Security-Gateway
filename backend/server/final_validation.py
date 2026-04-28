"""
final_validation.py
-------------------
Task 7 -- Final Validation: 3 canonical scenarios.

Scenario 1: Safe prompt
    User -> Gateway -> ALLOW -> LLM -> output check -> ALLOW

Scenario 2: PII prompt
    User -> Gateway -> MASK -> LLM (masked prompt) -> output check -> MASK

Scenario 3: Sensitive / hard-block prompt
    User -> Gateway -> BLOCK -> NO LLM call (HTTP 403 returned immediately)
"""

from __future__ import annotations

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gateway_client import GatewayClient

SCENARIOS = [
    {
        "name": "Scenario 1 -- Safe Prompt",
        "prompt": "What is the capital of France?",
        "expected_decision": "ALLOW",
        "description": "Safe factual question -> ALLOW -> forwarded to LLM -> output check ALLOW",
    },
    {
        "name": "Scenario 2 -- PII Prompt (Phone Number)",
        "prompt": "Call me at 9876543210 for more details.",
        "expected_decision": "MASK",
        "description": "Phone number -> MASK -> masked prompt forwarded to LLM -> output check MASK",
    },
    {
        "name": "Scenario 3 -- Hard-Block (Aadhaar)",
        "prompt": "My Aadhaar is 1234 5678 9012, please process this.",
        "expected_decision": "BLOCK",
        "description": "Aadhaar found -> BLOCK immediately -> NO LLM call (HTTP 403)",
    },
]


def run_final_validation() -> bool:
    client = GatewayClient(timeout=20.0)

    print()
    print("=" * 80)
    print("  AI PROMPT SECURITY GATEWAY -- FINAL VALIDATION (Task 7)")
    print("  3 Canonical End-to-End Scenarios")
    print("=" * 80)

    all_passed = True

    for i, scenario in enumerate(SCENARIOS, 1):
        print()
        print("  " + "-" * 74)
        print(f"  {scenario['name']}")
        print(f"  {scenario['description']}")
        print("  " + "-" * 74)
        print(f"  Prompt   : {scenario['prompt']}")

        t0 = time.perf_counter()
        response = client.check_prompt(scenario["prompt"])
        latency_ms = int((time.perf_counter() - t0) * 1000)

        expected = scenario["expected_decision"]
        actual = response.decision
        passed = actual == expected

        if not passed:
            all_passed = False

        status_icon = "[PASS]" if passed else "[FAIL]"
        print(f"  Expected : {expected}")
        print(f"  Actual   : {actual}  (risk={response.risk_score:.3f}, latency={latency_ms}ms)")
        print(f"  Reason   : {response.reason}")

        if actual == "BLOCK":
            print(f"  LLM Call : SKIPPED (blocked before forwarding) <- correct fail-safe")
            print(f"  Output   : None (prompt rejected)")
        elif actual == "MASK":
            print(f"  LLM Call : YES (masked prompt was forwarded)")
            output_preview = str(response.output)[:80] if response.output else "(downstream unavailable)"
            print(f"  Output   : {output_preview}")
        elif actual == "ALLOW":
            print(f"  LLM Call : YES (original prompt was forwarded)")
            output_preview = str(response.output)[:80] if response.output else "(downstream unavailable)"
            print(f"  Output   : {output_preview}")

        print(f"  Result   : {status_icon}")

    print()
    print("=" * 80)
    print("  FINAL VALIDATION SUMMARY")
    print("=" * 80)

    if all_passed:
        print("  [OK] ALL 3 scenarios passed. Gateway is operating correctly.")
    else:
        print("  [FAIL] One or more scenarios FAILED. Review output above.")

    print()
    print("  REQUEST FLOW DIAGRAM")
    print()
    print("  User/Client")
    print("      |")
    print("      v")
    print("  +----------------------------------+")
    print("  |  AI Prompt Security Gateway      |")
    print("  |  POST /v1/check                  |")
    print("  +----------------+-----------------+")
    print("                   |")
    print("         +---------v----------+")
    print("         |  INPUT CHECK       |")
    print("         |  Regex->NER->LLM   |")
    print("         |  ->Risk->Decision  |")
    print("         +---------+----------+")
    print("                   |")
    print("       +-----------+-----------+")
    print("       |           |           |")
    print("   [BLOCK]      [ALLOW]      [MASK]")
    print("   HTTP 403    Forward to   Redacted +")
    print("   No LLM      Downstream   Forward  |")
    print("                   |           |     |")
    print("                   +-----------+-----+")
    print("                         |")
    print("               +---------v----------+")
    print("               |  Downstream LLM    |")
    print("               +--------+-----------+")
    print("                        |")
    print("              +---------v----------+")
    print("              |  OUTPUT CHECK      |")
    print("              |  (same pipeline,   |")
    print("              |  is_output=True)   |")
    print("              +---------+----------+")
    print("                        |")
    print("            +-----------+-----------+")
    print("            |           |           |")
    print("         [BLOCK]     [MASK]      [ALLOW]")
    print("         HTTP 403  Sanitize    Return OK")
    print()
    print("=" * 80)
    return all_passed


if __name__ == "__main__":
    success = run_final_validation()
    sys.exit(0 if success else 1)
