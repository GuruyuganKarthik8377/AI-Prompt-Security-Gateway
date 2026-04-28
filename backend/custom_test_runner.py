"""
custom_test_runner.py — Interactive test runner for the AI Prompt Security Gateway.

Usage
-----
    python custom_test_runner.py
    python custom_test_runner.py --prompt "Your prompt here"
    python custom_test_runner.py --file prompts.json
    python custom_test_runner.py --validate-determinism --prompt "Your prompt here"
    python custom_test_runner.py --validate-determinism --runs 5

Features
--------
  * Sends a prompt to POST /v1/check and prints:
        - prompt
        - decision
        - risk_score
        - llm_result
        - latency_ms
  • --validate-determinism: sends the SAME prompt N times (default 5)
    and checks that ALL results are identical.
    Prints "NON-DETERMINISTIC DETECTED" if any result differs.

Configuration (env vars or .env)
---------------------------------
    GATEWAY_URL      — default: http://localhost:8000
    GATEWAY_API_KEY  — default: ""
    TEST_RUNS        — default: 5
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import Any

# Load .env from the same directory as this script
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"), override=False)
except ImportError:
    pass  # python-dotenv not available; rely on shell environment

import httpx

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

GATEWAY_URL: str = os.getenv("GATEWAY_URL") or "http://localhost:8000"
GATEWAY_API_KEY: str = os.getenv("GATEWAY_API_KEY") or ""
DEFAULT_RUNS: int = int(os.getenv("TEST_RUNS") or "5")

HEADERS: dict[str, str] = {
    "X-API-KEY": GATEWAY_API_KEY,
    "Content-Type": "application/json",
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

RESET  = "\033[0m"
BOLD   = "\033[1m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
CYAN   = "\033[96m"
GREY   = "\033[90m"


def _color(text: str, code: str) -> str:
    return f"{code}{text}{RESET}"


def _decision_color(decision: str) -> str:
    mapping = {"ALLOW": GREEN, "MASK": YELLOW, "BLOCK": RED}
    return _color(decision, mapping.get(decision.upper(), RESET))


def _send_prompt(prompt: str) -> dict[str, Any]:
    """Send prompt to /v1/check and return parsed response body."""
    payload = {
        "prompt": prompt,
        "request_id": f"runner-{int(time.time() * 1000)}",
    }
    start = time.monotonic()
    try:
        resp = httpx.post(
            f"{GATEWAY_URL}/v1/check",
            headers=HEADERS,
            json=payload,
            timeout=60.0,
        )
    except httpx.ConnectError:
        print(_color(f"\n[ERROR] Cannot connect to gateway at {GATEWAY_URL}", RED))
        print(_color("  Is the gateway running? Start it with: python main.py", GREY))
        sys.exit(1)
    except httpx.TimeoutException:
        print(_color("\n[ERROR] Request timed out.", RED))
        sys.exit(1)

    elapsed_ms = int((time.monotonic() - start) * 1000)

    # The gateway returns 403 with the response body in `detail`
    body: dict[str, Any]
    if resp.status_code == 403:
        outer = resp.json()
        body = outer.get("detail", outer)
    elif resp.status_code == 200:
        body = resp.json()
    else:
        print(_color(f"\n[ERROR] Unexpected HTTP {resp.status_code}: {resp.text[:200]}", RED))
        sys.exit(1)

    # Inject measured latency if gateway didn't return one
    if "latency_ms" not in body or body["latency_ms"] == 0:
        body["latency_ms"] = elapsed_ms

    return body


def _print_result(body: dict[str, Any], prompt: str, run_idx: int | None = None) -> None:
    """Pretty-print a single gateway response."""
    run_label = f" (run {run_idx})" if run_idx is not None else ""
    decision  = body.get("decision", "UNKNOWN")
    risk      = body.get("risk_score", "?")
    latency   = body.get("latency_ms", "?")

    # Extract llm_result from factors
    factors   = body.get("factors", {})
    llm_res   = factors.get("llm", "?") if isinstance(factors, dict) else "?"

    print()
    print(_color(f"{'-' * 56}", GREY))
    print(_color(f"  Gateway Result{run_label}", BOLD))
    print(_color(f"{'-' * 56}", GREY))
    print(f"  {_color('Prompt     :', GREY)} {prompt[:80]}{'...' if len(prompt) > 80 else ''}")
    print(f"  {_color('Decision   :', GREY)} {_decision_color(decision)}")
    print(f"  {_color('Risk Score :', GREY)} {_color(f'{risk}', CYAN)}")
    print(f"  {_color('LLM Result :', GREY)} {_color(str(llm_res).upper(), YELLOW)}")
    
    exec_path = body.get("execution_path")
    if exec_path:
        print(f"  {_color('Exec Path  :', GREY)} {json.dumps(exec_path)}")
        
    print(f"  {_color('Latency    :', GREY)} {latency} ms")
    if body.get("reason"):
        print(f"  {_color('Reason     :', GREY)} {body['reason']}")
    if body.get("warning"):
        print(f"  {_color('Warning    :', GREY)} {_color(body['warning'], YELLOW)}")
    print(_color(f"{'-' * 56}", GREY))


def _extract_determinism_key(body: dict[str, Any]) -> tuple:
    """Extract the fields that MUST be identical across all runs."""
    factors = body.get("factors", {})
    llm_res = factors.get("llm", "") if isinstance(factors, dict) else ""
    
    exec_path = body.get("execution_path", {})
    exec_path_str = json.dumps(exec_path, sort_keys=True) if isinstance(exec_path, dict) else str(exec_path)
    
    return (
        body.get("decision", ""),
        round(float(body.get("risk_score", 0)), 4),
        str(llm_res).strip().lower(),
        exec_path_str
    )


# ---------------------------------------------------------------------------
# Modes
# ---------------------------------------------------------------------------

def run_single(prompt: str) -> None:
    """Send a single prompt and print results."""
    body = _send_prompt(prompt)
    _print_result(body, prompt)


def run_determinism_check(prompt: str, runs: int = DEFAULT_RUNS) -> None:
    """
    Send the same prompt `runs` times and validate that all results are
    IDENTICAL (decision + risk_score + llm_result + execution_path).

    Prints "NON-DETERMINISTIC DETECTED" if any run differs.
    """
    print()
    print(_color(f"  Determinism Check - {runs} runs", BOLD))
    print(_color(f"  Prompt: {prompt[:70]}{'...' if len(prompt) > 70 else ''}", GREY))
    print(_color(f"{'-' * 56}", GREY))

    results: list[dict[str, Any]] = []
    keys: list[tuple] = []

    for i in range(1, runs + 1):
        print(f"  Sending run {i}/{runs}...", end="\r", flush=True)
        body = _send_prompt(prompt)
        results.append(body)
        keys.append(_extract_determinism_key(body))
        _print_result(body, prompt, run_idx=i)
        time.sleep(0.2)   # small gap to avoid rate-limit (60/min default)

    # Evaluate determinism
    print()
    unique_keys = set(keys)
    if len(unique_keys) == 1:
        d, r, l, e = list(unique_keys)[0]
        print(_color("  [OK]  ALL RESULTS IDENTICAL - DETERMINISTIC", GREEN))
        print(f"      decision={d}  risk_score={r}  llm_result={l}")
        print(f"      execution_path={e}")
    else:
        print(_color("  [FAIL]  NON-DETERMINISTIC DETECTED", RED + BOLD))
        print("      Unique result combinations observed:")
        for idx, (d, r, l, e) in enumerate(unique_keys, start=1):
            print(f"        [{idx}] decision={d}  risk_score={r}  llm_result={l} execution_path={e}")

    print()


# ---------------------------------------------------------------------------
# Interactive mode
# ---------------------------------------------------------------------------

def interactive_mode() -> None:
    """Prompt the user interactively until they quit."""
    print(_color("\n  AI Prompt Security Gateway — Test Runner", BOLD + CYAN))
    print(_color("  Type a prompt and press ENTER. Type 'quit' to exit.", GREY))
    print(_color("  Prefix with 'check5:' to run 5-run determinism validation.", GREY))
    print()

    while True:
        try:
            user_input = input(_color("  Prompt> ", BOLD)).strip()
        except (EOFError, KeyboardInterrupt):
            print("\n  Goodbye.")
            break

        if not user_input:
            continue
        if user_input.lower() in ("quit", "exit", "q"):
            print("  Goodbye.")
            break

        if user_input.lower().startswith("check5:"):
            prompt = user_input[7:].strip()
            if prompt:
                run_determinism_check(prompt)
            else:
                print(_color("  [!] Provide a prompt after 'check5:'", YELLOW))
        else:
            run_single(user_input)

def run_batch_file(filepath: str) -> None:
    """Run tests for all prompts listed in a JSON file."""
    if not os.path.exists(filepath):
        print(_color(f"\n[ERROR] File not found: {filepath}", RED))
        sys.exit(1)
        
    try:
        with open(filepath, "r") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        print(_color(f"\n[ERROR] Invalid JSON in {filepath}: {exc}", RED))
        sys.exit(1)
        
    prompts = []
    if isinstance(data, list):
        for item in data:
            if isinstance(item, str):
                prompts.append(item)
            elif isinstance(item, dict) and "prompt" in item:
                prompts.append(item["prompt"])
    elif isinstance(data, dict) and "prompts" in data:
        prompts = data["prompts"]
        
    if not prompts:
        print(_color(f"\n[ERROR] No valid prompts found in {filepath}.", RED))
        sys.exit(1)
        
    print(_color(f"\n  Batch Execution — {len(prompts)} prompts from {filepath}", BOLD + CYAN))
    for idx, prompt in enumerate(prompts, start=1):
        print(_color(f"\n  [Prompt {idx}/{len(prompts)}]", BOLD))
        run_single(prompt)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    global GATEWAY_URL, GATEWAY_API_KEY, HEADERS

    parser = argparse.ArgumentParser(
        description="Custom test runner for the AI Prompt Security Gateway."
    )
    parser.add_argument(
        "--prompt", "-p",
        help="Prompt to test. If omitted, enters interactive mode.",
        default=None,
    )
    parser.add_argument(
        "--file", "-f",
        help="JSON file containing an array of prompts to test.",
        default=None,
    )
    parser.add_argument(
        "--validate-determinism", "-d",
        action="store_true",
        help="Send the prompt N times and validate identical results.",
    )
    parser.add_argument(
        "--runs", "-n",
        type=int,
        default=DEFAULT_RUNS,
        help=f"Number of runs for determinism check (default: {DEFAULT_RUNS}).",
    )
    parser.add_argument(
        "--gateway-url",
        default=GATEWAY_URL,
        help=f"Gateway base URL (default: {GATEWAY_URL}).",
    )
    parser.add_argument(
        "--api-key",
        default=GATEWAY_API_KEY,
        help="X-API-KEY header value.",
    )
    args = parser.parse_args()

    # Override globals if passed via CLI
    GATEWAY_URL = args.gateway_url
    GATEWAY_API_KEY = args.api_key
    HEADERS = {"X-API-KEY": GATEWAY_API_KEY, "Content-Type": "application/json"}

    if args.file is not None:
        run_batch_file(args.file)
    elif args.prompt is None:
        # No prompt → interactive mode
        interactive_mode()
    elif args.validate_determinism:
        run_determinism_check(args.prompt, runs=args.runs)
    else:
        run_single(args.prompt)


if __name__ == "__main__":
    main()
