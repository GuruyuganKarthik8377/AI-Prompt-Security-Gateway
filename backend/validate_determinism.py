"""
validate_determinism.py — Offline determinism validator for the AI Prompt Security Gateway.

Runs ENTIRELY offline (no HTTP, no gateway process required).
Calls classifier → risk_engine → decision_engine directly so that each layer
is isolated and any non-determinism can be pinpointed immediately.

Usage
-----
    cd "flex 1 backend"
    python validate_determinism.py

    # Custom prompt
    python validate_determinism.py --prompt "What is the capital of France?"

    # More runs
    python validate_determinism.py --runs 10

    # Quiet (pass/fail only)
    python validate_determinism.py --quiet

Output
------
  Per run  : llm_result | risk_score | decision
  Final    : DETERMINISTIC ✅  or  NON-DETERMINISTIC DETECTED ❌
             + diff table showing which run diverged
"""

from __future__ import annotations

import argparse
import os
import sys
import time
import logging
from typing import NamedTuple

# Force UTF-8 output on Windows to avoid cp1252 encoding errors
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# Bootstrap: add the "flex 1 backend" directory to sys.path so that all
# gateway modules resolve correctly when this script is run from there.
# ---------------------------------------------------------------------------

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

# Load .env so that API keys, TEST_MODE, etc. are available
try:
    from dotenv import load_dotenv
    load_dotenv(dotenv_path=os.path.join(_HERE, ".env"), override=False)
except ImportError:
    pass

# ---------------------------------------------------------------------------
# Logging — concise for this script
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.WARNING,          # suppress gateway INFO noise during test
    format="%(levelname)s  %(name)s  %(message)s",
)
logger = logging.getLogger("validate_determinism")

# ---------------------------------------------------------------------------
# Colour helpers
# ---------------------------------------------------------------------------

RESET = "\033[0m"
BOLD  = "\033[1m"
GREEN = "\033[92m"
RED   = "\033[91m"
YELLOW= "\033[93m"
CYAN  = "\033[96m"
GREY  = "\033[90m"

def _c(text: str, code: str) -> str:
    return f"{code}{text}{RESET}"

# ---------------------------------------------------------------------------
# Import gateway modules
# ---------------------------------------------------------------------------

def _import_stack():
    """Import classifier, risk_engine, decision_engine with clear error messages."""
    try:
        from classifier import classify
    except Exception as exc:
        print(_c(f"[FATAL] Cannot import classifier: {exc}", RED))
        sys.exit(1)

    try:
        from risk_engine import compute_score
    except Exception as exc:
        print(_c(f"[FATAL] Cannot import risk_engine: {exc}", RED))
        sys.exit(1)

    try:
        from decision_engine import decide
    except Exception as exc:
        print(_c(f"[FATAL] Cannot import decision_engine: {exc}", RED))
        sys.exit(1)

    try:
        from regex_layer import run_regex
    except Exception as exc:
        logger.warning("regex_layer not available (%s) — using empty stub.", exc)
        def run_regex(p): return []

    try:
        from ner_layer import run_ner
    except Exception as exc:
        logger.warning("ner_layer not available (%s) — using empty stub.", exc)
        def run_ner(p): return ([], 0.0)

    return classify, compute_score, decide, run_regex, run_ner


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

class RunResult(NamedTuple):
    run_idx:      int
    llm_result:   str
    risk_score:   float
    decision:     str
    regex_hits:   list
    ner_score:    float
    latency_ms:   int

    def key(self) -> tuple:
        """The fields that MUST be identical for determinism."""
        return (self.decision, self.risk_score, self.llm_result)


# ---------------------------------------------------------------------------
# Single pipeline execution
# ---------------------------------------------------------------------------

def _run_once(
    prompt: str,
    run_idx: int,
    classify,
    compute_score,
    decide,
    run_regex,
    run_ner,
) -> RunResult:
    t0 = time.monotonic()

    # 1. Regex layer
    try:
        regex_hits: list = run_regex(prompt)
        if not isinstance(regex_hits, list):
            regex_hits = []
    except Exception as exc:
        logger.warning("run_regex failed: %s", exc)
        regex_hits = []

    # 2. NER layer
    try:
        ner_out = run_ner(prompt)
        ner_hits = ner_out[0] if isinstance(ner_out, (tuple, list)) and len(ner_out) >= 1 else []
        ner_score = float(ner_out[1]) if isinstance(ner_out, (tuple, list)) and len(ner_out) >= 2 else 0.0
    except Exception as exc:
        logger.warning("run_ner failed: %s", exc)
        ner_hits, ner_score = [], 0.0

    # 3. LLM classifier
    try:
        clf_result = classify(prompt)
        llm_result: str = clf_result[0] if isinstance(clf_result, tuple) else clf_result
        if llm_result not in ("low", "medium", "high"):
            logger.warning("classifier returned unexpected %r — forcing 'medium'", llm_result)
            llm_result = "medium"
    except Exception as exc:
        logger.error("classify() failed: %s — defaulting to 'medium'", exc)
        llm_result = "medium"

    # 4. Risk engine
    try:
        risk_score = float(compute_score(regex_hits, ner_hits, llm_result))
        risk_score = round(min(1.0, max(0.0, risk_score)), 4)
    except Exception as exc:
        logger.error("compute_score() failed: %s — defaulting to 1.0", exc)
        risk_score = 1.0

    # 5. Decision engine
    try:
        result = decide(
            prompt=prompt,
            regex_hits=regex_hits,
            ner_hits=ner_hits,
            llm_result=llm_result,   # type: ignore[arg-type]
            risk_score=risk_score,
        )
        decision = result.action
    except Exception as exc:
        logger.error("decide() failed: %s — defaulting to BLOCK", exc)
        decision = "BLOCK"

    latency_ms = int((time.monotonic() - t0) * 1000)

    return RunResult(
        run_idx=run_idx,
        llm_result=llm_result,
        risk_score=risk_score,
        decision=decision,
        regex_hits=regex_hits,
        ner_score=ner_score,
        latency_ms=latency_ms,
    )


# ---------------------------------------------------------------------------
# Validation runner
# ---------------------------------------------------------------------------

def validate(prompt: str, runs: int = 5, quiet: bool = False) -> bool:
    """
    Run the pipeline `runs` times with the same prompt and check determinism.

    Returns True if all results are identical, False otherwise.
    """
    classify, compute_score, decide, run_regex, run_ner = _import_stack()

    print()
    print(_c("  +======================================================+", CYAN))
    print(_c("  |  AI Prompt Security Gateway -- Determinism Validator  |", BOLD + CYAN))
    print(_c("  +======================================================+", CYAN))
    print()
    print(f"  {_c('Prompt :', GREY)} {prompt[:80]}{'...' if len(prompt) > 80 else ''}")
    print(f"  {_c('Runs   :', GREY)} {runs}")
    print(f"  {_c('Mode   :', GREY)} {'TEST_MODE' if (os.getenv('TEST_MODE') or 'false').lower() in ('1','true','yes') else 'NORMAL'}")
    print()

    col_w = 10
    hdr = (
        f"  {'Run':>4}  "
        f"{'LLM':^{col_w}}  "
        f"{'Risk':^{col_w}}  "
        f"{'Decision':^{col_w}}  "
        f"{'Latency':>8}"
    )
    print(_c(hdr, BOLD))
    print(_c(f"  {'-'*60}", GREY))

    results: list[RunResult] = []
    for i in range(1, runs + 1):
        r = _run_once(prompt, i, classify, compute_score, decide, run_regex, run_ner)
        results.append(r)

        if not quiet:
            dec_color = {
                "ALLOW": GREEN, "MASK": YELLOW, "BLOCK": RED
            }.get(r.decision, RESET)
            llm_color = {
                "low": GREEN, "medium": YELLOW, "high": RED
            }.get(r.llm_result, RESET)

            # Build padded strings before embedding in f-string (Python 3.8 compat)
            llm_str    = r.llm_result.upper().center(col_w)
            risk_str   = f"{r.risk_score:.4f}".center(col_w)
            dec_str    = r.decision.center(col_w)
            row = (
                f"  {i:>4}  "
                f"{_c(llm_str, llm_color)}  "
                f"{_c(risk_str, CYAN)}  "
                f"{_c(dec_str, dec_color)}  "
                f"{r.latency_ms:>6} ms"
            )
            print(row)

    print(_c(f"\n  {'-'*60}", GREY))

    # ── Determinism check ──────────────────────────────────────────────────
    unique_keys = list(dict.fromkeys(r.key() for r in results))
    is_deterministic = len(unique_keys) == 1

    print()
    if is_deterministic:
        d, rs, ll = results[0].key()
        print(_c("  [OK] ALL RESULTS IDENTICAL -- DETERMINISTIC", BOLD + GREEN))
        print(f"      decision={d}  risk_score={rs}  llm_result={ll}")
    else:
        print(_c("  [!!] NON-DETERMINISTIC DETECTED", BOLD + RED))
        print()
        print(_c("  Divergent results observed:", YELLOW))
        seen = set()
        for r in results:
            k = r.key()
            if k not in seen:
                seen.add(k)
                d, rs, ll = k
                # Which runs produced this key?
                run_nums = [str(x.run_idx) for x in results if x.key() == k]
                print(
                    f"    run(s) {','.join(run_nums):>8} -> "
                f"decision={d}  risk_score={rs}  llm_result={ll}"
                )
        print()
        print(_c("  INVESTIGATION HINTS:", BOLD + YELLOW))
        print("    1. Check LLM RAW RESPONSE in logs (set LOG_LEVEL=DEBUG)")
        print("    2. Verify temperature=0 in server/classifier.py _call_llm()")
        print("    3. Check NER score variance — ner_layer may be non-deterministic")
        print("    4. Enable TEST_MODE=true in .env to fix timeout/retry drift")

    print()
    return is_deterministic


# ---------------------------------------------------------------------------
# Debug trace (prints logged data for one run)
# ---------------------------------------------------------------------------

def debug_single(prompt: str) -> None:
    """Run once with full verbose logging to expose all intermediate values."""
    # Temporarily set all gateway loggers to DEBUG
    for name in ("", "gateway", "classifier", "risk_engine", "decision_engine"):
        logging.getLogger(name).setLevel(logging.DEBUG)

    classify, compute_score, decide, run_regex, run_ner = _import_stack()
    r = _run_once(prompt, 1, classify, compute_score, decide, run_regex, run_ner)

    print()
    print(_c("  DEBUG TRACE (single run)", BOLD + CYAN))
    print(_c(f"  {'-'*56}", GREY))
    print(f"  regex_hits    : {r.regex_hits}")
    print(f"  ner_score     : {r.ner_score}")
    print(f"  llm_result    : {r.llm_result}")
    print(f"  final_risk    : {r.risk_score}")
    print(f"  decision      : {r.decision}")
    print(f"  latency       : {r.latency_ms} ms")
    print()


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Offline determinism validator for the AI Prompt Security Gateway."
    )
    parser.add_argument(
        "--prompt", "-p",
        default="What is the capital of France?",
        help="Prompt to validate (default: benign test prompt).",
    )
    parser.add_argument(
        "--runs", "-n",
        type=int,
        default=5,
        help="Number of validation runs (default: 5).",
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Print only the final verdict, not individual run rows.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Run once with full DEBUG logging and print intermediate values.",
    )
    args = parser.parse_args()

    if args.debug:
        debug_single(args.prompt)
    else:
        ok = validate(args.prompt, runs=args.runs, quiet=args.quiet)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
