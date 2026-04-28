"""
audit.py — Structured audit logging for the AI Prompt Security Gateway.

Every prompt decision is recorded as a JSON line so that it can be
ingested by a log-aggregation system (Elastic, Splunk, Loki, etc.)
without any post-processing.

Usage
-----
    from audit import get_logger, log, Timer

    # High-level helper (matches spec signature)
    log(
        request_id="abc-123",
        decision="BLOCK",
        risk_score=0.9,
        latency_ms=142.5,
        regex_hits=["aadhaar"],
        ner_hits=["aadhaar"],
        llm_risk="low",
        reason="Hard-block entity: aadhaar",
    )

    # Or use the AuditLogger object directly
    logger = get_logger()
    logger.log_decision(
        request_id="abc-123",
        prompt="...",
        decision="BLOCK",
        risk_score=0.9,
        latency_ms=142.5,
        reason="Hard-block entity: aadhaar",
        factors={...},
    )

    # Timer usage
    with Timer() as t:
        do_work()
    print(t.elapsed_ms)
"""

from __future__ import annotations

import json
import logging
import sys
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import config


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _build_stdlib_logger(name: str) -> logging.Logger:
    """Return a standard-library logger with a JSONL-friendly formatter."""
    logger = logging.getLogger(name)

    if logger.handlers:
        # Already configured — avoid duplicate handlers on reload.
        return logger

    level = getattr(logging, config.LOG_LEVEL, logging.INFO)
    logger.setLevel(level)
    # Prevent propagation so that our handlers control the output exclusively.
    logger.propagate = False

    # Write structured JSONL to stderr.
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setLevel(level)
    stderr_handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(stderr_handler)

    # Optionally write structured JSONL to a file.
    if config.AUDIT_LOG_FILE:
        file_handler = logging.FileHandler(config.AUDIT_LOG_FILE, encoding="utf-8")
        file_handler.setLevel(logging.INFO)
        # File handler writes bare JSON lines — no timestamp prefix (already in record).
        file_handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(file_handler)

    return logger


# ---------------------------------------------------------------------------
# Public AuditLogger class
# ---------------------------------------------------------------------------


class AuditLogger:
    """
    Writes one structured JSON line per prompt decision.

    All fields are always present so that downstream consumers can rely on
    a stable schema without handling missing keys.
    """

    # Sentinel used for optional string fields that were not provided.
    _NONE_STR = ""

    def __init__(self, name: str = "gateway.audit") -> None:
        self._logger = _build_stdlib_logger(name)

    # ------------------------------------------------------------------
    # Primary entry point
    # ------------------------------------------------------------------

    def log_decision(
        self,
        *,
        request_id: str,
        prompt: str,
        decision: str,
        risk_score: float,
        latency_ms: float,
        reason: str,
        factors: Optional[Dict[str, Any]] = None,
        downstream_status: Optional[int] = None,
        error: Optional[str] = None,
        decision_source: str = "safe",
        reason_code: str = "SAFE",
        pipeline_stage_times: Optional[Dict[str, int]] = None,
    ) -> None:
        """
        Record a prompt decision.

        Parameters
        ----------
        request_id:        Caller-supplied correlation ID.
        prompt:            The original (unmasked) prompt text.
        decision:          "ALLOW" | "MASK" | "BLOCK".
        risk_score:        Float in [0, 1].
        latency_ms:        End-to-end processing time in milliseconds.
        reason:            Human-readable explanation of the decision.
        factors:           Optional dict with regex / ner / llm breakdown.
        downstream_status: HTTP status code returned by the downstream system.
        error:             Exception message if the pipeline raised an error.
        decision_source:   Origin of decision ("regex", "llm", "risk_engine", "masking", "safe")
        reason_code:       Standardized reason categorization code.
        pipeline_stage_times: Dict containing regex_ms, ner_ms, llm_ms metrics.
        """
        # Sanitize prompt for logging: truncate, then escape newlines to prevent log injection
        import hashlib
        prompt_hash = hashlib.sha256(prompt.encode('utf-8')).hexdigest()
        safe_prompt = f"TRUNCATED: {prompt[:30]}... HASH: {prompt_hash}".replace("\n", "\\n").replace("\r", "")
            
        # Avoid storing raw secrets: If prompt was blocked, do not log the text
        if decision == "BLOCK":
            safe_prompt = f"[REDACTED_DUE_TO_BLOCK] HASH: {prompt_hash}"

        record: Dict[str, Any] = {
            "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            "request_id": request_id,
            "decision": decision,
            "decision_source": decision_source,
            "reason_code": reason_code,
            "risk_score": round(risk_score, 4),
            "latency_ms": round(latency_ms, 2),
            "pipeline_stage_times": pipeline_stage_times or {},
            "regex_hits": factors.get("regex", []) if factors else [],
            "ner_hits": factors.get("ner", []) if factors else [],
            "llm_risk": factors.get("llm", "low") if factors else "low",
            "reason": reason,
            "error": error,
            "prompt_preview": safe_prompt,
        }

        json_line = json.dumps(record, ensure_ascii=False)

        if decision == "BLOCK" or error:
            self._logger.warning(json_line)
        else:
            self._logger.info(json_line)

    # ------------------------------------------------------------------
    # Spec-mandated log() signature wrapper
    # ------------------------------------------------------------------

    def log(
        self,
        request_id: str,
        decision: str,
        risk_score: float,
        latency_ms: float,
        regex_hits: List[str],
        ner_hits: List[str],
        llm_risk: str,
        reason: str,
        *,
        prompt: str = "",
        downstream_status: Optional[int] = None,
        error: Optional[str] = None,
        decision_source: str = "safe",
        reason_code: str = "SAFE",
        pipeline_stage_times: Optional[Dict[str, int]] = None,
    ) -> None:
        """
        Spec-compliant log() entry point.

        Matches the signature defined in the project specification exactly:
            log(request_id, decision, risk_score, latency_ms,
                regex_hits, ner_hits, llm_risk, reason)

        Internally delegates to log_decision() for consistent formatting.
        """
        factors: Dict[str, Any] = {
            "regex": regex_hits,
            "ner": ner_hits,
            "llm": llm_risk,
        }
        self.log_decision(
            request_id=request_id,
            prompt=prompt,
            decision=decision,
            risk_score=risk_score,
            latency_ms=latency_ms,
            reason=reason,
            factors=factors,
            downstream_status=downstream_status,
            error=error,
            decision_source=decision_source,
            reason_code=reason_code,
            pipeline_stage_times=pipeline_stage_times,
        )

    # ------------------------------------------------------------------
    # Convenience wrappers
    # ------------------------------------------------------------------

    def log_error(self, *, request_id: str, error: str, context: str = "") -> None:
        """Log an unexpected pipeline error (non-decision path)."""
        record: Dict[str, Any] = {
            "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            "event": "pipeline_error",
            "request_id": request_id,
            "error": error,
            "context": context,
        }
        self._logger.error(json.dumps(record, ensure_ascii=False))

    def log_startup(self) -> None:
        """Emit a structured startup record capturing the active configuration."""
        record: Dict[str, Any] = {
            "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            "event": "startup",
            "version": config.APP_VERSION,
            "downstream_url": config.DOWNSTREAM_URL,
            "risk_block_threshold": config.RISK_BLOCK_THRESHOLD,
            "hard_block_types": sorted(config.HARD_BLOCK_ENTITY_TYPES),
            "mask_types": sorted(config.MASK_ENTITY_TYPES),
            "prompt_max_length": config.PROMPT_MAX_LENGTH,
            "llm_timeout_seconds": config.LLM_TIMEOUT_SECONDS,
        }
        self._logger.info(json.dumps(record, ensure_ascii=False))

    def log_shutdown(self) -> None:
        """Emit a structured shutdown record."""
        record: Dict[str, Any] = {
            "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            "event": "shutdown",
            "version": config.APP_VERSION,
        }
        self._logger.info(json.dumps(record, ensure_ascii=False))


# ---------------------------------------------------------------------------
# Module-level convenience function & singleton
# ---------------------------------------------------------------------------

_default_logger: Optional[AuditLogger] = None


def get_logger() -> AuditLogger:
    """Return the module-level singleton AuditLogger (lazy init)."""
    global _default_logger
    if _default_logger is None:
        _default_logger = AuditLogger()
    return _default_logger


def log(
    request_id: str,
    decision: str,
    risk_score: float,
    latency_ms: float,
    regex_hits: List[str],
    ner_hits: List[str],
    llm_risk: str,
    reason: str,
    *,
    prompt: str = "",
    downstream_status: Optional[int] = None,
    error: Optional[str] = None,
    decision_source: str = "safe",
    reason_code: str = "SAFE",
    pipeline_stage_times: Optional[Dict[str, int]] = None,
) -> None:
    """
    Module-level convenience wrapper for the spec-mandated log() signature.

    Equivalent to ``get_logger().log(...)``.
    """
    get_logger().log(
        request_id=request_id,
        decision=decision,
        risk_score=risk_score,
        latency_ms=latency_ms,
        regex_hits=regex_hits,
        ner_hits=ner_hits,
        llm_risk=llm_risk,
        reason=reason,
        prompt=prompt,
        downstream_status=downstream_status,
        error=error,
        decision_source=decision_source,
        reason_code=reason_code,
        pipeline_stage_times=pipeline_stage_times,
    )


# ---------------------------------------------------------------------------
# Timing helper
# ---------------------------------------------------------------------------


class Timer:
    """
    Simple context-manager / manual timer utility.

    Usage (context-manager):
        with Timer() as t:
            ...
        elapsed_ms: float = t.elapsed_ms

    Usage (manual):
        t = Timer().start()
        ...
        elapsed_ms = t.stop()
    """

    def __init__(self) -> None:
        self._start: float = 0.0
        self._end: float = 0.0

    def start(self) -> "Timer":
        self._start = time.perf_counter()
        self._end = 0.0  # reset on re-use
        return self

    def stop(self) -> float:
        self._end = time.perf_counter()
        return self.elapsed_ms

    @property
    def elapsed_ms(self) -> float:
        """Current elapsed time in milliseconds (live if stop() not yet called)."""
        end = self._end if self._end else time.perf_counter()
        return (end - self._start) * 1_000

    # Context-manager protocol
    def __enter__(self) -> "Timer":
        return self.start()

    def __exit__(self, *_: Any) -> None:
        self.stop()
