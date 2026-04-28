"""
gateway_client.py
-----------------
HTTP client for the AI Prompt Security Gateway.

Routes user prompts through POST http://127.0.0.1:8000/v1/check
instead of calling detection layers directly.

Fail-safe guarantee
-------------------
This module NEVER raises. Every error path (connection failure, timeout,
bad HTTP status, malformed JSON) returns a synthetic BLOCK GatewayResponse.
The calling system will never crash due to gateway unavailability.

Usage
-----
    from gateway_client import GatewayClient

    client = GatewayClient()
    response = client.check_prompt("My Aadhaar is 1234 5678 9012")

    if response.decision == "BLOCK":
        print("Blocked:", response.reason)
    elif response.decision == "MASK":
        safe_prompt = response.output   # redacted version
    else:  # ALLOW
        safe_prompt = response.output   # original, passed through
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional
import os
import httpx

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

GATEWAY_URL: str = "ENTER YOUR GATEWAY URL"
TIMEOUT_SECONDS: float = 10.0


# ---------------------------------------------------------------------------
# Response dataclass
# ---------------------------------------------------------------------------

@dataclass
class GatewayResponse:
    """
    Parsed, typed response from the Security Gateway.

    Attributes
    ----------
    decision   : "ALLOW" | "MASK" | "BLOCK"
    output     : Final prompt text.
                   ALLOW → original prompt passed through.
                   MASK  → redacted version of the prompt.
                   BLOCK → None (prompt rejected).
    reason     : Human-readable explanation from the gateway.
    risk_score : Composite risk score in [0.0, 1.0].
    request_id : Correlation ID echoed from the gateway.
    error      : Short error code when blocked or on failure (may be None).
    """
    decision:   str            # "ALLOW" | "MASK" | "BLOCK"
    output:     Optional[str]  # processed prompt; None for BLOCK
    reason:     str
    risk_score: float
    request_id: str
    error:      Optional[str] = None


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _synthetic_block(request_id: str, reason: str, error: str) -> GatewayResponse:
    """Return a safe BLOCK when the gateway is unreachable or returns garbage."""
    return GatewayResponse(
        decision="BLOCK",
        output=None,
        reason=reason,
        risk_score=1.0,
        request_id=request_id,
        error=error,
    )


def _parse_403(body: dict, fallback_id: str) -> GatewayResponse:
    """Parse a 403 BLOCK response body into a GatewayResponse."""
    detail = body.get("detail", {})
    if isinstance(detail, dict):
        return GatewayResponse(
            decision="BLOCK",
            output=None,
            reason=detail.get("reason") or "Blocked by gateway policy.",
            risk_score=float(detail.get("risk_score", 1.0)),
            request_id=detail.get("request_id") or fallback_id,
            error=detail.get("error") or "PROMPT_BLOCKED",
        )
    return _synthetic_block(fallback_id, "Blocked by gateway (403).", "PROMPT_BLOCKED")


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

import time
import json

class GatewayClient:
    """
    Thin synchronous HTTP client for POST /v1/check on the Security Gateway.

    Parameters
    ----------
    gateway_url : URL of the /v1/check endpoint (default: http://127.0.0.1:8000/v1/check)
    timeout     : Request timeout in seconds (default: 10.0)
    api_key     : Pre-shared key for gateway authentication
    """

    def __init__(
        self,
        gateway_url: str = GATEWAY_URL,
        timeout: float = TIMEOUT_SECONDS,
        api_key: str = None,
    ) -> None:
        self._url = gateway_url
        self._timeout = timeout
        self._api_key = api_key or os.getenv("GATEWAY_API_KEY")
        if not self._api_key:
            logger.warning("GatewayClient: GATEWAY_API_KEY is missing from environment. Authentication will likely fail.")

    def check_prompt(
        self,
        prompt: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> GatewayResponse:
        """
        Send *prompt* to the Security Gateway and return a :class:`GatewayResponse`.
        Includes Phase 3 retry logic and Phase 4 observability.
        """
        retries_used = 0
        request_id = str(uuid.uuid4())
        payload: Dict[str, Any] = {
            "request_id": request_id,
            "prompt": prompt,
            "metadata": metadata or {},
        }
        
        headers = {
            "X-API-KEY": self._api_key
        }

        # Setup observability markers
        start_time = time.perf_counter()
        final_decision = "BLOCK"
        final_error = None

        # Setup Retry strategy (Phase 3)
        max_attempts = 3
        backoffs = [0, 0.200, 0.500]

        for attempt in range(max_attempts):
            retries_used = attempt
            if attempt > 0:
                time.sleep(backoffs[attempt])
                
            try:
                with httpx.Client(timeout=self._timeout, headers=headers) as client:
                    resp = client.post(self._url, json=payload)

                # ── BLOCK (HTTP 403) ────────────────────────────────────────────
                if resp.status_code == 403:
                    try:
                        result = _parse_403(resp.json(), request_id)
                    except Exception:
                        result = _synthetic_block(request_id, "Gateway blocked prompt (403).", "PROMPT_BLOCKED")
                    self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
                    return result

                # ── Rate limited (HTTP 429) ─────────────────────────────────────
                if resp.status_code == 429:
                    logger.warning("Gateway rate-limited request %s (429).", request_id)
                    result = _synthetic_block(request_id, "Gateway rate limit exceeded. Retry later.", "RATE_LIMIT_EXCEEDED")
                    self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
                    return result

                # ── Validation error (HTTP 422) ─────────────────────────────────
                if resp.status_code == 422:
                    logger.error("Gateway rejected request %s with 422: %s", request_id, resp.text[:200])
                    result = _synthetic_block(request_id, "Request validation error (422).", "VALIDATION_ERROR")
                    self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
                    return result

                # ── Authentication error (HTTP 401) ─────────────────────────────────
                if resp.status_code == 401:
                    logger.error("Gateway rejected request %s with 401 (Unauthorized).", request_id)
                    result = _synthetic_block(request_id, "Gateway Authentication Failed.", "UNAUTHORIZED")
                    self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
                    return result

                # ── Other HTTP errors ───────────────────────────────────────────
                if not (200 <= resp.status_code < 300):
                    logger.error("Gateway returned unexpected HTTP %d for request %s.", resp.status_code, request_id)
                    result = _synthetic_block(request_id, f"Gateway returned HTTP {resp.status_code}.", f"HTTP_{resp.status_code}")
                    self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
                    return result

                # ── Success (HTTP 200) ──────────────────────────────────────────
                try:
                    data = resp.json()
                except Exception as exc:
                    logger.error("Gateway response is not valid JSON for request %s: %s", request_id, exc)
                    result = _synthetic_block(request_id, "Invalid JSON from gateway.", "PARSE_ERROR")
                    self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
                    return result

                decision = data.get("decision", "BLOCK")
                if decision not in ("ALLOW", "MASK", "BLOCK"):
                    logger.warning("Unknown decision %r from gateway for request %s — defaulting to BLOCK.", decision, request_id)
                    decision = "BLOCK"

                result = GatewayResponse(
                    decision=decision,
                    output=data.get("output"),
                    reason=data.get("reason") or "No reason provided.",
                    risk_score=float(data.get("risk_score", 0.0)),
                    request_id=data.get("request_id") or request_id,
                    error=data.get("error"),
                )
                self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
                return result

            # ── Network / connection errors (Retryable paths) ─────────────────────────────────────
            except httpx.ConnectError as exc:
                final_error = f"CONNECT_ERROR: {exc}"
                logger.warning("ConnectError on attempt %d for request %s: %s", attempt + 1, request_id, exc)
                continue

            except httpx.TimeoutException as exc:
                final_error = f"TIMEOUT: {exc}"
                logger.warning("Timeout on attempt %d for request %s: %s", attempt + 1, request_id, exc)
                continue
                
            except Exception as exc:
                logger.error("Unexpected error in GatewayClient for request %s: %s", request_id, exc, exc_info=True)
                result = _synthetic_block(request_id, f"Unexpected client error: {exc}", "UNKNOWN_ERROR")
                self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
                return result
                
        # Exhausted retries
        retries_used = max_attempts - 1
        result = _synthetic_block(request_id, "Gateway unreachable after 3 attempts.", final_error or "NETWORK_FAILURE")
        self._log_observability(request_id, prompt, result.decision, start_time, result.error, retries_used)
        return result

    def _log_observability(
        self,
        request_id: str,
        prompt: str,
        decision: str,
        start_time: float,
        error: Optional[str],
        retries_used: int = 0,
    ) -> None:
        """Phase 4 — Client-Side Structured Observability Logging.

        Truncates prompt to 200 chars. For BLOCK decisions, further suppresses
        the prompt to only the first 50 chars to avoid logging sensitive content.
        """
        latency_ms = int((time.perf_counter() - start_time) * 1000)

        if decision == "BLOCK":
            # Sensitive: do NOT log full prompt
            trimmed_prompt = prompt[:50] + ("..." if len(prompt) > 50 else "") + " [REDACTED]"
        else:
            trimmed_prompt = prompt[:200] + ("..." if len(prompt) > 200 else "")

        log_entry: dict = {
            "event": "gateway_client_invocation",
            "request_id": request_id,
            "prompt": trimmed_prompt,
            "decision": decision,
            "latency_ms": latency_ms,
            "retries_used": retries_used,
        }
        if error:
            log_entry["error"] = error

        logger.info(json.dumps(log_entry))
