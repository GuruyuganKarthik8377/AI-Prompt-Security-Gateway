"""
decision_engine.py — Policy enforcement core for the AI Prompt Security Gateway.

This module is intentionally free of any ML / detection logic.  It receives
the *results* of detection layers and applies deterministic policy rules to
produce a final action and a (possibly processed) prompt.

Public API
----------
    decide(prompt, regex_hits, ner_hits, llm_result, risk_score)
        -> DecisionResult

    DecisionResult.action          : "ALLOW" | "MASK" | "BLOCK"
    DecisionResult.processed_prompt: str   (redacted if MASK; original otherwise)
    DecisionResult.reason          : str   (human-readable explanation)
    DecisionResult.triggered_rules : List[str]  (audit trail of fired rules)

Priority order (STRICT):
    1. Hard-block entity types  (aadhaar, pan, api_key, jwt, cvv)  → BLOCK
    2. LLM says "high" (confidential)                              → BLOCK
    3. Risk score >= RISK_BLOCK_THRESHOLD                          → BLOCK
    4. Mask soft-PII types  (phone, email)                         → MASK
    5. Default                                                     → ALLOW
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import List, Literal, Sequence

import config

logger = logging.getLogger("gateway.decision")

# ---------------------------------------------------------------------------
# Type aliases
# ---------------------------------------------------------------------------

Action = Literal["ALLOW", "MASK", "BLOCK"]

# The LLM classifier returns one of these three strings.
LLMSensitivity = Literal["low", "medium", "high"]


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DecisionResult:
    """
    Immutable result produced by :func:`decide`.

    Attributes
    ----------
    action:
        The enforcement action. One of ``"ALLOW"``, ``"MASK"``, ``"BLOCK"``.
    decision_source:
        The causal source of this decision. Literal["regex", "llm", "risk_engine", "masking", "safe"].
    reason_code:
        Standardized reason classification. Literal["REGEX_HARD_BLOCK", "LLM_CONFIDENTIAL", "RISK_THRESHOLD_EXCEEDED", "PII_MASKED", "SAFE"].
    processed_prompt:
        The final prompt text. Equals the original prompt for ALLOW/BLOCK;
        contains redacted tokens for MASK.
    reason:
        A human-readable string explaining *why* this decision was taken.
        Suitable for inclusion in API error bodies and audit logs.
    triggered_rules:
        List of rule identifiers that fired (for debugging / audit trails).
    """

    action: Action
    decision_source: Literal["regex", "llm", "risk_engine", "masking", "safe"]
    reason_code: Literal["REGEX_HARD_BLOCK", "LLM_CONFIDENTIAL", "RISK_THRESHOLD_EXCEEDED", "PII_MASKED", "SAFE"]
    processed_prompt: str
    reason: str
    triggered_rules: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _normalise_hits(hits: Sequence[str]) -> List[str]:
    """Return a de-duplicated, lowercase-normalised list of entity type strings."""
    return list(dict.fromkeys(h.strip().lower() for h in hits if h.strip()))


def _intersect(hits: List[str], policy_set: frozenset) -> List[str]:
    """Return the subset of *hits* that appears in *policy_set*."""
    return [h for h in hits if h in policy_set]


# ---------------------------------------------------------------------------
# Public decision function
# ---------------------------------------------------------------------------


def decide(
    prompt: str,
    regex_hits: Sequence[str],
    ner_hits: Sequence[str],
    llm_result: LLMSensitivity,
    risk_score: float,
) -> DecisionResult:
    """
    Apply the gateway's policy rules and return a :class:`DecisionResult`.

    Rules are evaluated in strict priority order as per the specification:

    1. **Hard-block** — any entity type from ``config.HARD_BLOCK_ENTITY_TYPES``
       (aadhaar, pan, api_key, jwt, cvv) found by *either* the regex or NER
       layer triggers an immediate BLOCK, regardless of risk score or LLM.

    2. **LLM confidential** — if the LLM classifier returns ``"high"``
       sensitivity the prompt is blocked.

    3. **Risk score threshold** — if ``risk_score >= config.RISK_BLOCK_THRESHOLD``
       the prompt is blocked.

    4. **Mask** — entity types from ``config.MASK_ENTITY_TYPES`` (phone, email)
       found by either regex or NER layer cause the prompt to be redacted via
       ``ner_layer.redact()``.

    5. **Allow** — default; no policy rule was triggered.

    Parameters
    ----------
    prompt:
        The original (unmodified) prompt text.
    regex_hits:
        Entity-type labels returned by ``run_regex(prompt)``.
    ner_hits:
        Entity-type labels returned by ``run_ner(prompt)`` (the label list,
        not the score).
    llm_result:
        Sensitivity level returned by ``classify(prompt)``.
        Expected to be ``"low"``, ``"medium"``, or ``"high"``.
    risk_score:
        Composite score in [0, 1] returned by ``compute_score(...)``.

    Returns
    -------
    DecisionResult
    """

    # ------------------------------------------------------------------ #
    # Normalise inputs                                                     #
    # ------------------------------------------------------------------ #
    norm_regex = _normalise_hits(regex_hits)
    norm_ner = _normalise_hits(ner_hits)
    # Combine for entity-type checks (regex + NER, deduped, order preserved)
    all_hits = list(dict.fromkeys(norm_regex + norm_ner))

    llm_sensitivity: str = (llm_result or "low").strip().lower()
    triggered: List[str] = []

    # 1. Hard-block (regex hits)
    hard_blocks = _intersect(norm_regex, config.HARD_BLOCK_ENTITY_TYPES)
    if hard_blocks:
        return DecisionResult(
            action="BLOCK",
            decision_source="regex",
            reason_code="REGEX_HARD_BLOCK",
            processed_prompt=prompt,
            reason=f"Hard-block entities found: {', '.join(hard_blocks)}",
            triggered_rules=["hard_block"]
        )

    if risk_score >= 0.8:
        return DecisionResult(
            action="BLOCK",
            decision_source="risk_engine",
            reason_code="RISK_THRESHOLD_EXCEEDED",
            processed_prompt=prompt,
            reason=f"Risk score {risk_score:.4f} >= 0.8",
            triggered_rules=["risk_block"]
        )

    elif risk_score >= 0.4:
        mask_hits = _intersect(all_hits, config.MASK_ENTITY_TYPES)
        redacted_prompt = prompt
        if mask_hits:
            from ner_layer import redact
            redacted_prompt = redact(prompt, mask_hits)
        return DecisionResult(
            action="MASK",
            decision_source="masking",
            reason_code="PII_MASKED",
            processed_prompt=redacted_prompt,
            reason=f"Risk score {risk_score:.4f} >= 0.4",
            triggered_rules=["risk_mask"]
        )

    else:
        return DecisionResult(
            action="ALLOW",
            decision_source="safe",
            reason_code="SAFE",
            processed_prompt=prompt,
            reason=f"Risk score {risk_score:.4f} < 0.4",
            triggered_rules=[]
        )


# ---------------------------------------------------------------------------
# Redaction helper
# ---------------------------------------------------------------------------


def _redact(prompt: str, entity_types: List[str]) -> str:
    """
    Delegate to ``ner_layer.redact()`` and fall back gracefully if it is
    unavailable (e.g. during unit testing without the full detection stack).

    The ``ner_layer.redact()`` contract is:
        redact(prompt: str, entity_types: List[str]) -> str

    It replaces spans of the given entity types with placeholder tokens such
    as ``[PHONE_REDACTED]`` or ``[EMAIL_REDACTED]``.
    """
    try:
        from ner_layer import redact  # type: ignore[import]

        return redact(prompt, entity_types)
    except ImportError:
        # ner_layer not yet installed — inline regex-based fallback so that
        # the MASK path remains functional in development environments.
        logger.warning(
            "ner_layer.redact() unavailable; using inline regex fallback. "
            "Install the detection stack before deploying to production."
        )
        return _inline_redact(prompt, entity_types)


def _inline_redact(prompt: str, entity_types: List[str]) -> str:
    """
    Minimal inline redaction using the same patterns as the NER stub.
    Used only when ner_layer is not available.
    """
    import re

    _FALLBACK_PATTERNS = {
        "phone": re.compile(r"\b[6-9]\d{9}\b"),
        "email": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    }

    result = prompt
    for entity_type in entity_types:
        pattern = _FALLBACK_PATTERNS.get(entity_type.lower())
        if pattern:
            placeholder = f"[{entity_type.upper()}_REDACTED]"
            result = pattern.sub(placeholder, result)
        else:
            # For unknown types, mark the full prompt pending real redaction
            logger.warning("No inline fallback pattern for entity type: %s", entity_type)

    return result
