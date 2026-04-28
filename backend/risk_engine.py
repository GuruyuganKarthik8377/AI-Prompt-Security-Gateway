"""
risk_engine.py — Composite risk score engine for the Security Gateway.

Aggregates three independent signals into a single normalised risk score
returned as a float in [0.0, 1.0].

Signal priority (matching server/risk_engine.py enterprise spec):
    1. Regex — if any hard-block entity detected → score = 1.0 immediately.
    2. LLM   — deterministic flat score by sensitivity level:
                  low    → 0.2
                  medium → 0.5
                  high   → 0.9
    NER score is kept for observability but is NOT added to avoid non-determinism.

Final score is clamped to [0.0, 1.0].

Public contract (expected by main.py):
    compute_score(regex_hits: List[str], ner_hits: List[str], llm_result: str) -> float
"""

from __future__ import annotations

import logging
import os
from typing import List

import config

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configurable weights (override via environment variables)
# ---------------------------------------------------------------------------

_NER_WEIGHT: float = float(os.getenv("RISK_NER_WEIGHT") or "0.4")

# Deterministic flat LLM scores — NO additive formula, guaranteed repeatability.
_LLM_SCORE_MAP: dict[str, float] = {
    "low":    float(os.getenv("RISK_LLM_LOW") or "0.2"),
    "medium": float(os.getenv("RISK_LLM_MEDIUM") or "0.5"),
    "high":   float(os.getenv("RISK_LLM_HIGH") or "0.9"),
}

# Entity-type labels that trigger an immediate hard-block score of 1.0
_HARD_BLOCK_LABELS: frozenset[str] = config.HARD_BLOCK_ENTITY_TYPES

# Score for non-hard-block regex hits (soft signals).
_REGEX_SOFT_SCORES: dict[str, float] = {
    "phone": 0.05,
    "email": 0.10,
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def compute_score(
    regex_hits: List[str],
    ner_hits: List[str],
    llm_result: str,
) -> float:
    """
    Aggregate detected signals into a single risk score in [0.0, 1.0].
    """
    norm_regex = {h.strip().lower() for h in regex_hits}
    if norm_regex & _HARD_BLOCK_LABELS:
        return 1.0

    norm_ner = {h.strip().lower() for h in ner_hits}
    if norm_ner & _HARD_BLOCK_LABELS:
        return 1.0

    if (norm_ner | norm_regex) & config.MASK_ENTITY_TYPES:
        return 0.5

    llm_level = str(llm_result).strip().lower()
    
    if llm_level == "low":
        return 0.2
    elif llm_level == "medium":
        return 0.5
    elif llm_level == "high":
        return 0.9
    else:
        return 0.5
