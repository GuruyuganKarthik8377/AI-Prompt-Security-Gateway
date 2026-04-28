"""
ner_layer.py — Adapter shim for the Security Gateway.

Delegates to the production implementation in server/ner_layer.py (which uses
Microsoft Presidio + spaCy) and adapts the contract:

  server:   run_ner(prompt) -> (List[dict], float)   dicts have {entity_type, score, confidence}
  gateway:  run_ner(prompt) -> (List[str], float)     strings are lowercase entity-type labels

Entity-type mapping (Presidio canonical → gateway label):
    PHONE_NUMBER  → phone
    EMAIL_ADDRESS → email
    CREDIT_CARD   → credit_card
    PERSON        → person

If Presidio is unavailable the shim degrades gracefully (empty result + 0.0 score).
The redact() function also adapts the signature difference:
  server:   redact(prompt) -> str          (redacts all detected entities)
  gateway:  redact(prompt, entity_types)   (entity_types param accepted but delegated)
"""

from __future__ import annotations

import importlib.util
import logging
import os
import sys
from typing import List, Tuple

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Load the real server/ner_layer via importlib (avoids naming conflicts)
# ---------------------------------------------------------------------------

_SERVER_FILE = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "server", "ner_layer.py")
)

_server_ner = None
_MODULE_KEY = "_shim_server_ner_layer"

try:
    if _MODULE_KEY not in sys.modules:
        _spec = importlib.util.spec_from_file_location(_MODULE_KEY, _SERVER_FILE)
        if _spec is not None and _spec.loader is not None:
            _mod = importlib.util.module_from_spec(_spec)
            sys.modules[_MODULE_KEY] = _mod          # register BEFORE exec
            _spec.loader.exec_module(_mod)           # type: ignore[union-attr]
            _server_ner = _mod
        else:
            logger.error("ner_layer shim: could not create spec for %s", _SERVER_FILE)
    else:
        _server_ner = sys.modules[_MODULE_KEY]
    if _server_ner is not None:
        logger.info("ner_layer shim: loaded production module from %s", _SERVER_FILE)
except Exception as exc:
    logger.error(
        "ner_layer shim: failed to load server module: %s — using empty fallback.", exc
    )

# ---------------------------------------------------------------------------
# Entity-type mapping: Presidio canonical → lowercase gateway labels
# ---------------------------------------------------------------------------

_ENTITY_MAP: dict[str, str] = {
    "PHONE_NUMBER":  "phone",
    "EMAIL_ADDRESS": "email",
    "CREDIT_CARD":   "credit_card",
    "PERSON":        "person",
    "LOCATION":      "location",
}


def _map_entity_type(presidio_type: str) -> str:
    """Convert a Presidio entity type string to the gateway's lowercase label."""
    return _ENTITY_MAP.get(presidio_type, presidio_type.lower())


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def run_ner(prompt: str) -> Tuple[List[str], float]:
    """
    Run NER analysis via server/ner_layer (Presidio).

    Returns
    -------
    (entity_labels, aggregate_score)
        entity_labels : deduplicated lowercase label strings.
        aggregate_score : max detection confidence in [0, 1]; 0.0 if nothing found.
    """
    if _server_ner is None:
        logger.warning("ner_layer shim: server module unavailable — returning empty NER.")
        return [], 0.0

    try:
        entities, score = _server_ner.run_ner(prompt)  # type: ignore[attr-defined]
        # entities is List[dict] with keys: entity_type, score, confidence
        seen: set[str] = set()
        labels: List[str] = []
        for ent in entities:
            label = _map_entity_type(ent.get("entity_type", ""))
            if label and label not in seen:
                labels.append(label)
                seen.add(label)
        return labels, float(score)
    except Exception as exc:
        logger.error("ner_layer shim: run_ner() failed: %s — returning empty NER.", exc)
        return [], 0.0


def redact(prompt: str, entity_types: List[str] | None = None) -> str:
    """
    Redact PII from *prompt* using the production server/ner_layer.

    The server's redact() detects and replaces all focused entity types with
    placeholder tokens (e.g. <PHONE_NUMBER>). The entity_types parameter is
    accepted for API compatibility but the server handles redaction holistically.
    """
    if _server_ner is None:
        logger.warning("ner_layer shim: server module unavailable — cannot redact.")
        return "[REDACTION_FAILED]"

    try:
        return _server_ner.redact(prompt)  # type: ignore[attr-defined]
    except Exception as exc:
        logger.error("ner_layer shim: redact() failed: %s", exc)
        return "[REDACTION_FAILED]"
