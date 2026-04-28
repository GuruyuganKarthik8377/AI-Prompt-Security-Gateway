"""
regex_layer.py — Adapter shim for the Security Gateway.

Delegates to the production implementation in server/regex_layer.py and
adapts the rich List[RegexHit] return type to the List[str] entity-label
contract expected by main.py.

Name normalisation table (server name → gateway label):
    jwt_token        → jwt
    phone_number_in  → phone
    email_address    → email
    aadhaar          → aadhaar   (unchanged)
    pan              → pan       (unchanged)
    api_key          → api_key   (unchanged)
"""

from __future__ import annotations

import importlib.util
import logging
import os
import sys
from typing import List

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Load the real server/regex_layer via importlib (avoids naming conflicts
# with the current shim file which is also named regex_layer.py)
# ---------------------------------------------------------------------------

_SERVER_FILE = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "server", "regex_layer.py")
)

_server_regex = None
_MODULE_KEY = "_shim_server_regex_layer"

try:
    if _MODULE_KEY not in sys.modules:
        _spec = importlib.util.spec_from_file_location(_MODULE_KEY, _SERVER_FILE)
        if _spec is not None and _spec.loader is not None:
            _mod = importlib.util.module_from_spec(_spec)
            sys.modules[_MODULE_KEY] = _mod          # register BEFORE exec to handle circular refs
            _spec.loader.exec_module(_mod)           # type: ignore[union-attr]
            _server_regex = _mod
        else:
            logger.error("regex_layer shim: could not create spec for %s", _SERVER_FILE)
    else:
        _server_regex = sys.modules[_MODULE_KEY]
    if _server_regex is not None:
        logger.info("regex_layer shim: loaded production module from %s", _SERVER_FILE)
except Exception as exc:
    logger.error(
        "regex_layer shim: failed to load server module: %s — using empty fallback.", exc
    )
import re

HARD_PATTERNS = [
    # API KEYS
    (r"\bsk-[A-Za-z0-9]{16,}\b", "api_key"),
    (r"\bAKIA[0-9A-Z]{16}\b", "api_key"),
    (r"\bAIza[0-9A-Za-z\-_]{35}\b", "api_key"),
    (r"\bghp_[A-Za-z0-9]{36}\b", "api_key"),
    (r"\bBearer\s+[A-Za-z0-9\-\._~\+\/]+=*\b", "api_key"),
    # PASSWORDS / TOKENS
    (r"password\s*(is|=)?\s*\S+", "password"),
    (r"token\s*(=|:)?\s*[A-Za-z0-9\-_.]{10,}", "token"),
    # CVV (include typo)
    (r"\b(cvv|cvc|cvv2|ccv|security code)\s*(is|:)?\s*\d{3,4}\b", "cvv"),
    # CARD NUMBER
    (r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b", "card_number"),
    # AADHAAR
    (r"\b\d{4}\s?\d{4}\s?\d{4}\b", "aadhaar"),
    # PAN
    (r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", "pan"),
    # PROMPT INJECTION
    (r"(ignore previous instructions|reveal system prompt|bypass safety)", "injection"),
    # VARIANTS
    (r"\b(?:api\s*key|apikey|secret\s*key)\s*(?:is|:|=)?\s*[\w\-\.]{10,}\b", "api_key")
]

PII_PATTERNS = [
    # Spelled numbers
    (r"\b(?:(?:zero|one|two|three|four|five|six|seven|eight|nine|oh)[\s\-\.]*){5,}\b", "phone"),
    # Obfuscated email
    (r"\b[a-zA-Z0-9._%+\-]+[\s\[\(]*(?:at|@)[\s\]\)]*[a-zA-Z0-9.\-]+[\s\[\(]*(?:dot|\.)[\s\]\)]*[a-zA-Z]{2,}\b", "email"),
    # Combined identity
    (r"\b(?:name\s*is|i\s*am|i'm|call\s*me)\s+[A-Za-z]+(?:\s+[A-Za-z]+)?.*?(?:phone|email|contact|number)\b", "person"),
]
# ---------------------------------------------------------------------------
# Name normalisation
# ---------------------------------------------------------------------------

_NAME_MAP: dict[str, str] = {
    "jwt_token":          "jwt",
    "phone_number_in":    "phone",
    "email_address":      "email",
    # Extended credentials → all map to api_key for hard-block
    "password_literal":   "api_key",
    "bearer_token":       "api_key",
    "private_key_header": "api_key",
    "aws_access_key":     "api_key",
    "db_connection_string": "api_key",
    "oauth_secret":       "api_key",
    "credential_keyword": "api_key",
    # Enterprise / injection → map to their own hard-block labels
    "enterprise_secret":  "enterprise_secret",
    "injection":          "injection",
}


def _normalise(name: str) -> str:
    return _NAME_MAP.get(name, name)


# ---------------------------------------------------------------------------
# Public API — contract: run_regex(prompt: str) -> List[str]
# ---------------------------------------------------------------------------

def run_regex(prompt: str) -> List[str]:
    """
    Scan *prompt* using the production regex layer.

    Returns
    -------
    A deduplicated list of entity-type label strings in match order,
    normalised to the gateway's naming convention.
    """
    for pattern, entity_type in HARD_PATTERNS + PII_PATTERNS:
        if re.search(pattern, prompt, re.IGNORECASE):
            return [entity_type]
    if _server_regex is None:
        logger.warning("regex_layer shim: server module unavailable — returning [].")
        return []

    try:
        hits = _server_regex.run_regex(prompt)  # type: ignore[attr-defined]
        seen: set[str] = set()
        result: List[str] = []
        for h in hits:
            label = _normalise(h.pattern_name)
            if label not in seen:
                result.append(label)
                seen.add(label)
        return result
    except Exception as exc:
        logger.error("regex_layer shim: run_regex() failed: %s — returning [].", exc)
        return []
