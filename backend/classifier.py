"""
classifier.py — Adapter shim for the Security Gateway.

Delegates to the production LLM implementation in server/classifier.py.
"""

from __future__ import annotations

import importlib.util
import logging
import os
import sys
import hashlib
import threading
from typing import Literal

logger = logging.getLogger(__name__)

SensitivityLevel = Literal["low", "medium", "high"]

from collections import OrderedDict

# ---------------------------------------------------------------------------
# LLM Response Cache (Thread-Safe LRU)
# ---------------------------------------------------------------------------

class LRUCache:
    def __init__(self, capacity: int = 10000):
        self.cache: OrderedDict[str, tuple[SensitivityLevel, bool]] = OrderedDict()
        self.capacity = capacity
        self.lock = threading.Lock()

    def get(self, key: str) -> tuple[SensitivityLevel, bool] | None:
        with self.lock:
            if key not in self.cache:
                return None
            self.cache.move_to_end(key)
            return self.cache[key]

    def set(self, key: str, value: tuple[SensitivityLevel, bool]) -> None:
        with self.lock:
            self.cache[key] = value
            self.cache.move_to_end(key)
            if len(self.cache) > self.capacity:
                self.cache.popitem(last=False)

_LLM_CACHE = LRUCache(10000)

def _get_cache_key(prompt: str) -> str:
    normalized_prompt = " ".join(prompt.strip().lower().split())
    return hashlib.sha256(normalized_prompt.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Load server/classifier.py
# ---------------------------------------------------------------------------

_SERVER_FILE = os.path.normpath(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "server", "classifier.py")
)

_MODULE_KEY = "_shim_server_classifier"
_server_clf = None

try:
    if _MODULE_KEY not in sys.modules:
        _spec = importlib.util.spec_from_file_location(_MODULE_KEY, _SERVER_FILE)
        if _spec is not None and _spec.loader is not None:
            _mod = importlib.util.module_from_spec(_spec)
            sys.modules[_MODULE_KEY] = _mod
            _spec.loader.exec_module(_mod)
            _server_clf = _mod
        else:
            logger.error("classifier shim: could not create spec for %s", _SERVER_FILE)
    else:
        _server_clf = sys.modules[_MODULE_KEY]
except Exception as exc:
    logger.error("classifier shim: failed to load server module: %s", exc)


# ---------------------------------------------------------------------------
# Normalization helper (Phase 3: STRICT)
# ---------------------------------------------------------------------------

def _normalize_level(raw: str) -> SensitivityLevel:
    """
    STRICT mapping. Exact match only.
    Phase 3: REMOVE substring/fuzzy matching.
    """
    val = raw.strip().upper() if isinstance(raw, str) else ""

    if val == "LOW":
        return "low"
    if val == "MEDIUM":
        return "medium"
    if val == "HIGH":
        return "high"

    # Phase 5: Unknown → "low"
    logger.error("classifier shim: unrecognized risk_level %r — defaulting to 'low'.", raw)
    return "low"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def classify(prompt: str) -> tuple[SensitivityLevel, bool]:
    """
    Classify prompt using server/classifier.py logic.
    Returns (level, is_fallback).
    """
    cache_key = _get_cache_key(prompt)
    cached = _LLM_CACHE.get(cache_key)
    if cached is not None:
        return cached

    if _server_clf is None:
        level = "low"
        is_fallback = True
        _LLM_CACHE.set(cache_key, (level, is_fallback))
        return level, is_fallback

    try:
        result = _server_clf.classify(prompt)
        llm_res_raw = getattr(result, "risk_level", "")
        
        # Phase 4: Logging raw response (already logged in server/classifier, but for shim clarity)
        # logger.info("LLM RAW RESPONSE: %s", llm_res_raw)

        level = _normalize_level(str(llm_res_raw))
        is_fallback = False
        
        # Ensure fallback is flagged if server/classifier returned its own fail-safe
        if getattr(result, "category", "") == "UNKNOWN":
            is_fallback = True

        _LLM_CACHE.set(cache_key, (level, is_fallback))
        return level, is_fallback

    except Exception as e:
        logger.error("LLM FAILED HARD: %s", str(e))
        level = "low"
        is_fallback = True
        _LLM_CACHE.set(cache_key, (level, is_fallback))
        return level, is_fallback
