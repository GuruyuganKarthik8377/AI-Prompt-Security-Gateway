"""
config.py — Central configuration for the AI Prompt Security Gateway.

All runtime behavioural knobs live here; nothing is hard-coded elsewhere.
Every value is driven by an environment variable so that the application
can be configured without any code changes across environments.
"""

from __future__ import annotations

import os
from typing import FrozenSet

# Load .env before any os.getenv() calls so local overrides are respected.
from dotenv import load_dotenv
load_dotenv()


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------

def _env_frozenset(var: str) -> FrozenSet[str]:
    """Read a comma-separated env var into a frozenset of trimmed, lowercase strings."""
    raw = os.getenv(var)
    if not raw:
        return frozenset()
    return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())


# ---------------------------------------------------------------------------
# Downstream AI system
# ---------------------------------------------------------------------------

# Security and API Keys
GATEWAY_API_KEY = os.getenv("GATEWAY_API_KEY")

ALLOWED_ORIGINS = [origin.strip() for origin in os.getenv("ALLOWED_ORIGINS", "").split(",")] if os.getenv("ALLOWED_ORIGINS") else ["http://localhost:3000"] # Update for production deployment

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY")
ANTHROPIC_MODEL: str | None = os.getenv("ANTHROPIC_MODEL")
ANTHROPIC_URL: str = "https://api.anthropic.com/v1/messages"

DOWNSTREAM_URL: str | None = os.getenv("DOWNSTREAM_URL")

# Numeric configs - we use defaults internally if not set, but os.getenv has no fallback
_ds_timeout = os.getenv("DOWNSTREAM_TIMEOUT_SECONDS")
DOWNSTREAM_TIMEOUT_SECONDS: float = float(_ds_timeout) if _ds_timeout else 8.0

_llm_timeout = os.getenv("LLM_TIMEOUT_SECONDS")
LLM_TIMEOUT_SECONDS: float = float(_llm_timeout) if _llm_timeout else 10.0

_pipe_timeout = os.getenv("PIPELINE_TIMEOUT_SECONDS")
PIPELINE_TIMEOUT_SECONDS: float = float(_pipe_timeout) if _pipe_timeout else 15.0


# ---------------------------------------------------------------------------
# Prompt constraints
# ---------------------------------------------------------------------------

_max_len = os.getenv("PROMPT_MAX_LENGTH")
PROMPT_MAX_LENGTH: int = int(_max_len) if _max_len else 5000


# ---------------------------------------------------------------------------
# Risk threshold
# ---------------------------------------------------------------------------

_risk_thresh = os.getenv("RISK_BLOCK_THRESHOLD")
RISK_BLOCK_THRESHOLD: float = float(_risk_thresh) if _risk_thresh else 0.75


# ---------------------------------------------------------------------------
# Policy: hard-block entity types
# ---------------------------------------------------------------------------

_hard_block_raw = os.getenv("HARD_BLOCK_ENTITY_TYPES")
if _hard_block_raw:
    HARD_BLOCK_ENTITY_TYPES = frozenset(item.strip().lower() for item in _hard_block_raw.split(",") if item.strip())
else:
    HARD_BLOCK_ENTITY_TYPES = frozenset([
        "api_key",
        "password",
        "token",
        "cvv",
        "card",
        "aadhaar",
        "pan",
        "injection"
    ])

# Convenience alias used in short-circuit logic — same set, kept explicit.
BLOCK_PATTERNS = HARD_BLOCK_ENTITY_TYPES


# ---------------------------------------------------------------------------
# Policy: mask entity types
# ---------------------------------------------------------------------------

_mask_entity_raw = os.getenv("MASK_ENTITY_TYPES")
if _mask_entity_raw:
    MASK_ENTITY_TYPES = frozenset(item.strip().lower() for item in _mask_entity_raw.split(",") if item.strip())
else:
    MASK_ENTITY_TYPES = frozenset([
        "phone",
        "email",
        "person",
        "location"
    ])

# Convenience alias — same set, kept explicit.
MASK_PATTERNS = MASK_ENTITY_TYPES


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

LOG_LEVEL: str = (os.getenv("LOG_LEVEL") or "INFO").upper()

# Path for structured audit logs (JSONL).  Empty string = stderr only.
AUDIT_LOG_FILE: str = os.getenv("AUDIT_LOG_FILE") or ""


# ---------------------------------------------------------------------------
# Application metadata
# ---------------------------------------------------------------------------

APP_TITLE: str = os.getenv("APP_TITLE") or "AI Prompt Security Gateway"
APP_VERSION: str = os.getenv("APP_VERSION") or "1.1.0"
APP_DESCRIPTION: str = (
    "Enterprise-grade prompt inspection and policy enforcement layer "
    "that sits between end-users and downstream AI systems."
)

# ---------------------------------------------------------------------------
# Test mode
# ---------------------------------------------------------------------------

# When TEST_MODE=true:
#   - LLM uses a fixed timeout (TEST_MODE_TIMEOUT_SECONDS)
#   - No retries are attempted
#   - Classifier failures default to "medium" (not high) to avoid masking errors
_test_mode_raw = os.getenv("TEST_MODE")
TEST_MODE: bool = str(_test_mode_raw).strip().lower() in ("1", "true", "yes") if _test_mode_raw else False

_test_timeout = os.getenv("TEST_MODE_TIMEOUT_SECONDS")
TEST_MODE_TIMEOUT_SECONDS: float = float(_test_timeout) if _test_timeout else 30.0

# ---------------------------------------------------------------------------
# Concurrency & Resilience
# ---------------------------------------------------------------------------

_max_req = os.getenv("MAX_CONCURRENT_REQUESTS")
MAX_CONCURRENT_REQUESTS: int = int(_max_req) if _max_req else 100

_thread_workers = os.getenv("THREAD_POOL_WORKERS")
THREAD_POOL_WORKERS: int = int(_thread_workers) if _thread_workers else 20

_cb_failures = os.getenv("CIRCUIT_BREAKER_FAILURES")
CIRCUIT_BREAKER_FAILURES: int = int(_cb_failures) if _cb_failures else 5

_cb_cooldown = os.getenv("CIRCUIT_BREAKER_COOLDOWN")
CIRCUIT_BREAKER_COOLDOWN: int = int(_cb_cooldown) if _cb_cooldown else 30

ENV: str = (os.getenv("ENV") or "dev").lower()
ARCHITECTURE_MODE: str = (os.getenv("ARCHITECTURE_MODE") or "DIRECT_LLM").upper()

# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_config() -> None:
    """
    Validate that all required configuration is present.
    In 'prod' environment, missing keys raise a ValueError.
    In 'dev' environment, missing keys only issue a warning.
    """
    if not GATEWAY_API_KEY:
        if ENV == "prod":
            raise ValueError("CRITICAL: GATEWAY_API_KEY is missing. System cannot start securely in prod.")
        else:
            print("WARNING: GATEWAY_API_KEY is missing. System allows this in dev.")
            
    if not ANTHROPIC_API_KEY:
        if ENV == "prod":
            raise ValueError("CRITICAL: ANTHROPIC_API_KEY is missing. LLM capabilities require an API key in prod.")
        else:
            print("WARNING: ANTHROPIC_API_KEY is missing. LLM capabilities will fail in dev.")
        
    if ARCHITECTURE_MODE != "DIRECT_LLM" and not DOWNSTREAM_URL:
        if ENV == "prod":
            raise ValueError("CRITICAL: DOWNSTREAM_URL is missing. Outbound checks will fail in prod.")
        else:
            print("WARNING: DOWNSTREAM_URL is missing in dev.")

    if DOWNSTREAM_TIMEOUT_SECONDS <= 0:
        raise ValueError("DOWNSTREAM_TIMEOUT_SECONDS must be > 0")
    if LLM_TIMEOUT_SECONDS <= 0:
        raise ValueError("LLM_TIMEOUT_SECONDS must be > 0")
    if PIPELINE_TIMEOUT_SECONDS <= 0:
        raise ValueError("PIPELINE_TIMEOUT_SECONDS must be > 0")
    if PROMPT_MAX_LENGTH <= 0:
        raise ValueError("PROMPT_MAX_LENGTH must be > 0")
    if not (0.0 <= RISK_BLOCK_THRESHOLD <= 1.0):
        raise ValueError(f"RISK_BLOCK_THRESHOLD must be between 0.0 and 1.0, got {RISK_BLOCK_THRESHOLD}")
    if not HARD_BLOCK_ENTITY_TYPES:
        raise ValueError("HARD_BLOCK_ENTITY_TYPES must not be empty")

validate_config()
