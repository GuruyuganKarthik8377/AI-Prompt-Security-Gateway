"""
models.py — Pydantic schemas for the AI Prompt Security Gateway API.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator

from config import PROMPT_MAX_LENGTH


class PromptCheckRequest(BaseModel):
    """Payload sent by the caller to POST /v1/check."""
    prompt: str = Field(..., description="The raw user prompt to be inspected.", min_length=1)
    request_id: str = Field(..., description="Caller-supplied correlation identifier.", min_length=1, max_length=128)
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict)

    @field_validator("prompt")
    @classmethod
    def validate_prompt_length(cls, v: str) -> str:
        if len(v) > PROMPT_MAX_LENGTH:
            raise ValueError(f"Prompt exceeds max length of {PROMPT_MAX_LENGTH}")
        return v


class RiskFactors(BaseModel):
    regex: List[str] = Field(default_factory=list)
    ner: List[str] = Field(default_factory=list)
    llm: Literal["low", "medium", "high"] = Field("low")


class PipelineTiming(BaseModel):
    """Execution latency per analysis stage."""
    total_ms: int
    regex_ms: int
    ner_ms: int
    llm_ms: int


class ExecutionPath(BaseModel):
    """Tracks exactly which deterministic path the request took."""
    regex_triggered: bool
    ner_triggered: bool
    llm_used: bool
    fallback_used: bool


class UnifiedResponse(BaseModel):
    """
    Standardized schema for ALL responses (ALLOW, MASK, BLOCK).
    Ensures no missing fields and no inconsistent keys across the API surface.
    """
    decision: Literal["ALLOW", "MASK", "BLOCK"]
    decision_source: Literal["regex", "llm", "risk_engine", "masking", "safe"]
    risk_score: float = Field(..., ge=0.0, le=1.0)
    request_id: str
    latency_ms: int
    factors: RiskFactors
    timing: PipelineTiming
    execution_path: ExecutionPath
    
    # Optional/Contextual fields, guaranteed to be present (possibly None)
    reason_code: Literal[
        "REGEX_HARD_BLOCK", 
        "LLM_CONFIDENTIAL", 
        "RISK_THRESHOLD_EXCEEDED", 
        "PII_MASKED", 
        "SAFE",
        "UNAUTHORIZED",
        "RATE_LIMIT_EXCEEDED",
        "VALIDATION_ERROR",
        "SERVICE_UNAVAILABLE"
    ]
    error: Optional[str] = None
    reason: Optional[str] = Field(None, description="Detailed human-readable reason, historically just 'reason'.")
    masked: bool = False
    output: Optional[str] = None
    warning: Optional[str] = None


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    version: str
    service: str


class DownstreamResult(BaseModel):
    status_code: Optional[int] = None
    success: bool = False
    error: Optional[str] = None
    response_text: Optional[str] = None
