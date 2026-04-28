"""
mock_downstream.py
------------------
Minimal mock LLM server for local integration testing.

Runs on http://localhost:9000 and exposes:
    POST /v1/chat    — echoes back a fake LLM response
    GET  /health     — liveness probe

This allows end-to-end testing of the full pipeline
(AI Prompt System → Security Gateway → Downstream) without
requiring a live LLM or external API key.

Start with:
    python mock_downstream.py
"""

from __future__ import annotations

from typing import Any, Dict, Optional

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(
    title="Mock Downstream LLM",
    description="Echo server for local integration testing of the Security Gateway.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class ChatRequest(BaseModel):
    prompt: str

    class Config:
        extra = "allow"   # accept additional fields forwarded by the gateway


class ChatResponse(BaseModel):
    model: str
    response: str
    usage: Dict[str, int]


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.post("/v1/chat", response_model=ChatResponse, tags=["llm"])
async def chat(payload: ChatRequest) -> ChatResponse:
    """
    Simulate an LLM response.

    In production this endpoint would forward the prompt to a real model
    (OpenAI, Gemini, Anthropic, etc.) and return the completion.
    For local testing it simply echoes a structured fake response.
    """
    truncated = payload.prompt[:120] + ("…" if len(payload.prompt) > 120 else "")
    return ChatResponse(
        model="mock-llm-v1.0",
        response=f"[MOCK LLM] I received your prompt: \"{truncated}\"",
        usage={
            "prompt_tokens":     len(payload.prompt.split()),
            "completion_tokens": 12,
            "total_tokens":      len(payload.prompt.split()) + 12,
        },
    )


@app.get("/health", tags=["ops"])
async def health() -> Dict[str, str]:
    """Liveness probe."""
    return {"status": "ok", "service": "mock-downstream"}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("  Mock Downstream LLM  —  http://localhost:9000")
    print("  Endpoints:")
    print("    POST /v1/chat    (LLM echo)")
    print("    GET  /health     (liveness)")
    print("=" * 60 + "\n")
    uvicorn.run("mock_downstream:app", host="0.0.0.0", port=9000, reload=False)
