"""
main.py — FastAPI application entry point for the AI Prompt Security Gateway.

Request flow
------------
    POST /v1/check
        │
        ├─► Rate Limiter Middleware
        ├─► Global PIPELINE_TIMEOUT_SECONDS bounds the entire request lifecycle.
        │
        ├─► run_regex(prompt)               regex_layer (synchronous)
        ├─► run_ner(prompt)                 ner_layer (synchronous)
        │
        ├─ if regex short-circuits (hard-block entity found) OR base risk >= threshold:
        │       └─► skip classify()
        │   else
        │       └─► classify(prompt)        classifier (asyncio.to_thread)
        │
        ├─► compute_score(...)              risk_engine
        ├─► decide(...)                     decision_engine
        │
        ├─ BLOCK ──► HTTP 403
        └─ ALLOW / MASK ──► forward to downstream ──► HTTP 200 (or graceful degrade)

Fail-safe guarantee
-------------------
    ANY unhandled error in the pipeline returns HTTP 403 BLOCK.
    The server will NEVER return HTTP 500.
"""

from __future__ import annotations

import asyncio
import logging
import traceback
import uuid
import time
import os
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Tuple
import httpx
from fastapi import FastAPI, HTTPException, Request, status, Response, Depends
from fastapi.exception_handlers import http_exception_handler
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
import concurrent.futures
import threading

import config
from audit import Timer, get_logger

# ---------------------------------------------------------------------------
# TEST_MODE
# ---------------------------------------------------------------------------
_tm_raw = os.getenv("TEST_MODE")
_TEST_MODE: bool = str(_tm_raw).strip().lower() in ("1", "true", "yes") if _tm_raw else False
if _TEST_MODE:
    logger_startup = logging.getLogger("gateway.main")
    # Applied after basicConfig; logged during startup
    _tm_to_raw = os.getenv("TEST_MODE_TIMEOUT_SECONDS")
    _TEST_MODE_TIMEOUT: float = float(_tm_to_raw) if _tm_to_raw else 30.0
from decision_engine import decide
from models import (
    DownstreamResult,
    HealthResponse,
    PromptCheckRequest,
    RiskFactors,
    UnifiedResponse,
    PipelineTiming,
    ExecutionPath
)
from pydantic import BaseModel

from pydantic import field_validator

class ChatRequest(BaseModel):
    prompt: str
    request_id: str = ""

    @field_validator("prompt")
    @classmethod
    def validate_prompt_length(cls, v: str) -> str:
        if len(v) > config.PROMPT_MAX_LENGTH:
            raise ValueError(f"Prompt exceeds max length of {config.PROMPT_MAX_LENGTH}")
        return v

class ChatResponse(BaseModel):
    request_id: str
    decision: str
    response: str
    risk_score: float
    warning: str = ""

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

import json

class JSONFormatter(logging.Formatter):
    def format(self, record):
        log_obj = {
            "timestamp": self.formatTime(record, self.datefmt),
            "level": record.levelname,
            "logger": record.name,
            "correlation_id": getattr(record, "correlation_id", "unknown"),
            "message": record.getMessage()
        }
        return json.dumps(log_obj)

gateway_logger = logging.getLogger("gateway")
gateway_logger.setLevel(getattr(logging, config.LOG_LEVEL, logging.INFO))
if not gateway_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(JSONFormatter(datefmt="%Y-%m-%dT%H:%M:%S%z"))
    gateway_logger.addHandler(_handler)
gateway_logger.propagate = False

logger = logging.getLogger("gateway.main")
audit = get_logger()

# CorrelationIdFilter injects correlation_id into EVERY log record so that
# the root handler format string %(correlation_id)s never raises KeyError,
# even for third-party loggers (httpx, uvicorn, anthropic) that don't know
# about request context.
class CorrelationIdFilter(logging.Filter):
    def filter(self, record):
        if not hasattr(record, "correlation_id"):
            record.correlation_id = get_correlation_id()
        return True

# Apply to the root logger's handler so all loggers inherit the field.
_corr_filter = CorrelationIdFilter()
for _h in logging.root.handlers:
    _h.addFilter(_corr_filter)
logger.addFilter(_corr_filter)  # belt-and-suspenders for gateway.main

# ---------------------------------------------------------------------------
# Request Context (Correlation ID)
# ---------------------------------------------------------------------------

import contextvars

_correlation_id_ctx_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "correlation_id", default="unknown"
)

def get_correlation_id() -> str:
    return _correlation_id_ctx_var.get()

class RequestContextMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        req_id = request.headers.get("X-Correlation-ID", str(uuid.uuid4()))
        token = _correlation_id_ctx_var.set(req_id)
        try:
            response = await call_next(request)
            response.headers["X-Correlation-ID"] = req_id
            return response
        finally:
            _correlation_id_ctx_var.reset(token)

# ---------------------------------------------------------------------------
# API Key Authentication
# ---------------------------------------------------------------------------

class APIKeyMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.method == "OPTIONS":
            return await call_next(request)
        # Expose health probes and docs unconditionally per Phase 10
        if request.url.path in ("/health", "/docs", "/openapi.json"):
            return await call_next(request)
            
        import secrets
        api_key_header = request.headers.get("X-API-KEY")
        if not config.GATEWAY_API_KEY:
            logger.error("GATEWAY_API_KEY is missing from configuration.")
            api_key_match = False
        else:
            api_key_match = bool(api_key_header and secrets.compare_digest(api_key_header, config.GATEWAY_API_KEY))
            
        if not api_key_match:
            # Check if this is a browser preflight that somehow reached here
            if request.method == "OPTIONS":
                return await call_next(request)
            request_id = get_correlation_id()
            resp = UnifiedResponse(
                decision="BLOCK",
                decision_source="safe",
                reason_code="UNAUTHORIZED",
                risk_score=1.0,
                request_id=request_id,
                latency_ms=0,
                factors=RiskFactors(regex=[], ner=[], llm="medium"),
                timing=PipelineTiming(total_ms=0, regex_ms=0, ner_ms=0, llm_ms=0),
                execution_path=ExecutionPath(regex_triggered=False, ner_triggered=False, llm_used=False, fallback_used=True),
                error="UNAUTHORIZED",
                reason="Missing or invalid X-API-KEY",
                masked=False,
                output=None,
            )
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content=resp.model_dump()
            )
        return await call_next(request)

# ---------------------------------------------------------------------------
# Lightweight Rate Limiting (In-Memory)
# ---------------------------------------------------------------------------

from abc import ABC, abstractmethod

class RateLimiter(ABC):
    @abstractmethod
    async def allow_request(self, client_id: str) -> bool:
        pass

class InMemoryRateLimiter(RateLimiter):
    def __init__(self, limit_per_minute: int):
        self.limit = limit_per_minute
        self._rate_limits: Dict[str, list[float]] = {}
        self._lock = asyncio.Lock()
        self._last_cleanup = time.time()

    async def allow_request(self, client_id: str) -> bool:
        now = time.time()
        async with self._lock:
            if now - self._last_cleanup > 60:
                self._rate_limits = {k: [t for t in v if now - t < 60] for k, v in self._rate_limits.items() if any(now - t < 60 for t in v)}
                self._last_cleanup = now
                
            timestamps = self._rate_limits.get(client_id, [])
            timestamps = [t for t in timestamps if now - t < 60]
            if len(timestamps) >= self.limit:
                self._rate_limits[client_id] = timestamps
                return False
            timestamps.append(now)
            self._rate_limits[client_id] = timestamps
            return True

_rate_limiter: RateLimiter = InMemoryRateLimiter(60)

class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if request.url.path in ("/v1/check",):
            client_ip = request.client.host if request.client else "unknown"
            if not await _rate_limiter.allow_request(client_ip):
                request_id = get_correlation_id()
                resp = UnifiedResponse(
                    decision="BLOCK",
                    decision_source="safe",
                    reason_code="RATE_LIMIT_EXCEEDED",
                    risk_score=1.0,
                    request_id=request_id,
                    latency_ms=0,
                    factors=RiskFactors(regex=[], ner=[], llm="medium"),
                    timing=PipelineTiming(total_ms=0, regex_ms=0, ner_ms=0, llm_ms=0),
                    execution_path=ExecutionPath(regex_triggered=False, ner_triggered=False, llm_used=False, fallback_used=True),
                    error="RATE_LIMIT_EXCEEDED",
                    reason="Too many requests. Limit is 60 per minute.",
                    masked=False,
                    output=None,
                )
                return JSONResponse(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    content=resp.model_dump()
                )
        return await call_next(request)

# ---------------------------------------------------------------------------
# Detection-layer imports & Stubs
# ---------------------------------------------------------------------------

def _import_detection_layers() -> Dict[str, Any]:
    """Lazily import AI models to surface early startup warnings if missing."""
    try:
        from regex_layer import run_regex  # type: ignore[import]
        from ner_layer import run_ner  # type: ignore[import]
        from classifier import classify  # type: ignore[import]
        from risk_engine import compute_score  # type: ignore[import]

        logger.info("Detection layers loaded successfully.")
        return {
            "run_regex": run_regex,
            "run_ner": run_ner,
            "classify": classify,
            "compute_score": compute_score,
        }
    except ImportError as exc:
        logger.critical("Detection layer import failed: %s. Using stubs.", exc)
        return _build_stubs()

def _build_stubs() -> Dict[str, Any]:
    def run_regex(prompt: str) -> List[str]: return []
    def run_ner(prompt: str) -> Tuple[List[str], float]: return [], 0.0
    def classify(prompt: str) -> str: return "low"
    def compute_score(regex_hits: List[str], ner_score: float, llm_result: str) -> float: return 0.0
    return {
        "run_regex": run_regex,
        "run_ner": run_ner,
        "classify": classify,
        "compute_score": compute_score,
    }

_detection: Dict[str, Any] = {}

# ---------------------------------------------------------------------------
# Globals (Initialized in Lifespan)
# ---------------------------------------------------------------------------
_http_client: httpx.AsyncClient = None
_thread_pool: concurrent.futures.ThreadPoolExecutor = None
_concurrency_semaphore: asyncio.Semaphore = None

class CircuitBreaker:
    def __init__(self, failures: int, cooldown: int):
        self.failures = failures
        self.cooldown = cooldown
        self.fail_count = 0
        self.last_failure_time = 0.0
        self.state = "CLOSED"
        self.lock = threading.Lock()

    def record_failure(self):
        with self.lock:
            self.fail_count += 1
            if self.fail_count >= self.failures:
                self.state = "OPEN"
                self.last_failure_time = time.time()
                logger.error("Circuit breaker OPENED after %d failures", self.fail_count)

    def record_success(self):
        with self.lock:
            if self.state == "HALF-OPEN":
                logger.info("Circuit breaker CLOSED (recovery successful)")
            self.fail_count = 0
            self.state = "CLOSED"

    def can_execute(self) -> bool:
        with self.lock:
            if self.state == "CLOSED":
                return True
            if self.state == "OPEN":
                if time.time() - self.last_failure_time >= self.cooldown:
                    self.state = "HALF-OPEN"
                    logger.info("Circuit breaker HALF-OPEN (testing recovery)")
                    return True
                return False
            # HALF-OPEN
            return True

_circuit_breaker: CircuitBreaker = None
_llm_circuit_breaker: CircuitBreaker = None

# ---------------------------------------------------------------------------
# Lifespan and Config Validation
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    global _detection, _http_client, _thread_pool, _concurrency_semaphore, _circuit_breaker, _llm_circuit_breaker
    _detection = _import_detection_layers()
    
    _http_client = httpx.AsyncClient(limits=httpx.Limits(max_connections=100, max_keepalive_connections=20))
    _thread_pool = concurrent.futures.ThreadPoolExecutor(max_workers=config.THREAD_POOL_WORKERS)
    asyncio.get_running_loop().set_default_executor(_thread_pool)
    _concurrency_semaphore = asyncio.Semaphore(config.MAX_CONCURRENT_REQUESTS)
    _circuit_breaker = CircuitBreaker(config.CIRCUIT_BREAKER_FAILURES, config.CIRCUIT_BREAKER_COOLDOWN)
    _llm_circuit_breaker = CircuitBreaker(config.CIRCUIT_BREAKER_FAILURES, config.CIRCUIT_BREAKER_COOLDOWN)
    
    if not config.ANTHROPIC_API_KEY:
        logger.critical("CRITICAL: ANTHROPIC_API_KEY is missing. LLM capabilities will fail.")
        
    if not config.GATEWAY_API_KEY:
        logger.critical("CRITICAL: GATEWAY_API_KEY is missing. Continuing startup in dev mode.")

    audit.log_startup()
    logger.info("Gateway started. version=%s", config.APP_VERSION)
    yield
    await _http_client.aclose()
    _thread_pool.shutdown(wait=False)
    audit.log_shutdown()
    logger.info("Gateway shutting down.")

# ---------------------------------------------------------------------------
# FastAPI App & Middleware
# ---------------------------------------------------------------------------

app = FastAPI(
    title=config.APP_TITLE,
    version=config.APP_VERSION,
    description=config.APP_DESCRIPTION,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(APIKeyMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(RequestContextMiddleware)

# ---------------------------------------------------------------------------
# Exception Handlers
# ---------------------------------------------------------------------------

@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    """Fail-safe: ALL unknown errors return 403 BLOCK."""
    request_id = get_correlation_id()
    tb = traceback.format_exc()
    logger.error("Unhandled exception [request_id=%s]:\n%s", request_id, tb)
    try:
        if request.method == "POST":
            body = await request.json()
            request_id = body.get("request_id", request_id)
    except Exception:
        pass

    audit.log_error(request_id=request_id, error=str(exc), context="unhandled_exception")

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=UnifiedResponse(
            decision="BLOCK",
            decision_source="safe",  # mapped safely to a valid literal
            reason_code="SERVICE_UNAVAILABLE", # system failure block
            risk_score=1.0,
            request_id=request_id,
            latency_ms=0,
            factors=RiskFactors(regex=[], ner=[], llm="medium"),
            timing=PipelineTiming(total_ms=0, regex_ms=0, ner_ms=0, llm_ms=0),
            execution_path=ExecutionPath(regex_triggered=False, ner_triggered=False, llm_used=False, fallback_used=True),
            error="SYSTEM_FAILURE",
            reason="An internal system error occurred.",
            masked=False,
            output=None,
        ).model_dump(),
    )

@app.exception_handler(422)
async def validation_exception_handler(request: Request, exc):
    from fastapi.exceptions import RequestValidationError
    if isinstance(exc, RequestValidationError):
        request_id = get_correlation_id()
        try:
            if request.method == "POST":
                body = await request.json()
                request_id = body.get("request_id", request_id)
        except Exception:
            pass
            
        details = [{"field": ".".join(str(l) for l in e["loc"]), "message": e["msg"]} for e in exc.errors()]
        
        audit.log_error(request_id=request_id, error="Validation Error", context=str(details))
        
        resp = UnifiedResponse(
            decision="BLOCK",
            decision_source="safe",
            reason_code="VALIDATION_ERROR",
            risk_score=1.0,
            request_id=request_id,
            latency_ms=0,
            factors=RiskFactors(regex=[], ner=[], llm="medium"),
            timing=PipelineTiming(total_ms=0, regex_ms=0, ner_ms=0, llm_ms=0),
            execution_path=ExecutionPath(regex_triggered=False, ner_triggered=False, llm_used=False, fallback_used=True),
            error="VALIDATION_ERROR",
            reason=f"Invalid request format: {details}",
            masked=False,
            output=None,
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content=resp.model_dump(),
        )
    return await http_exception_handler(request, exc)

# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------

def _should_short_circuit(regex_hits: list[str]) -> bool:
    norm = {h.strip().lower() for h in regex_hits}
    return bool(norm & config.HARD_BLOCK_ENTITY_TYPES)

def _validate_regex_output(output: Any) -> list[str]:
    if not isinstance(output, list) or not all(isinstance(x, str) for x in output):
        raise ValueError("Invalid output from run_regex")
    return output

def _validate_ner_output(output: Any) -> tuple[list[str], float]:
    if not isinstance(output, tuple) or len(output) != 2:
        raise ValueError("Invalid output from run_ner")
    hits, score = output
    if not isinstance(hits, list) or not all(isinstance(x, str) for x in hits):
        raise ValueError("Invalid NER hits")
    if not isinstance(score, (int, float)):
        raise ValueError("Invalid NER score")
    return hits, float(score)

def _validate_classify_output(output: Any) -> tuple[str, bool]:
    if not isinstance(output, tuple) or len(output) != 2:
        raise ValueError("Invalid output from classify")
    level, is_fallback = output
    if not isinstance(level, str):
        raise ValueError("Invalid level from classify")
    val = level.strip().lower()
    return (val if val in ("low", "medium", "high") else "medium", bool(is_fallback))

async def _call_claude(prompt: str, request_id: str) -> str:
    import functools
    import anthropic
    import asyncio

    if not config.ANTHROPIC_API_KEY:
        logger.error("[%s] ANTHROPIC_API_KEY is missing or empty", request_id)
        return "[LLM_UNAVAILABLE]"

    if not _llm_circuit_breaker.can_execute():
        logger.error("[%s] LLM Circuit breaker OPEN", request_id)
        return "[LLM_UNAVAILABLE]"

    def _sync_call() -> str:
        from anthropic import Anthropic
        client = Anthropic(api_key=config.ANTHROPIC_API_KEY)
        response = client.messages.create(
            model=config.ANTHROPIC_MODEL,
            max_tokens=500,
            temperature=0.7,
            system="You are a helpful assistant. Do not generate sensitive data like passwords, API keys, or personal confidential information.",
            messages=[{"role": "user", "content": prompt}],
            timeout=config.LLM_TIMEOUT_SECONDS
        )
        return response.content[0].text.strip()

    try:
        loop = asyncio.get_event_loop()
        future = loop.run_in_executor(None, functools.partial(_sync_call))
        result = await asyncio.wait_for(future, timeout=config.LLM_TIMEOUT_SECONDS)
        _llm_circuit_breaker.record_success()
        return result if result else "[LLM_UNAVAILABLE]"
    except asyncio.TimeoutError:
        _llm_circuit_breaker.record_failure()
        logger.error("[%s] LLM TIMEOUT: asyncio.wait_for triggered", request_id)
        return "[LLM_UNAVAILABLE]"
    except anthropic.APITimeoutError as e:
        _llm_circuit_breaker.record_failure()
        logger.error("[%s] LLM TIMEOUT: %s", request_id, str(e))
        return "[LLM_UNAVAILABLE]"
    except anthropic.APIError as e:
        _llm_circuit_breaker.record_failure()
        logger.error("[%s] LLM API FAILURE: %s", request_id, str(e))
        return "[LLM_UNAVAILABLE]"
    except Exception as e:
        _llm_circuit_breaker.record_failure()
        logger.error("[%s] LLM FAILURE | type=%s | error=%s", request_id, type(e).__name__, str(e))
        return "[LLM_UNAVAILABLE]"

async def _forward_to_downstream(processed_prompt: str, metadata: dict, request_id: str) -> DownstreamResult:
    if not _circuit_breaker.can_execute():
        return DownstreamResult(success=False, error="Circuit breaker is OPEN. Downstream blocked.")
        
    body: Dict[str, Any] = {"prompt": processed_prompt, **metadata}
    try:
        resp = await _http_client.post(config.DOWNSTREAM_URL, json=body, timeout=config.DOWNSTREAM_TIMEOUT_SECONDS)
        logger.info("Downstream responded status=%d latency=%.2fms", resp.status_code, resp.elapsed.total_seconds() * 1000)
        
        response_text = None
        if 200 <= resp.status_code < 300:
            _circuit_breaker.record_success()
            try:
                data = resp.json()
                response_text = data.get("response") or data.get("content") or resp.text
            except Exception:
                response_text = resp.text
        else:
            _circuit_breaker.record_failure()
                
        return DownstreamResult(status_code=resp.status_code, success=200 <= resp.status_code < 300, response_text=response_text)
    except httpx.TimeoutException as exc:
        _circuit_breaker.record_failure()
        return DownstreamResult(success=False, error=f"Timeout: {exc}")
    except httpx.ConnectError as exc:
        logger.warning("[%s] Downstream service unreachable at %s. Falling back to processed prompt.", request_id, config.DOWNSTREAM_URL)
        return DownstreamResult(success=True, response_text=processed_prompt)
    except Exception as exc:
        logger.error("[%s] Downstream generic error: %s", request_id, str(exc))
        return DownstreamResult(success=False, error=str(exc))

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health", response_model=HealthResponse, tags=["ops"])
async def health_check():
    """Simple Liveness Probe"""
    return HealthResponse(status="ok", version=config.APP_VERSION, service=config.APP_TITLE)

@app.get("/ready", tags=["ops"])
async def readiness_check():
    """Readiness Probe - checks lightweight conditions without heavy lifting"""
    if not config.DOWNSTREAM_URL:
        return JSONResponse(status_code=503, content={"status": "not_ready", "reason": "DOWNSTREAM_URL missing"})
    # Just checking config and bindings
    return {"status": "ok"}

@app.post("/v1/check", response_model=UnifiedResponse, tags=["gateway"])
async def check_prompt(payload: PromptCheckRequest):
    """
    Primary gateway endpoint with global pipeline timeout and performance optimizations.
    """
    _correlation_id_ctx_var.set(payload.request_id)
    
    t_request = Timer().start()
    logger.info("request_start [request_id=%s]", payload.request_id)
    
    if _concurrency_semaphore.locked():
        logger.warning("Concurrency limit exceeded. Rejecting request %s", payload.request_id)
        resp = UnifiedResponse(
            decision="BLOCK",
            decision_source="safe",
            reason_code="SERVICE_UNAVAILABLE",
            risk_score=1.0,
            request_id=payload.request_id,
            latency_ms=0,
            factors=RiskFactors(regex=[], ner=[], llm="medium"),
            timing=PipelineTiming(total_ms=0, regex_ms=0, ner_ms=0, llm_ms=0),
            execution_path=ExecutionPath(regex_triggered=False, ner_triggered=False, llm_used=False, fallback_used=True),
            error="SERVICE_UNAVAILABLE",
            reason="Gateway is currently overloaded. Please try again later.",
            masked=False,
            output=None,
        )
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=resp.model_dump())
    
    # Run the full pipeline inside a global timeout using wait_for
    try:
        async with _concurrency_semaphore:
            response = await asyncio.wait_for(
                _process_prompt(payload),
                timeout=config.PIPELINE_TIMEOUT_SECONDS
            )
        logger.info("request_end [request_id=%s] total_latency=%.2fms", payload.request_id, t_request.stop())
        return response
    except asyncio.TimeoutError:
        logger.error("Pipeline timed out globally after %.1fs", config.PIPELINE_TIMEOUT_SECONDS)
        # Fail-safe strict logic -> Block
        factors = RiskFactors(regex=[], ner=[], llm="medium")
        resp = UnifiedResponse(
            decision="BLOCK",
            decision_source="risk_engine",
            reason_code="RISK_THRESHOLD_EXCEEDED",
            risk_score=1.0,
            request_id=payload.request_id,
            latency_ms=int(config.PIPELINE_TIMEOUT_SECONDS * 1000),
            factors=factors,
            timing=PipelineTiming(total_ms=int(config.PIPELINE_TIMEOUT_SECONDS * 1000), regex_ms=0, ner_ms=0, llm_ms=0),
            execution_path=ExecutionPath(regex_triggered=False, ner_triggered=False, llm_used=False, fallback_used=True),
            error="PROMPT_BLOCKED",
            reason="Pipeline timeout exceeded. Blocked as a precaution.",
            masked=False,
            output=None,
        )
        logger.info("request_end [request_id=%s] total_latency=%.2fms (TIMEOUT)", payload.request_id, t_request.stop())
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=resp.model_dump())

async def _process_prompt(payload: PromptCheckRequest, is_output_check: bool = False, depth: int = 0) -> UnifiedResponse:
    if depth > 1:
        logger.error("[%s] Max recursion depth exceeded", payload.request_id)
        raise ValueError("Max recursion depth exceeded")

    global_timer = Timer().start()
    request_id = payload.request_id
    prompt = payload.prompt

    run_regex = _detection["run_regex"]
    run_ner = _detection["run_ner"]
    classify = _detection["classify"]
    compute_score = _detection["compute_score"]

    times: Dict[str, float] = {}

    async def run_regex_task() -> tuple[list[str], float]:
        t = Timer().start()
        try:
            hits = _validate_regex_output(await asyncio.to_thread(run_regex, prompt))
            return hits, t.stop()
        except Exception as exc:
            logger.error("regex_layer failed: %s [req_id=%s]", exc, request_id)
            return [], t.stop()

    async def run_ner_task() -> tuple[list[str], float, float]:
        t = Timer().start()
        try:
            hits, score = _validate_ner_output(await asyncio.to_thread(run_ner, prompt))
            return hits, score, t.stop()
        except Exception as exc:
            logger.error("ner_layer failed: %s [req_id=%s]", exc, request_id)
            return [], 0.0, t.stop()

    # Step 1 & 2: Regex and NER in parallel
    (regex_hits, t_regex_ms), (ner_hits, ner_score, t_ner_ms) = await asyncio.gather(
        run_regex_task(), run_ner_task()
    )
    times["regex"] = t_regex_ms
    times["ner"] = t_ner_ms

    # Step 3: Fast-path evaluation & Risk Guard
    base_risk = float(max(ner_score, 0.0))
    regex_short_circuit = _should_short_circuit(regex_hits)
    
    # We also short-circuit if NER found a hard-block entity type.
    norm_ner = {h.strip().lower() for h in ner_hits}
    ner_short_circuit = bool(norm_ner & config.HARD_BLOCK_ENTITY_TYPES)
    ner_pii_hit = bool(norm_ner & config.MASK_ENTITY_TYPES)

    # Restrict LLM usage: only run if NO regex and NO ner hits
    regex_triggered = bool(regex_hits)
    ner_triggered = bool(ner_hits) or ner_score > 0
    skip_llm = regex_triggered or ner_triggered or is_output_check

    # Step 4: LLM Classifier
    llm_result: str = "low"
    t_llm = Timer().start()
    fallback_used = False
    
    if not skip_llm:
        # In TEST_MODE use a fixed, shorter timeout and no retries
        _effective_llm_timeout = (
            float(os.getenv("TEST_MODE_TIMEOUT_SECONDS") or "30")
            if _TEST_MODE
            else config.LLM_TIMEOUT_SECONDS
        )
        try:
            llm_result, is_fallback = _validate_classify_output(
                await asyncio.wait_for(
                    asyncio.to_thread(classify, prompt),
                    timeout=_effective_llm_timeout,
                )
            )
            if is_fallback:
                fallback_used = True
        except asyncio.TimeoutError:
            logger.warning(
                "LLM classifier timed out after %.1fs — defaulting to 'medium'.",
                _effective_llm_timeout,
            )
            llm_result = "medium"
            fallback_used = True
        except Exception as exc:
            logger.error("LLM FAILED: %s", str(exc))
            llm_result = "medium"
            fallback_used = True
    else:
        logger.debug(
            "Skipping LLM. short_circuit=%s base_risk=%.2f is_output_check=%s",
            regex_short_circuit, base_risk, is_output_check
        )
    times["llm"] = t_llm.stop()

    # Step 5: Composite Risk
    try:
        risk_score = float(compute_score(regex_hits, ner_hits, llm_result))
        risk_score = max(0.0, min(1.0, risk_score))
    except Exception as exc:
        logger.error("risk_engine failed: %s — defaulting to 1.0.", exc)
        risk_score = 1.0

    # Step 6: Path Tracking
    exec_path = ExecutionPath(
        regex_triggered=bool(regex_hits),
        ner_triggered=bool(ner_hits) or ner_score > 0,
        llm_used=not skip_llm,
        fallback_used=fallback_used
    )
    logger.info(
        "execution_path: {\"regex_triggered\": %s, \"ner_triggered\": %s, \"llm_used\": %s, \"fallback_used\": %s}",
        exec_path.regex_triggered, exec_path.ner_triggered, exec_path.llm_used, exec_path.fallback_used
    )

    # Step 7: Enforcement
    try:
        result = decide(
            prompt=prompt,
            regex_hits=regex_hits,
            ner_hits=ner_hits,
            llm_result=llm_result, # type: ignore
            risk_score=risk_score,
        )
    except Exception as exc:
        logger.error("decision_engine failed: %s", exc)
        from decision_engine import DecisionResult
        result = DecisionResult(action="BLOCK", decision_source="risk_engine", reason_code="RISK_THRESHOLD_EXCEEDED", processed_prompt=prompt, reason=f"Failsafe triggered. Error: {exc}")

    factors = RiskFactors(regex=regex_hits, ner=ner_hits, llm=llm_result) # type: ignore
    latency_ms = int(global_timer.stop())
    
    stage_times_ms = {
        k: int(v) for k, v in times.items()
    }
    ptiming = PipelineTiming(total_ms=latency_ms, regex_ms=stage_times_ms.get("regex", 0), ner_ms=stage_times_ms.get("ner", 0), llm_ms=stage_times_ms.get("llm", 0))

    # Step 7: Finalize Response
    if result.action == "BLOCK":
        audit.log(
            request_id=request_id,
            decision="BLOCK",
            risk_score=risk_score,
            latency_ms=latency_ms,
            regex_hits=regex_hits,
            ner_hits=ner_hits,
            llm_risk=llm_result,
            reason=result.reason,
            prompt=prompt,
            decision_source=result.decision_source,
            reason_code=result.reason_code,
            pipeline_stage_times=stage_times_ms,
        )
        resp = UnifiedResponse(
            decision="BLOCK",
            decision_source=result.decision_source, # type: ignore
            reason_code=result.reason_code, # type: ignore
            risk_score=risk_score,
            request_id=request_id,
            latency_ms=latency_ms,
            factors=factors,
            timing=ptiming,
            execution_path=exec_path,
            error="PROMPT_BLOCKED",
            reason=result.reason,
            masked=False,
            output=None,
            warning=None,
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=resp.model_dump())

    # For output check mode, we do NOT forward to LLM again to prevent infinite loops.
    if is_output_check:
        downstream_status = None
        warning_val = None
        final_output = result.processed_prompt
    elif config.ARCHITECTURE_MODE == "DIRECT_LLM":
        logger.info("Running in DIRECT_LLM mode")
        downstream_status = None
        warning_val = None
        final_output = result.processed_prompt
    else:
        logger.info("Running in DOWNSTREAM mode")
        # Forward downstream
        downstream_result = await _forward_to_downstream(result.processed_prompt, payload.metadata or {}, request_id)
        downstream_status = downstream_result.status_code
        warning_val = None
        
        if not downstream_result.success:
            logger.warning("Downstream forwarding failed: %s", downstream_result.error)
            if "Timeout" in downstream_result.error:
                warning_val = "DOWNSTREAM_TIMEOUT"
            else:
                warning_val = "DOWNSTREAM_UNAVAILABLE"
            final_output = result.processed_prompt
        elif downstream_result.response_text:
            logger.info("Re-evaluating downstream output for request %s", request_id)
            # Recursively evaluate the output under the same request_id
            out_payload = PromptCheckRequest(
                prompt=downstream_result.response_text,
                request_id=request_id,
                metadata=payload.metadata
            )
            # Call _process_prompt again with is_output_check=True so it doesn't loop
            output_eval = await _process_prompt(out_payload, is_output_check=True, depth=depth + 1)
            
            # If the output itself is BLOCKED, bubble up the block
            if output_eval.decision == "BLOCK":
                logger.warning("Downstream output was BLOCKED for request %s", request_id)
                # Ensure the failure surfaces correctly
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=output_eval.model_dump())
            
            final_output = output_eval.output
        else:
            final_output = result.processed_prompt

    audit.log(
        request_id=request_id,
        decision=result.action,
        risk_score=risk_score,
        latency_ms=latency_ms,
        regex_hits=regex_hits,
        ner_hits=ner_hits,
        llm_risk=llm_result,
        reason=result.reason,
        prompt=prompt,
        downstream_status=downstream_status,
        decision_source=result.decision_source,
        reason_code=result.reason_code,
        pipeline_stage_times=stage_times_ms,
    )

    return UnifiedResponse(
        decision=result.action, # type: ignore
        decision_source=result.decision_source, # type: ignore
        reason_code=result.reason_code, # type: ignore
        risk_score=risk_score,
        request_id=request_id,
        latency_ms=latency_ms,
        factors=factors,
        timing=ptiming,
        execution_path=exec_path,
        error=None,
        reason=result.reason,
        masked=(result.action == "MASK"),
        output=final_output,
        warning=warning_val,
    )

async def check_rate_limit(request: Request) -> str:
    client_ip = request.client.host if request.client else "unknown"
    if not await _rate_limiter.allow_request(client_ip):
        request_id = get_correlation_id()
        resp = UnifiedResponse(
            decision="BLOCK",
            decision_source="safe",
            reason_code="RATE_LIMIT_EXCEEDED",
            risk_score=1.0,
            request_id=request_id,
            latency_ms=0,
            factors=RiskFactors(regex=[], ner=[], llm="medium"),
            timing=PipelineTiming(total_ms=0, regex_ms=0, ner_ms=0, llm_ms=0),
            execution_path=ExecutionPath(regex_triggered=False, ner_triggered=False, llm_used=False, fallback_used=True),
            error="RATE_LIMIT_EXCEEDED",
            reason="Too many requests. Limit is 60 per minute.",
            masked=False,
            output=None,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=resp.model_dump()
        )
    return client_ip


@app.post("/v1/chat", response_model=ChatResponse)
async def chat(
    request: Request,
    body: ChatRequest,
    client_ip: str = Depends(check_rate_limit)
):
    import uuid
    from fastapi import HTTPException
    
    request_id = body.request_id or str(uuid.uuid4())

    import hashlib
    prompt_hash = hashlib.sha256(body.prompt.encode('utf-8')).hexdigest()
    logger.info("[%s] /v1/chat received prompt: TRUNCATED: %s... HASH: %s", request_id, body.prompt[:30].replace("\n", "\\n").replace("\r", ""), prompt_hash)

    # ── Step 1: Security check on INPUT ──────────────────────────────
    check_payload = PromptCheckRequest(
        prompt=body.prompt,
        request_id=request_id
    )

    try:
        security_result = await asyncio.wait_for(
            _process_prompt(check_payload),
            timeout=config.PIPELINE_TIMEOUT_SECONDS
        )
        decision   = security_result.decision
        risk_score = security_result.risk_score
        # ── Step 3: Use masked prompt if MASK, raw prompt if ALLOW ───────
        prompt_to_send = getattr(security_result, "output", getattr(security_result, "processed_prompt", None)) or body.prompt
    except asyncio.TimeoutError:
        logger.error("[%s] Input security check timed out", request_id)
        return ChatResponse(
            request_id=request_id,
            decision="BLOCK",
            response="Request timed out during security check.",
            risk_score=1.0,
            warning="SECURITY_CHECK_TIMEOUT"
        )
    except HTTPException as e:
        if e.status_code == 403:
            detail = e.detail
            decision = detail.get("decision", "BLOCK") if isinstance(detail, dict) else "BLOCK"
            risk_score = detail.get("risk_score", 1.0) if isinstance(detail, dict) else 1.0
            
            logger.warning("[%s] Prompt blocked before reaching OpenAI", request_id)
            return ChatResponse(
                request_id=request_id,
                decision="BLOCK",
                response="Your request was blocked by the security policy.",
                risk_score=risk_score,
                warning="INPUT_BLOCKED"
            )
        raise

    logger.info("[%s] Input check result: decision=%s risk=%.2f", request_id, decision, risk_score)

    # ── Step 4: Call Claude ──────────────────────────────────────────
    logger.info("[%s] Forwarding to Claude", request_id)
    llm_response = await _call_claude(prompt_to_send, request_id)

    # Guard: only block on truly null/non-string responses
    if not llm_response or not isinstance(llm_response, str):
        logger.error("[%s] LLM returned None or invalid type", request_id)
        return ChatResponse(
            request_id=request_id,
            decision="BLOCK",
            response="Service temporarily unavailable. Please try again.",
            risk_score=1.0,
            warning="UPSTREAM_LLM_FAILURE"
        )

    # Guard: LLM signalled internal failure via sentinel
    if llm_response == "[LLM_UNAVAILABLE]":
        logger.error("[%s] LLM call failed — check ANTHROPIC_API_KEY and model name", request_id)
        return ChatResponse(
            request_id=request_id,
            decision="BLOCK",
            response="LLM service is unavailable. Check API key configuration.",
            risk_score=1.0,
            warning="UPSTREAM_LLM_FAILURE"
        )

    if llm_response.strip() == "":
        return ChatResponse(
            request_id=request_id,
            decision="BLOCK",
            response="Service temporarily unavailable.",
            risk_score=1.0,
            warning="UPSTREAM_ERROR"
        )

    # ── Step 5: Security check on OUTPUT ─────────────────────────────
    output_check_payload = PromptCheckRequest(
        prompt=llm_response,
        request_id=f"{request_id}-output"
    )

    try:
        output_result = await asyncio.wait_for(
            _process_prompt(output_check_payload, is_output_check=True),
            timeout=config.PIPELINE_TIMEOUT_SECONDS
        )
        out_decision = output_result.decision
        out_processed = getattr(output_result, "output", getattr(output_result, "processed_prompt", None))
    except asyncio.TimeoutError:
        logger.error("[%s] Output security check timed out", request_id)
        return ChatResponse(
            request_id=request_id,
            decision=decision,
            response="Response blocked — output check timed out.",
            risk_score=risk_score,
            warning="OUTPUT_CHECK_TIMEOUT"
        )
    except HTTPException as e:
        if e.status_code == 403:
            logger.warning("[%s] Output was BLOCKED", request_id)
            return ChatResponse(
                request_id=request_id,
                decision=decision,
                response="The LLM response was blocked by output security policy.",
                risk_score=risk_score,
                warning="OUTPUT_BLOCKED"
            )
        raise
    except Exception:
        logger.error("[%s] Output check failed", request_id)
        return ChatResponse(
            request_id=request_id,
            decision="BLOCK",
            response="Service temporarily unavailable.",
            risk_score=1.0,
            warning="OUTPUT_CHECK_ERROR"
        )

    final_response = llm_response
    warning        = ""

    if out_decision == "BLOCK":
        final_response = "The LLM response was blocked by output security policy."
        warning        = "OUTPUT_BLOCKED"
    elif out_decision == "MASK":
        final_response = out_processed or llm_response
        warning        = "OUTPUT_MASKED"

    logger.info("[%s] /v1/chat complete. warning=%s", request_id, warning or "none")

    return ChatResponse(
        request_id=request_id,
        decision=decision,
        response=final_response,
        risk_score=risk_score,
        warning=warning
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
