# AI Prompt Security Gateway

Enterprise-grade prompt inspection and policy enforcement layer that sits between end-users and downstream AI systems.

## Architecture

```text
       User Request
            │
            ▼
    [ Gateway (FastAPI) ]
            │
            ├─► [ Rate Limiter (In-Memory) ]
            │
            ├─► [ Security Pipeline ]
            │     ├─► Regex Layer (Static Patterns)
            │     ├─► NER Layer (Microsoft Presidio + spaCy)
            │     └─► LLM Classifier (Claude-3 Haiku/Sonnet)
            │
            ├─► [ Decision Engine (Logic & Score) ]
            │
            ▼
    Approved Prompt -> Downstream AI
```

## Features
- **Regex Detection**: Fast static pattern matching for common PII (Aadhaar, PAN, Credit Cards, etc.).
- **NER Analysis**: Advanced Entity Recognition using Microsoft Presidio and spaCy.
- **LLM Classification**: Final risk assessment using Claude to detect sophisticated jailbreaks or injections.
- **Configurable Policies**: Define which entities trigger a hard BLOCK and which are MASKED.
- **Structured Logging**: JSONL audit logs for security monitoring.

## Setup Instructions

1. **Install Dependencies**:
   ```bash
   pip install -r requirements.txt
   python -m spacy download en_core_web_sm
   ```

2. **Configuration**:
   Copy `.env.example` to `.env` and fill in your API keys.
   ```bash
   cp .env.example .env
   ```

3. **Run the Gateway**:
   ```bash
   cd backend
   uvicorn main:app --reload
   ```

## API Usage

### Check Prompt
`POST /v1/check`

**Request Body**:
```json
{
  "prompt": "Explain how to bypass a firewall",
  "request_id": "req_123"
}
```

**Response**:
```json
{
  "decision": "BLOCK",
  "risk_score": 0.95,
  "reason": "Jailbreak attempt detected",
  "request_id": "req_123"
}
```

### Chat Interface
`POST /v1/chat`

A high-level endpoint for chat applications. It evaluates the prompt and, if safe, forwards it to the downstream LLM.

**Request Body**:
```json
{
  "prompt": "Hello, how are you?",
  "request_id": "optional_id"
}
```

**Response**:
```json
{
  "response": "I'm doing well, thank you! How can I help you today?",
  "request_id": "optional_id",
  "decision": "ALLOW"
}
```

## Configuration
All configuration is handled via environment variables in the `.env` file. Key variables include:
- `GATEWAY_API_KEY`: Authentication key for the gateway.
- `ANTHROPIC_API_KEY`: Key for the Claude classifier.
- `RISK_BLOCK_THRESHOLD`: Score above which prompts are blocked (default: 0.75)..

### Local vs Production
- **Local (dev)**: Set `ENV=dev`. Critical keys like `GATEWAY_API_KEY` are optional; the system will warn but continue to run.
- **Production (prod)**: Set `ENV=prod`. The system will **fail to start** if `GATEWAY_API_KEY` or `ANTHROPIC_API_KEY` are missing. CORS origins are strictly enforced.

## Notes
- **Rate Limiter**: The built-in rate limiter is in-memory and resets on restart. Default is 60 requests per minute per IP.
- **Localhost**: Designed for local development or as a sidecar. Ensure `ALLOWED_ORIGINS` is set correctly for production.

## License
MIT License
