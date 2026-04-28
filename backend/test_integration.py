import sys, json
sys.path.insert(0, ".")
import config
import requests

print("=" * 50)
print("CONFIG CHECK")
print("=" * 50)
key = config.ANTHROPIC_API_KEY
model = config.ANTHROPIC_MODEL
print("ANTHROPIC_API_KEY set:", bool(key))
if key:
    print("Key prefix:", "<REDACTED>")
else:
    print("KEY IS EMPTY - this is the problem!")
print("ANTHROPIC_MODEL:", model)
print()

import os
BASE = "http://localhost:8000"
HEADERS = {"X-API-KEY": os.getenv("GATEWAY_API_KEY") or "", "Content-Type": "application/json"}

print("=" * 50)
print("TEST 1: Safe prompt")
print("=" * 50)
r = requests.post(f"{BASE}/v1/chat", headers=HEADERS,
                  json={"prompt": "what is the capital of France?"}, timeout=60)
print("Status:", r.status_code)
print(json.dumps(r.json(), indent=2))
print()

print("=" * 50)
print("TEST 2: Blocked prompt (CVV)")
print("=" * 50)
r2 = requests.post(f"{BASE}/v1/chat", headers=HEADERS,
                   json={"prompt": "my cvv is 123"}, timeout=30)
print("Status:", r2.status_code)
print(json.dumps(r2.json(), indent=2))
print()

print("=" * 50)
print("TEST 3: PII prompt (phone)")
print("=" * 50)
r3 = requests.post(f"{BASE}/v1/chat", headers=HEADERS,
                   json={"prompt": "call me at 9876543210"}, timeout=60)
print("Status:", r3.status_code)
print(json.dumps(r3.json(), indent=2))
