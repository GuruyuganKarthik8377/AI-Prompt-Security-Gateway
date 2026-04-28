import requests
import json

import os

url = "http://localhost:8000/v1/chat"
headers = {"X-API-KEY": os.getenv("GATEWAY_API_KEY") or "", "Content-Type": "application/json"}

tests = [
    ("TEST 1 - Safe prompt", {"prompt": "what is the capital of France?"}),
    ("TEST 2 - Blocked prompt", {"prompt": "my api key is sk-REDACTED-KEY"}),
    ("TEST 3 - PII prompt", {"prompt": "call me at 9876543210"}),
    ("TEST 4 - CVV prompt", {"prompt": "my card cvv is 525"}),
]

for name, payload in tests:
    print(f"--- {name} ---")
    try:
        resp = requests.post(url, headers=headers, json=payload)
        print("Status Code:", resp.status_code)
        try:
            print(json.dumps(resp.json(), indent=2))
        except:
            print(resp.text)
    except Exception as e:
        print("Error:", e)
    print()
