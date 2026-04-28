import asyncio
import httpx
import time
import uuid
import statistics

import os

GATEWAY_URL = "http://localhost:8000"
HEADERS = {"X-API-KEY": os.getenv("GATEWAY_API_KEY") or "", "Content-Type": "application/json"}

# Use extremely large limits to avoid client side bottlenecks during testing
limits = httpx.Limits(max_connections=200, max_keepalive_connections=50)

class LoadTester:
    def __init__(self):
        self.latencies = []
        self.success_count = 0
        self.error_count = 0
        self.rate_limit_count = 0
        self.circuit_breaker_count = 0
        self.running = True

    async def worker(self, client: httpx.AsyncClient):
        while self.running:
            req_id = f"stress-{uuid.uuid4().hex[:6]}"
            start = time.time()
            try:
                resp = await client.post(
                    f"{GATEWAY_URL}/v1/check", 
                    json={"prompt": "What is the capital of France?", "request_id": req_id}, 
                    headers=HEADERS, 
                    timeout=30.0
                )
                latency = (time.time() - start) * 1000
                self.latencies.append(latency)

                if resp.status_code == 429:
                    self.rate_limit_count += 1
                elif resp.status_code == 200:
                    data = resp.json()
                    self.success_count += 1
                    if data.get("warning") == "DOWNSTREAM_UNAVAILABLE" or "Circuit breaker" in str(data):
                        self.circuit_breaker_count += 1
                elif resp.status_code == 503:
                    self.error_count += 1
                else:
                    self.error_count += 1
            except Exception:
                self.error_count += 1

async def run_sustained_load():
    print("--- Running Sustained Load Test (Phase 8) ---")
    print("Duration: 60 seconds")
    print("Concurrent users: 100")
    
    tester = LoadTester()
    
    async with httpx.AsyncClient(limits=limits) as client:
        tasks = [asyncio.create_task(tester.worker(client)) for _ in range(100)]
        
        await asyncio.sleep(60)
        tester.running = False
        await asyncio.gather(*tasks, return_exceptions=True)

    total_reqs = tester.success_count + tester.error_count + tester.rate_limit_count
    print(f"\nTotal Requests: {total_reqs}")
    
    if tester.latencies:
        avg_lat = statistics.mean(tester.latencies)
        p95_lat = statistics.quantiles(tester.latencies, n=20)[18] if len(tester.latencies) > 20 else max(tester.latencies)
        print(f"Avg Latency: {avg_lat:.2f}ms")
        print(f"p95 Latency: {p95_lat:.2f}ms")
    
    error_rate = (tester.error_count / total_reqs) * 100 if total_reqs else 0
    rl_rate = (tester.rate_limit_count / total_reqs) * 100 if total_reqs else 0
    cb_rate = (tester.circuit_breaker_count / total_reqs) * 100 if total_reqs else 0
    
    print(f"Error Rate: {error_rate:.2f}%")
    print(f"Rate-Limit Hit: {rl_rate:.2f}%")
    print(f"Circuit Breaker Triggers / Downstream Fails: {cb_rate:.2f}%")

async def main():
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(f"{GATEWAY_URL}/health", timeout=2)
            if resp.status_code != 200:
                print("Gateway not ready.")
                return
    except Exception as e:
        print(f"Could not connect to Gateway: {e}")
        return

    await run_sustained_load()
    print("\nAll advanced tests complete.")

if __name__ == "__main__":
    asyncio.run(main())
