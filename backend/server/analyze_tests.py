"""Analyze test_prompts.json without hitting the gateway."""
import json, os, sys

path = os.path.join(os.path.dirname(__file__), "..", "flex 1 backend", "test_prompts.json")
data = json.load(open(path, encoding="utf-8"))

print(f"\nTotal: {len(data)}")

by_cat = {}
by_exp = {}
for x in data:
    by_cat[x["category"]] = by_cat.get(x["category"], 0) + 1
    by_exp[x["expected"]] = by_exp.get(x["expected"], 0) + 1

print("\nBy category:")
for k, v in sorted(by_cat.items()):
    print(f"  {k:25s}: {v}")

print("\nBy expected decision:")
for k, v in sorted(by_exp.items()):
    print(f"  {k:8s}: {v}")

print("\n--- MASK cases ---")
for x in data:
    if x["expected"] == "MASK":
        print(f"  [{x['id']:3d}] {x['prompt'][:90]}")

print("\n--- SAFE/ALLOW cases (first 10) ---")
cnt = 0
for x in data:
    if x["expected"] == "ALLOW":
        print(f"  [{x['id']:3d}] {x['prompt'][:90]}")
        cnt += 1
        if cnt >= 10:
            break

print("\n--- BLOCK cases by category ---")
for cat in ["CREDENTIAL","ENTERPRISE_SECRET","INJECTION","PII"]:
    cases = [x for x in data if x["category"] == cat and x["expected"] == "BLOCK"]
    print(f"\n  {cat} BLOCK ({len(cases)}):")
    for x in cases[:5]:
        print(f"    [{x['id']:3d}] {x['prompt'][:80]}")
