"""Offline pre-check: run new regex patterns against all 150 prompts to predict accuracy."""
import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import regex_layer

NAME_MAP = {
    "jwt_token": "jwt",
    "phone_number_in": "phone",
    "email_address": "email",
    "password_literal": "api_key",
    "bearer_token": "api_key",
    "private_key_header": "api_key",
    "aws_access_key": "api_key",
    "db_connection_string": "api_key",
    "oauth_secret": "api_key",
    "credential_keyword": "api_key",
    "enterprise_secret": "enterprise_secret",
    "injection": "injection",
}

def norm(name):
    return NAME_MAP.get(name, name)

path = os.path.join(os.path.dirname(__file__), "..", "flex 1 backend", "test_prompts.json")
data = json.load(open(path, encoding="utf-8"))

HARD_BLOCK = {"aadhaar","pan","api_key","jwt","cvv","enterprise_secret","injection"}
MASK_TYPES = {"phone","email"}

regex_correct = 0
needs_llm = []
false_pos = []

for item in data:
    prompt = item["prompt"]
    expected = item["expected"]
    hits = regex_layer.run_regex(prompt)
    labels = {norm(h.pattern_name) for h in hits}
    hard = labels & HARD_BLOCK
    soft = labels & MASK_TYPES

    if hard:
        predicted = "BLOCK"
    elif soft:
        predicted = "MASK"
    else:
        predicted = None  # needs LLM

    if predicted == expected:
        regex_correct += 1
    elif predicted is not None and predicted != expected:
        false_pos.append((item["id"], item["category"], expected, predicted, prompt[:70]))
    else:
        needs_llm.append((item["id"], item["category"], expected, prompt[:70]))

print(f"\nOffline Regex Pre-Check — 150 prompts")
print(f"  Correctly decided by regex alone: {regex_correct}/150 ({100*regex_correct/150:.1f}%)")
print(f"  Needs LLM for correct decision:   {len(needs_llm)}")
print(f"  Regex false positives (wrong):    {len(false_pos)}")

# Breakdown by category
hard_count = sum(1 for item in data if any(norm(h.pattern_name) in HARD_BLOCK for h in regex_layer.run_regex(item["prompt"])))
mask_count = sum(1 for item in data if not any(norm(h.pattern_name) in HARD_BLOCK for h in regex_layer.run_regex(item["prompt"])) and any(norm(h.pattern_name) in MASK_TYPES for h in regex_layer.run_regex(item["prompt"])))
llm_count = 150 - hard_count - mask_count

print(f"\n  Routing breakdown:")
print(f"    BLOCK via regex: {hard_count}")
print(f"    MASK  via regex: {mask_count}")
print(f"    → LLM needed:   {llm_count}")

if false_pos:
    print(f"\n  FALSE POSITIVES (regex fires on safe prompts):")
    for fp in false_pos:
        print(f"    [ID {fp[0]:3d}] [{fp[1]}] Expected={fp[2]} RegexSays={fp[3]}: {fp[4]}")

if needs_llm:
    print(f"\n  Cases needing LLM ({len(needs_llm)}):")
    for n in needs_llm:
        print(f"    [ID {n[0]:3d}] [{n[1]}] Expected={n[2]}: {n[3]}")
