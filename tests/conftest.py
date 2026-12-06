"""Test-wide settings. The shopping AI check is off unless a test injects a fake model: no test may call a real LLM
API (cost, rate limits, keys in a developer's .env)."""
import os

os.environ["SHOP_AI_CHECK"] = "off"
