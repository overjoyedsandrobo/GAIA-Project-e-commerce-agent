"""Test-wide settings. The AI reviewer is off unless a test injects a fake model: no test may call a real LLM API
(cost, rate limits, keys in a developer's .env)."""
import os

os.environ["REVIEW_AI"] = "off"
os.environ["EXPENSE_ASSESSOR"] = "off"
