"""Shopping-agent checks: a (mock) e-commerce agent shops on its own and hands over its checkout report in an
AP2-style JSON (Intent Mandate = what the user allowed, Cart Mandates = one cart per shop). Before any money
moves, the guard checks that the report is logical against the user's mandate: budget, shops, kinds of
product, totals, payee accounts, delivery address, deadline, structure. Inside the limits carts are paid
automatically; over a limit or unusual -> a person decides; fraud (or over a limit AND unusual) -> blocked.
"""
from .guard import ShoppingGuard, check_report  # noqa: F401
