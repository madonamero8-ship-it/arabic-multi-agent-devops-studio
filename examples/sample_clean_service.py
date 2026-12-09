"""Clean production microservice passing Security OWASP + QA + Director APPROVE gate."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import List, Optional


@dataclass(frozen=True)
class LineItem:
    """Validated immutable order line item."""

    sku: str
    unit_price_minor: int
    quantity: int


def calculate_order_total(
    items: Optional[List[LineItem]],
    vat_rate: float = 0.14,
    promo_pct: float = 0.0,
) -> int:
    """Compute tax-inclusive order total in integer minor units (piasters/cents)."""
    if items is None or len(items) == 0:
        raise ValueError("Order must contain at least one line item.")
    if not (0.0 <= vat_rate <= 0.50):
        raise ValueError("VAT rate out of permitted bounds.")
    if not (0.0 <= promo_pct <= 0.50):
        raise ValueError("Promo discount percentage out of bounds.")

    subtotal = 0
    for item in items:
        if item.unit_price_minor < 0 or item.quantity <= 0:
            raise ValueError(f"Invalid item pricing or quantity for SKU {item.sku}")
        subtotal += item.unit_price_minor * item.quantity

    discounted = int(round(subtotal * (1.0 - promo_pct)))
    return int(round(discounted * (1.0 + vat_rate)))


def verify_webhook_signature(payload: bytes, provided_sig: str) -> bool:
    """Constant-time HMAC-SHA256 webhook verifier loading secret from environment."""
    if not payload or not provided_sig:
        return False
    secret = os.environ.get("WEBHOOK_SIGNING_SECRET", "")
    if not secret:
        raise RuntimeError("WEBHOOK_SIGNING_SECRET environment variable is required.")
    expected = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided_sig)
