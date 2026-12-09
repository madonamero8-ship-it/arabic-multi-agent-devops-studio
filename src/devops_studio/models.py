"""Shared domain models, enums, budget governance, and bilingual utilities."""

from __future__ import annotations

import re
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    """Standardized security and quality finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class MergeGate(str, Enum):
    """Deterministic PR merge gate decisions issued by the Director agent."""

    APPROVE = "APPROVE"
    REQUEST_CHANGES = "REQUEST_CHANGES"
    BLOCK_SECURITY = "BLOCK_SECURITY"


SEVERITY_PENALTIES: Dict[str, int] = {
    Severity.CRITICAL.value: 35,
    Severity.HIGH.value: 18,
    Severity.MEDIUM.value: 8,
    Severity.LOW.value: 3,
    Severity.INFO.value: 0,
}

SEVERITY_ORDER: Dict[str, int] = {
    Severity.CRITICAL.value: 0,
    Severity.HIGH.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 3,
    Severity.INFO.value: 4,
}


ARABIC_CHAR_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF]")


def detect_language(text: str) -> str:
    """Detect whether input text is Arabic, English, or Bilingual."""
    if not text or not text.strip():
        return "en"
    arabic_chars = len(ARABIC_CHAR_RE.findall(text))
    latin_chars = len(re.findall(r"[A-Za-z]", text))
    if arabic_chars > 0 and latin_chars > 0:
        ratio = arabic_chars / max(arabic_chars + latin_chars, 1)
        if ratio >= 0.65:
            return "ar"
        if ratio <= 0.15:
            return "en"
        return "bilingual"
    return "ar" if arabic_chars > 0 else "en"


def estimate_tokens(text: str) -> int:
    """Fast deterministic token estimator (~4 chars/token for Latin, ~2.5 for Arabic)."""
    if not text:
        return 0
    arabic_chars = len(ARABIC_CHAR_RE.findall(text))
    other_chars = max(len(text) - arabic_chars, 0)
    return max(1, int(arabic_chars / 2.5 + other_chars / 4.0))


@dataclass
class AgentUsage:
    """Tracks token and USD cost consumption for a single agent run."""

    agent_name: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    duration_ms: float
    model_profile: str = "deterministic-static+policy-v1"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HandoffEvent:
    """Represents a live squad timeline handoff between specialized agents."""

    step: int
    agent: str
    role_en: str
    role_ar: str
    status: str  # PASSED | WARN | BLOCKED | COMPLETED
    summary_en: str
    summary_ar: str
    duration_ms: float
    tokens: int
    cost_usd: float
    timestamp_iso: str = field(
        default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class BudgetGovernor:
    """Token & cost budget controller ensuring predictable multi-agent spend.

    Uses transparent blended enterprise token pricing (default $0.002 / 1K input,
    $0.006 / 1K output) so teams can project and govern LLM/hybrid squad costs.
    """

    def __init__(
        self,
        max_budget_usd: float = 0.50,
        max_tokens: int = 120_000,
        input_cost_per_1k: float = 0.002,
        output_cost_per_1k: float = 0.006,
    ) -> None:
        self.max_budget_usd = max(0.01, float(max_budget_usd))
        self.max_tokens = max(1_000, int(max_tokens))
        self.input_cost_per_1k = input_cost_per_1k
        self.output_cost_per_1k = output_cost_per_1k
        self.records: List[AgentUsage] = []

    def record(
        self,
        agent_name: str,
        input_text: str,
        output_text: str,
        duration_ms: float,
        model_profile: str = "hybrid-static-ast+policy-v1",
    ) -> AgentUsage:
        in_tok = estimate_tokens(input_text)
        out_tok = estimate_tokens(output_text)
        cost = round(
            (in_tok / 1000.0) * self.input_cost_per_1k
            + (out_tok / 1000.0) * self.output_cost_per_1k,
            6,
        )
        usage = AgentUsage(
            agent_name=agent_name,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=cost,
            duration_ms=round(duration_ms, 2),
            model_profile=model_profile,
        )
        self.records.append(usage)
        return usage

    @property
    def total_input_tokens(self) -> int:
        return sum(r.input_tokens for r in self.records)

    @property
    def total_output_tokens(self) -> int:
        return sum(r.output_tokens for r in self.records)

    @property
    def total_tokens(self) -> int:
        return self.total_input_tokens + self.total_output_tokens

    @property
    def total_cost_usd(self) -> float:
        return round(sum(r.cost_usd for r in self.records), 6)

    @property
    def within_budget(self) -> bool:
        return (
            self.total_cost_usd <= self.max_budget_usd
            and self.total_tokens <= self.max_tokens
        )

    @property
    def utilization_pct(self) -> float:
        cost_pct = (self.total_cost_usd / self.max_budget_usd) * 100.0
        tok_pct = (self.total_tokens / self.max_tokens) * 100.0
        return round(min(100.0, max(cost_pct, tok_pct)), 2)

    def report(self) -> Dict[str, Any]:
        return {
            "max_budget_usd": self.max_budget_usd,
            "max_tokens": self.max_tokens,
            "total_input_tokens": self.total_input_tokens,
            "total_output_tokens": self.total_output_tokens,
            "total_tokens": self.total_tokens,
            "total_cost_usd": self.total_cost_usd,
            "remaining_budget_usd": round(
                max(0.0, self.max_budget_usd - self.total_cost_usd), 6
            ),
            "utilization_pct": self.utilization_pct,
            "within_budget": self.within_budget,
            "status": "OK" if self.within_budget else "BUDGET_EXCEEDED",
            "per_agent": [r.to_dict() for r in self.records],
        }


def detect_code_language(code: str, filename: Optional[str] = None) -> str:
    """Detect source code language (python, typescript, javascript)."""
    if filename:
        lower = filename.lower()
        if lower.endswith(".py"):
            return "python"
        if lower.endswith((".ts", ".tsx")):
            return "typescript"
        if lower.endswith((".js", ".jsx", ".mjs", ".cjs")):
            return "javascript"

    py_signals = len(
        re.findall(
            r"(?m)^\s*(def |class |import |from \w+ import |async def |@\w+)",
            code,
        )
    )
    ts_signals = len(
        re.findall(
            r"\b(interface |type \w+\s*=|:\s*(string|number|boolean|any|Record<))\b",
            code,
        )
    )
    js_signals = len(
        re.findall(
            r"\b(const |let |var |function |=>|document\.|window\.|require\(|module\.exports|innerHTML)\b",
            code,
        )
    )

    if py_signals >= max(ts_signals, js_signals) and py_signals > 0:
        return "python"
    if ts_signals > 0:
        return "typescript"
    if js_signals > 0:
        return "javascript"
    return "python"
