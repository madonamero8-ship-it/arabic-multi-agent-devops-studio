"""Arabic Multi-Agent DevOps Studio.

Autonomous Multi-Agent Software Engineering, OWASP Security Audit & QA Squad Studio
with Native JSON-RPC 2.0 MCP Server & Bilingual Arabic/English Explanations.

Built by Eng. Ibrahim Elghazaly
AI Solutions Lead @ ELARABY Group | Founder @ Learn AI Academy
https://tantajobs.com | https://tantajobs.com/for-agents | WhatsApp: +20 109 803 0332
"""

from .architect_agent import ArchitectAgent
from .models import BudgetGovernor, MergeGate, Severity
from .pr_reviewer_agent import PRReviewerAgent
from .qa_test_agent import QATestAgent
from .security_auditor_agent import SecurityAuditorAgent

__version__ = "1.0.0"
__author__ = "Eng. Ibrahim Elghazaly"
__organization__ = "Learn AI Academy"

__all__ = [
    "__version__",
    "__author__",
    "__organization__",
    "ArchitectAgent",
    "SecurityAuditorAgent",
    "QATestAgent",
    "PRReviewerAgent",
    "BudgetGovernor",
    "MergeGate",
    "Severity",
]
