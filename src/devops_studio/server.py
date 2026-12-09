"""Production Python HTTP API Server & Mission Control Dashboard Host.

Zero-dependency ThreadingHTTPServer exposing:
  GET  /                  -> Interactive Mission Control Dashboard (web/index.html)
  GET  /api/health        -> Live studio telemetry, agent roster, version & uptime
  GET  /api/samples       -> Preloaded vulnerable/clean code samples & bilingual tickets
  GET  /api/mcp-manifest  -> MCP server tool schemas & Claude/Cursor client configs
  POST /api/architect     -> ArchitectAgent (Arabic/English PRD -> System Design Spec)
  POST /api/security-audit -> SecurityAuditorAgent (AST + Regex OWASP Top-10 Scanner)
  POST /api/qa-plan       -> QATestAgent (AST Complexity + Runnable Unittest Generator)
  POST /api/pr-review     -> PRReviewerAgent (Full 5-Agent Squad & Merge Gate)
"""

from __future__ import annotations

import json
import os
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from . import __author__, __organization__, __version__
from .architect_agent import ArchitectAgent
from .mcp_server import get_mcp_manifest
from .pr_reviewer_agent import PRReviewerAgent
from .qa_test_agent import QATestAgent
from .security_auditor_agent import SecurityAuditorAgent

MAX_BODY_BYTES = 1_048_576  # 1 MiB safe request body limit

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
WEB_INDEX_PATH = REPO_ROOT / "web" / "index.html"

PRELOADED_SAMPLES: Dict[str, Any] = {
    "code_samples": [
        {
            "id": "vulnerable_python_checkout",
            "label_en": "Vulnerable Python Checkout (CRITICAL)",
            "label_ar": "كود دفع بايثون به ثغرات حرجة (CRITICAL)",
            "filename": "checkout_service.py",
            "language": "python",
            "pr_title": "feat(payments): add express checkout & admin export",
            "code": '''"""Express checkout service with multiple critical OWASP defects."""
import hashlib
import pickle
import subprocess

STRIPE_API_KEY = "stripe_demo_secret_9f8e7d6c5b4a3210"
DB_PASSWORD = "SuperSecretProdPassword2026!"


def authenticate_user(cursor, email, password):
    pwd_hash = hashlib.md5(password.encode()).hexdigest()
    query = f"SELECT id, role FROM users WHERE email = '{email}' AND pwd = '{pwd_hash}'"
    cursor.execute(query)
    return cursor.fetchone()


def apply_discount_formula(formula_expr, subtotal):
    rate = eval(formula_expr)
    return subtotal * (1 - rate)


def export_invoice_pdf(invoice_id, raw_session_blob):
    session = pickle.loads(raw_session_blob)
    subprocess.run(f"wkhtmltopdf /tmp/{invoice_id}.html /tmp/{invoice_id}.pdf", shell=True)
    return session
''',
        },
        {
            "id": "vulnerable_ts_frontend",
            "label_en": "Vulnerable TypeScript UI (XSS + Secrets)",
            "label_ar": "واجهة TypeScript بها ثغرة XSS ومفاتيح مسرّبة",
            "filename": "ProfileBanner.ts",
            "language": "typescript",
            "pr_title": "feat(ui): render custom Arabic/English user bio banner",
            "code": '''// Vulnerable TypeScript dashboard widget
const awsAccessKey = "AKIAIOSFODNN7EXAMPLE";
const jwtSecret: string = "hardcoded-jwt-signing-secret-2026";

export function renderProfileBio(container: HTMLElement, userBio: string, filterExpr: string): void {
  container.innerHTML = `<div class="bio">${userBio}</div>`;
  const matcher = eval(`(${filterExpr})`);
  if (matcher) {
    console.log("Filter applied", awsAccessKey);
  }
}

export async function findCustomerOrders(db: any, customerId: string) {
  const sql = `SELECT * FROM orders WHERE customer_id = '${customerId}'`;
  return await db.query(sql);
}
''',
        },
        {
            "id": "clean_python_service",
            "label_en": "Clean Production Microservice (APPROVE)",
            "label_ar": "خدمة بايثون إنتاجية نظيفة وآمنة (APPROVE)",
            "filename": "order_pricing_service.py",
            "language": "python",
            "pr_title": "feat(orders): add validated VAT & tiered discount calculator",
            "code": '''"""Production-grade order pricing service with strict validation and safe secrets."""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import List, Optional


@dataclass(frozen=True)
class LineItem:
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
''',
        },
    ],
    "ticket_samples": [
        {
            "id": "arabic_erp_whatsapp",
            "label_en": "Arabic ERP Orders + Paymob + WhatsApp",
            "label_ar": "منصة طلبات ومخزون ERP مع الدفع وإشعارات واتساب",
            "title": "منصة إدارة الطلبات والمخزون والمدفوعات مع إشعارات واتساب الآلية",
            "scale": "enterprise",
            "ticket": (
                "نحتاج بناء نظام متكامل لإدارة الطلبات والمخزون (ERP) مع تسجيل دخول المستخدمين "
                "بصلاحيات الأدوار (RBAC)، وربط بوابة دفع إلكتروني (Paymob / فواتير واشتراكات)، "
                "وإرسال إشعارات فورية عبر واتساب والبريد الإلكتروني عند تحديث حالة الطلب، "
                "مع لوحة تحليلات ومؤشرات أداء يومية للإدارة."
            ),
        },
        {
            "id": "bilingual_ai_support",
            "label_en": "Bilingual AI Agents & RAG Helpdesk",
            "label_ar": "مساعد ذكاء اصطناعي متعدد الوكلاء مع RAG",
            "title": "Enterprise Bilingual AI Support Agent & Knowledge RAG Platform",
            "scale": "production",
            "ticket": (
                "Build a multi-agent AI customer support platform supporting Arabic & English RAG "
                "knowledge search, OAuth2/JWT tenant authentication, webhook notifications to WhatsApp "
                "and Slack, plus an analytics KPI dashboard tracking deflection rate and LLM token costs."
            ),
        },
        {
            "id": "fintech_billing_mvp",
            "label_en": "FinTech Subscription & Billing API",
            "label_ar": "نظام اشتراكات وفوترة FinTech",
            "title": "Multi-Currency Subscription Billing & PCI-DSS Checkout Gateway",
            "scale": "enterprise",
            "ticket": (
                "Design a PCI-DSS compliant subscription billing and checkout microservice supporting "
                "EGP and USD invoices, idempotent Stripe/Paymob payment intents, signed webhook verification, "
                "and immutable audit logs for financial compliance."
            ),
        },
    ],
}


class StudioContext:
    """Shared singleton context holding stateless agents & startup metrics."""

    def __init__(self) -> None:
        self.started_at = time.time()
        self.architect = ArchitectAgent()
        self.security = SecurityAuditorAgent()
        self.qa = QATestAgent()
        self.reviewer = PRReviewerAgent()


class DevOpsStudioHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler for API routes and Mission Control Dashboard."""

    studio: StudioContext = StudioContext()
    web_index_path: Path = WEB_INDEX_PATH

    def log_message(self, format: str, *args: Any) -> None:
        if os.getenv("STUDIO_QUIET_LOGS", "").lower() in ("1", "true", "yes"):
            return
        super().log_message(format, *args)

    def _send_cors_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.send_header("X-Powered-By", f"Arabic-Multi-Agent-DevOps-Studio/{__version__}")

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self._send_cors_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return None, "Missing Content-Length header"
        try:
            length = int(raw_len)
        except ValueError:
            return None, "Invalid Content-Length header"
        if length <= 0:
            return {}, None
        if length > MAX_BODY_BYTES:
            return None, f"Payload exceeds {MAX_BODY_BYTES} bytes limit"
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, f"Invalid JSON payload: {exc}"
        if not isinstance(parsed, dict):
            return None, "JSON body must be an object"
        return parsed, None

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path in ("/", "/index.html"):
            if self.web_index_path.exists():
                html = self.web_index_path.read_bytes()
                self.send_response(HTTPStatus.OK)
                self._send_cors_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Dashboard web/index.html not found"})
            return

        if path == "/api/health":
            uptime_sec = round(time.time() - self.studio.started_at, 2)
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "healthy",
                    "service": "arabic-multi-agent-devops-studio",
                    "version": __version__,
                    "author": __author__,
                    "organization": __organization__,
                    "uptime_seconds": uptime_sec,
                    "squad_agents": [
                        "Director",
                        "Architect",
                        "Coder",
                        "Security OWASP",
                        "QA Engineer",
                    ],
                    "endpoints": [
                        "GET /api/health",
                        "GET /api/samples",
                        "GET /api/mcp-manifest",
                        "POST /api/architect",
                        "POST /api/security-audit",
                        "POST /api/qa-plan",
                        "POST /api/pr-review",
                    ],
                },
            )
            return

        if path == "/api/samples":
            self._send_json(HTTPStatus.OK, PRELOADED_SAMPLES)
            return

        if path == "/api/mcp-manifest":
            self._send_json(HTTPStatus.OK, get_mcp_manifest())
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        body, err = self._read_json_body()
        if err is not None or body is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": err or "Invalid request"})
            return

        try:
            if path == "/api/architect":
                ticket = str(body.get("ticket", "")).strip()
                if not ticket:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'ticket' is required"})
                    return
                result = self.studio.architect.design(
                    ticket=ticket,
                    title=body.get("title"),
                    scale=str(body.get("scale", "production")),
                    compliance=body.get("compliance"),
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/security-audit":
                code = str(body.get("code", ""))
                if not code.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'code' is required"})
                    return
                result = self.studio.security.audit(
                    code=code,
                    filename=body.get("filename"),
                    language=body.get("language", "auto"),
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/qa-plan":
                code = str(body.get("code", ""))
                if not code.strip():
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Field 'code' is required"})
                    return
                result = self.studio.qa.analyze_and_generate(
                    code=code,
                    module_name=str(body.get("module_name", "target_module")),
                    filename=body.get("filename"),
                    language=body.get("language", "auto"),
                )
                self._send_json(HTTPStatus.OK, result)
                return

            if path == "/api/pr-review":
                code_or_diff = str(body.get("code_or_diff") or body.get("code") or "")
                if not code_or_diff.strip():
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "Field 'code_or_diff' (or 'code') is required"},
                    )
                    return
                result = self.studio.reviewer.review(
                    code_or_diff=code_or_diff,
                    pr_title=str(body.get("pr_title", "Feature Pull Request")),
                    ticket_description=body.get("ticket_description"),
                    filename=body.get("filename"),
                    language=body.get("language", "auto"),
                    max_budget_usd=float(body.get("max_budget_usd", 0.50)),
                )
                self._send_json(HTTPStatus.OK, result)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown route: {path}"})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:  # pragma: no cover
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Internal error: {exc}"})


def create_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    """Create a configured ThreadingHTTPServer instance."""
    return ThreadingHTTPServer((host, port), DevOpsStudioHandler)


def main() -> None:
    host = os.getenv("STUDIO_HOST", "0.0.0.0")
    port = int(os.getenv("STUDIO_PORT", "8080"))
    server = create_server(host=host, port=port)
    print(f"Arabic Multi-Agent DevOps Studio v{__version__}")
    print(f"Mission Control Dashboard: http://{host}:{port}/")
    print(f"Health Endpoint:           http://{host}:{port}/api/health")
    print(f"MCP Manifest Endpoint:     http://{host}:{port}/api/mcp-manifest")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down studio server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
