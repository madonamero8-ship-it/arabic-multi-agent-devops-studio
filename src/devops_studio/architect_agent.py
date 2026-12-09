"""Architect Agent — Bilingual Arabic/English PRD & Feature Ticket to System Design Spec.

Transforms raw Arabic, English, or bilingual product tickets/PRDs into production
System Design Specifications including:
- Domain-aware database schema entities & relationships
- Versioned REST API contracts with auth & rate limits
- Microservice / modular component architecture
- Valid Mermaid `flowchart TB` system architecture diagram
- Technical & security risk register with bilingual EN/AR mitigations
- Story-point / engineering complexity & delivery effort estimation
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .models import BudgetGovernor, detect_language


@dataclass
class DomainBlueprint:
    """Reusable enterprise architecture capability module matched from PRD text."""

    key: str
    label_en: str
    label_ar: str
    keywords: Tuple[str, ...]
    component_id: str
    component_name: str
    component_stack: str
    responsibility_en: str
    responsibility_ar: str
    entities: List[Dict[str, Any]]
    apis: List[Dict[str, Any]]
    risks: List[Dict[str, Any]]
    story_points: int
    needs_queue: bool = False
    needs_cache: bool = False
    needs_vector_db: bool = False
    external_integrations: Tuple[str, ...] = ()


DOMAIN_BLUEPRINTS: List[DomainBlueprint] = [
    DomainBlueprint(
        key="auth",
        label_en="Identity, Authentication & RBAC",
        label_ar="الهوية والصلاحيات والتحقق من المستخدمين",
        keywords=(
            "auth", "login", "signup", "jwt", "oauth", "sso", "rbac", "role",
            "permission", "tenant", "user", "account", "otp", "mfa",
            "تسجيل", "دخول", "صلاحيات", "مستخدم", "مستخدمين", "حساب", "أمان", "مصادقة",
        ),
        component_id="AuthService",
        component_name="Identity & RBAC Service",
        component_stack="Python / FastAPI + OAuth2/JWT + Argon2id",
        responsibility_en="Handles tenant-scoped authentication, RBAC policies, token rotation, and audit trails.",
        responsibility_ar="إدارة تسجيل الدخول، صلاحيات الأدوار (RBAC)، تدوير التوكن، وسجل التدقيق الأمني.",
        entities=[
            {
                "name": "users",
                "primary_key": "id (UUID)",
                "columns": [
                    "id UUID PK",
                    "tenant_id UUID INDEX",
                    "email VARCHAR(255) UNIQUE NOT NULL",
                    "password_hash TEXT NOT NULL",
                    "role VARCHAR(32) NOT NULL",
                    "mfa_enabled BOOLEAN DEFAULT FALSE",
                    "created_at TIMESTAMPTZ NOT NULL",
                ],
                "relationships": ["N:1 tenants", "1:N audit_logs"],
            },
            {
                "name": "refresh_tokens",
                "primary_key": "id (UUID)",
                "columns": [
                    "id UUID PK",
                    "user_id UUID FK(users.id)",
                    "token_hash VARCHAR(128) UNIQUE",
                    "expires_at TIMESTAMPTZ NOT NULL",
                    "revoked_at TIMESTAMPTZ NULL",
                ],
                "relationships": ["N:1 users"],
            },
        ],
        apis=[
            {
                "method": "POST",
                "path": "/api/v1/auth/login",
                "auth": "Public (Rate-Limited 10/min)",
                "request": {"email": "string", "password": "string", "otp_code": "string?"},
                "response": {"access_token": "jwt", "refresh_token": "string", "expires_in": 900},
                "status_codes": [200, 401, 429],
            },
            {
                "method": "GET",
                "path": "/api/v1/auth/me",
                "auth": "Bearer JWT",
                "request": {},
                "response": {"id": "uuid", "email": "string", "role": "string", "permissions": ["string"]},
                "status_codes": [200, 401],
            },
        ],
        risks=[
            {
                "id": "RISK-AUTH-01",
                "severity": "HIGH",
                "title_en": "Credential stuffing & brute-force token abuse",
                "title_ar": "هجمات تخمين كلمات المرور وإساءة استخدام التوكن",
                "mitigation_en": "Enforce Argon2id hashing, sliding-window Redis rate limits, short-lived JWTs (15m), and refresh token rotation.",
                "mitigation_ar": "استخدام تشفير Argon2id، تحديد معدل المحاولات عبر Redis، وتوكن قصير العمر (15 دقيقة) مع تدوير تلقائي.",
            }
        ],
        story_points=5,
        needs_cache=True,
    ),
    DomainBlueprint(
        key="payments",
        label_en="Payments, Billing & Checkout",
        label_ar="المدفوعات والفواتير وبوابة الدفع",
        keywords=(
            "payment", "pay", "checkout", "stripe", "paymob", "fawry", "invoice",
            "billing", "subscription", "wallet", "refund", "transaction", "pricing",
            "دفع", "مدفوعات", "فاتورة", "فواتير", "اشتراك", "اشتراكات", "محفظة", "بوابة دفع", "استرداد",
        ),
        component_id="PaymentService",
        component_name="Billing & Payment Orchestrator",
        component_stack="Python / FastAPI + Idempotency Keys + Webhook Verifier",
        responsibility_en="Executes idempotent payment intents, verifies signed PSP webhooks, and maintains double-entry ledger records.",
        responsibility_ar="معالجة عمليات الدفع باستخدام مفاتيح منع التكرار (Idempotency)، التحقق من توقيع الويب هوك، وحفظ قيود دفتر الأستاذ.",
        entities=[
            {
                "name": "invoices",
                "primary_key": "id (UUID)",
                "columns": [
                    "id UUID PK",
                    "customer_id UUID INDEX",
                    "amount_minor BIGINT NOT NULL",
                    "currency CHAR(3) NOT NULL",
                    "status VARCHAR(24) NOT NULL",
                    "idempotency_key VARCHAR(128) UNIQUE",
                    "created_at TIMESTAMPTZ NOT NULL",
                ],
                "relationships": ["1:N payment_transactions"],
            },
            {
                "name": "payment_transactions",
                "primary_key": "id (UUID)",
                "columns": [
                    "id UUID PK",
                    "invoice_id UUID FK(invoices.id)",
                    "provider VARCHAR(32) NOT NULL",
                    "provider_ref VARCHAR(128) UNIQUE",
                    "status VARCHAR(24) NOT NULL",
                    "settled_at TIMESTAMPTZ NULL",
                ],
                "relationships": ["N:1 invoices"],
            },
        ],
        apis=[
            {
                "method": "POST",
                "path": "/api/v1/payments/checkout",
                "auth": "Bearer JWT + Idempotency-Key Header",
                "request": {"invoice_id": "uuid", "currency": "EGP|USD", "payment_method": "card|wallet"},
                "response": {"transaction_id": "uuid", "checkout_url": "string", "status": "pending"},
                "status_codes": [201, 400, 409, 422],
            },
            {
                "method": "POST",
                "path": "/api/v1/payments/webhooks/psp",
                "auth": "HMAC-SHA256 Webhook Signature",
                "request": {"event_id": "string", "type": "payment.succeeded", "data": "object"},
                "response": {"received": True},
                "status_codes": [200, 400, 401],
            },
        ],
        risks=[
            {
                "id": "RISK-PAY-01",
                "severity": "CRITICAL",
                "title_en": "Double charging & unsigned webhook spoofing",
                "title_ar": "الخصم المزدوج وتزوير إشعارات بوابة الدفع (Webhooks)",
                "mitigation_en": "Require unique Idempotency-Key per checkout, store amounts in integer minor units, and verify HMAC signatures with constant-time compare.",
                "mitigation_ar": "إلزام مفتاح Idempotency فريد لكل عملية، تخزين المبالغ بوحدة القروش (Integer)، والتحقق من توقيع HMAC باستخدام مقارنة ثابتة الزمن.",
            }
        ],
        story_points=8,
        needs_queue=True,
        needs_cache=True,
        external_integrations=("PaymentGateway",),
    ),
    DomainBlueprint(
        key="orders_erp",
        label_en="Orders, Inventory & ERP Workflow",
        label_ar="إدارة الطلبات والمخزون وعمليات الـ ERP",
        keywords=(
            "order", "cart", "inventory", "stock", "warehouse", "erp", "product",
            "catalog", "shipment", "delivery", "ecommerce", "e-commerce", "store", "sku",
            "طلب", "طلبات", "مخزون", "مخازن", "منتج", "منتجات", "شحن", "توصيل", "متجر", "سلة",
        ),
        component_id="OrderErpService",
        component_name="Order & Inventory State Machine",
        component_stack="Python / FastAPI + PostgreSQL Optimistic Locking",
        responsibility_en="Manages order lifecycle transitions, atomic inventory reservation, and ERP synchronization.",
        responsibility_ar="إدارة دورة حياة الطلبات، حجز المخزون بشكل ذري لمنع البيع الزائد، والمزامنة مع نظام ERP.",
        entities=[
            {
                "name": "orders",
                "primary_key": "id (UUID)",
                "columns": [
                    "id UUID PK",
                    "order_number VARCHAR(32) UNIQUE NOT NULL",
                    "customer_id UUID INDEX",
                    "status VARCHAR(32) NOT NULL",
                    "total_minor BIGINT NOT NULL",
                    "created_at TIMESTAMPTZ NOT NULL",
                ],
                "relationships": ["1:N order_items", "N:1 users"],
            },
            {
                "name": "inventory_items",
                "primary_key": "sku (VARCHAR)",
                "columns": [
                    "sku VARCHAR(64) PK",
                    "warehouse_id UUID NOT NULL",
                    "available_qty INT NOT NULL CHECK (available_qty >= 0)",
                    "reserved_qty INT NOT NULL DEFAULT 0",
                    "version INT NOT NULL DEFAULT 1",
                ],
                "relationships": ["1:N order_items"],
            },
        ],
        apis=[
            {
                "method": "POST",
                "path": "/api/v1/orders",
                "auth": "Bearer JWT",
                "request": {"items": [{"sku": "string", "qty": "int"}], "shipping_address": "object"},
                "response": {"order_id": "uuid", "order_number": "ORD-2026-0001", "status": "reserved"},
                "status_codes": [201, 400, 409],
            },
            {
                "method": "PATCH",
                "path": "/api/v1/orders/{order_id}/status",
                "auth": "Bearer JWT (ops_manager)",
                "request": {"status": "confirmed|shipped|delivered|cancelled"},
                "response": {"order_id": "uuid", "status": "string", "updated_at": "iso8601"},
                "status_codes": [200, 403, 404, 409],
            },
        ],
        risks=[
            {
                "id": "RISK-ERP-01",
                "severity": "HIGH",
                "title_en": "Inventory overselling under concurrent checkout spikes",
                "title_ar": "البيع الزائد عن المخزون عند تزامن الطلبات في وقت الذروة",
                "mitigation_en": "Use PostgreSQL row-level locks / optimistic version checks with TTL-based reservation expiry.",
                "mitigation_ar": "استخدام قفل الصفوف أو التحقق بالتفاؤل (Optimistic Locking) في PostgreSQL مع انتهاء صلاحية الحجز غير المؤكد.",
            }
        ],
        story_points=8,
        needs_queue=True,
        needs_cache=True,
    ),
    DomainBlueprint(
        key="notifications",
        label_en="Omnichannel Notifications (WhatsApp, Email, SMS)",
        label_ar="نظام الإشعارات متعدد القنوات (واتساب، بريد، رسائل)",
        keywords=(
            "notification", "whatsapp", "email", "sms", "alert", "push", "webhook",
            "telegram", "slack", "message", "reminder",
            "إشعار", "إشعارات", "واتساب", "بريد", "تنبيه", "تنبيهات", "رسالة", "رسائل", "تذكير",
        ),
        component_id="NotificationWorker",
        component_name="Omnichannel Notification Dispatcher",
        component_stack="Async Queue Worker + WhatsApp Cloud API / SMTP + Dead-Letter Queue",
        responsibility_en="Dispatches localized AR/EN templates across WhatsApp, Email, and Push with exponential retry & DLQ.",
        responsibility_ar="إرسال قوالب الإشعارات بالعربية والإنجليزية عبر واتساب والبريد مع إعادة المحاولة التلقائية وقائمة الفشل (DLQ).",
        entities=[
            {
                "name": "notification_jobs",
                "primary_key": "id (UUID)",
                "columns": [
                    "id UUID PK",
                    "recipient VARCHAR(128) NOT NULL",
                    "channel VARCHAR(24) NOT NULL",
                    "template_key VARCHAR(64) NOT NULL",
                    "locale VARCHAR(8) DEFAULT 'ar'",
                    "status VARCHAR(24) NOT NULL",
                    "attempts INT DEFAULT 0",
                ],
                "relationships": ["N:1 users"],
            }
        ],
        apis=[
            {
                "method": "POST",
                "path": "/api/v1/notifications/dispatch",
                "auth": "Service Token / Bearer JWT",
                "request": {"recipient": "string", "channel": "whatsapp|email|sms", "template": "string", "locale": "ar|en"},
                "response": {"job_id": "uuid", "status": "queued"},
                "status_codes": [202, 400, 429],
            }
        ],
        risks=[
            {
                "id": "RISK-NOTIF-01",
                "severity": "MEDIUM",
                "title_en": "Provider throttling & duplicate alert storms",
                "title_ar": "قيود مزودي الرسائل وتكرار الإشعارات عند إعادة المحاولة",
                "mitigation_en": "Decouple via async queue with deduplication keys, circuit breakers, and dead-letter queue replay.",
                "mitigation_ar": "فصل الإرسال عبر طابور مهام (Queue) مع مفاتيح منع التكرار وقاطع الدائرة (Circuit Breaker).",
            }
        ],
        story_points=5,
        needs_queue=True,
        external_integrations=("WhatsAppEmailProvider",),
    ),
    DomainBlueprint(
        key="ai_agents",
        label_en="AI Agents, RAG & LLM Orchestration",
        label_ar="وكلاء الذكاء الاصطناعي والبحث الدلالي (RAG)",
        keywords=(
            "ai", "llm", "agent", "multi-agent", "rag", "chatbot", "assistant",
            "embedding", "vector", "mcp", "prompt", "copilot", "automation", "nlp",
            "ذكاء", "اصطناعي", "وكيل", "وكلاء", "شات", "مساعد", "بحث دلالي", "أتمتة", "موديل",
        ),
        component_id="AIAgentOrchestrator",
        component_name="Multi-Agent & RAG Orchestrator",
        component_stack="Python + MCP Tool Router + Vector Store + Token Budget Governor",
        responsibility_en="Routes prompts across specialized agents, enforces guardrails/PII redaction, retrieves Arabic/English RAG chunks, and governs token spend.",
        responsibility_ar="تنسيق الوكلاء المتخصصين، تطبيق حواجز الأمان وإخفاء البيانات الحساسة، استرجاع المعرفة بالعربية والإنجليزية، وضبط ميزانية التوكن.",
        entities=[
            {
                "name": "knowledge_chunks",
                "primary_key": "id (UUID)",
                "columns": [
                    "id UUID PK",
                    "document_id UUID INDEX",
                    "locale VARCHAR(8) NOT NULL",
                    "content TEXT NOT NULL",
                    "embedding VECTOR(1536) NOT NULL",
                    "metadata JSONB NOT NULL",
                ],
                "relationships": ["N:1 knowledge_documents"],
            },
            {
                "name": "agent_runs",
                "primary_key": "id (UUID)",
                "columns": [
                    "id UUID PK",
                    "session_id UUID INDEX",
                    "agent_name VARCHAR(64) NOT NULL",
                    "prompt_tokens INT NOT NULL",
                    "completion_tokens INT NOT NULL",
                    "cost_usd NUMERIC(10,6) NOT NULL",
                    "status VARCHAR(24) NOT NULL",
                ],
                "relationships": ["N:1 users"],
            },
        ],
        apis=[
            {
                "method": "POST",
                "path": "/api/v1/agents/execute",
                "auth": "Bearer JWT + Budget Quota",
                "request": {"task": "string", "locale": "ar|en", "max_budget_usd": 0.25},
                "response": {"run_id": "uuid", "result": "object", "citations": ["string"], "cost_usd": 0.012},
                "status_codes": [200, 400, 402, 429],
            }
        ],
        risks=[
            {
                "id": "RISK-AI-01",
                "severity": "HIGH",
                "title_en": "Prompt injection, tool misuse & runaway token costs",
                "title_ar": "حقن الأوامر (Prompt Injection) وتجاوز تكلفة التوكن",
                "mitigation_en": "Enforce strict tool allowlists, schema validation, tenant isolation on vector queries, and hard per-request token/USD caps.",
                "mitigation_ar": "تطبيق قوائم صلاحيات صارمة للأدوات، عزل بيانات كل عميل في البحث الدلالي، ووضع حد أقصى للتكلفة والتوكن لكل طلب.",
            }
        ],
        story_points=8,
        needs_queue=True,
        needs_cache=True,
        needs_vector_db=True,
        external_integrations=("LLMProvider",),
    ),
    DomainBlueprint(
        key="analytics",
        label_en="Analytics, KPIs & Reporting Dashboard",
        label_ar="التحليلات ومؤشرات الأداء ولوحة التقارير",
        keywords=(
            "analytics", "dashboard", "report", "kpi", "metric", "chart", "export",
            "audit", "telemetry", "monitor", "bi", "insight",
            "تحليلات", "لوحة", "تقارير", "تقرير", "مؤشرات", "إحصائيات", "مراقبة", "أداء",
        ),
        component_id="AnalyticsService",
        component_name="Analytics & KPI Aggregation Service",
        component_stack="Python + Materialized Views + Redis Cache + CSV/PDF Export",
        responsibility_en="Computes real-time & scheduled KPI rollups, SLA charts, and audit exports without impacting OLTP latency.",
        responsibility_ar="حساب مؤشرات الأداء والتقارير الدورية واللحظية مع تصدير البيانات دون التأثير على سرعة قاعدة البيانات الرئيسية.",
        entities=[
            {
                "name": "kpi_daily_snapshots",
                "primary_key": "id (BIGSERIAL)",
                "columns": [
                    "id BIGSERIAL PK",
                    "tenant_id UUID INDEX",
                    "metric_date DATE NOT NULL",
                    "metric_key VARCHAR(64) NOT NULL",
                    "metric_value NUMERIC(18,4) NOT NULL",
                    "dimensions JSONB DEFAULT '{}'",
                ],
                "relationships": ["N:1 tenants"],
            }
        ],
        apis=[
            {
                "method": "GET",
                "path": "/api/v1/analytics/kpis",
                "auth": "Bearer JWT (analyst|admin)",
                "request": {"from": "YYYY-MM-DD", "to": "YYYY-MM-DD", "granularity": "hour|day|month"},
                "response": {"series": [{"date": "string", "value": "number"}], "summary": "object"},
                "status_codes": [200, 400, 403],
            }
        ],
        risks=[
            {
                "id": "RISK-BI-01",
                "severity": "MEDIUM",
                "title_en": "Heavy analytical queries degrading transactional database",
                "title_ar": "بطء قاعدة البيانات الأساسية بسبب استعلامات التقارير الثقيلة",
                "mitigation_en": "Route aggregations to read replicas / precomputed materialized views with Redis caching.",
                "mitigation_ar": "توجيه استعلامات التقارير إلى نسخة قراءة (Read Replica) وجداول مجمّعة مسبقاً مع كاش Redis.",
            }
        ],
        story_points=5,
        needs_cache=True,
    ),
]


DEFAULT_CORE_BLUEPRINT = DomainBlueprint(
    key="core_service",
    label_en="Core Domain Workflow Service",
    label_ar="خدمة منطق الأعمال الأساسية",
    keywords=(),
    component_id="CoreDomainService",
    component_name="Core Domain Application Service",
    component_stack="Python / FastAPI + Clean Architecture + PostgreSQL",
    responsibility_en="Implements validated domain workflows, transactional persistence, and structured event emission.",
    responsibility_ar="تنفيذ منطق الأعمال الأساسي مع التحقق من المدخلات، الحفظ المتكامل في قاعدة البيانات، وإطلاق الأحداث.",
    entities=[
        {
            "name": "domain_records",
            "primary_key": "id (UUID)",
            "columns": [
                "id UUID PK",
                "title VARCHAR(255) NOT NULL",
                "status VARCHAR(32) NOT NULL",
                "payload JSONB NOT NULL",
                "created_by UUID INDEX",
                "created_at TIMESTAMPTZ NOT NULL",
                "updated_at TIMESTAMPTZ NOT NULL",
            ],
            "relationships": ["1:N audit_events"],
        }
    ],
    apis=[
        {
            "method": "POST",
            "path": "/api/v1/records",
            "auth": "Bearer JWT",
            "request": {"title": "string", "payload": "object"},
            "response": {"id": "uuid", "status": "created", "created_at": "iso8601"},
            "status_codes": [201, 400, 401],
        },
        {
            "method": "GET",
            "path": "/api/v1/records/{id}",
            "auth": "Bearer JWT",
            "request": {},
            "response": {"id": "uuid", "title": "string", "status": "string", "payload": "object"},
            "status_codes": [200, 404],
        },
    ],
    risks=[
        {
            "id": "RISK-CORE-01",
            "severity": "MEDIUM",
            "title_en": "Input validation drift and unhandled schema evolution",
            "title_ar": "تضارب التحقق من البيانات وتغييرات مخطط قاعدة البيانات",
            "mitigation_en": "Enforce strict request schemas, versioned API routes (/api/v1), and backward-compatible migrations.",
            "mitigation_ar": "فرض التحقق الصارم من المخططات، إصدار واجهات البرمجة (/api/v1)، وترحيل قاعدة البيانات بتوافق رجعي.",
        }
    ],
    story_points=5,
)


def _slug_title(text: str) -> str:
    clean = re.sub(r"\s+", " ", text.strip())
    return clean[:90] + ("..." if len(clean) > 90 else "")


def _scale_multiplier(scale: str) -> Tuple[float, str, str]:
    normalized = (scale or "medium").lower().strip()
    if normalized in ("enterprise", "high", "large", "massive"):
        return 1.5, "Enterprise / High-Availability (99.95% SLO, >5K RPS)", "مؤسسي عالي التوافر (99.95% SLO، أكثر من 5000 طلب/ثانية)"
    if normalized in ("startup", "mvp", "small", "low"):
        return 0.85, "MVP / Lean Production (99.5% SLO, <500 RPS)", "إصدار أولي إنتاجي (99.5% SLO، أقل من 500 طلب/ثانية)"
    return 1.0, "Growth / Production (99.9% SLO, ~1K RPS)", "إنتاجي متوسع (99.9% SLO، ~1000 طلب/ثانية)"


class ArchitectAgent:
    """Bilingual System Architect Agent producing enterprise design specs from tickets."""

    name = "Architect"

    def design(
        self,
        ticket: str,
        title: Optional[str] = None,
        scale: str = "production",
        compliance: Optional[List[str]] = None,
        budget: Optional[BudgetGovernor] = None,
    ) -> Dict[str, Any]:
        start = time.perf_counter()
        raw_ticket = (ticket or "").strip()
        if not raw_ticket:
            raise ValueError("Ticket / PRD text cannot be empty.")

        combined = f"{title or ''}\n{raw_ticket}".strip()
        lowered = combined.lower()
        detected_lang = detect_language(combined)

        matched: List[DomainBlueprint] = []
        for bp in DOMAIN_BLUEPRINTS:
            if any(kw in lowered for kw in bp.keywords):
                matched.append(bp)

        if not matched:
            matched.append(DEFAULT_CORE_BLUEPRINT)

        # Always include a lightweight core entity if only non-transactional modules matched
        entities: List[Dict[str, Any]] = []
        apis: List[Dict[str, Any]] = []
        components: List[Dict[str, Any]] = [
            {
                "id": "APIGateway",
                "name": "API Gateway & Edge WAF",
                "stack": "NGINX / Envoy + TLS 1.3 + Rate Limiting",
                "responsibility_en": "Terminates TLS, validates JWT signatures, applies per-tenant rate limits, and routes traffic.",
                "responsibility_ar": "إنهاء تشفير TLS، التحقق من JWT، تطبيق حدود الاستخدام لكل عميل، وتوجيه الطلبات.",
                "scaling": "Horizontal auto-scale (stateless)",
            }
        ]
        risks: List[Dict[str, Any]] = []
        needs_queue = False
        needs_cache = False
        needs_vector_db = False
        externals: List[str] = []
        base_points = 3  # baseline gateway, CI/CD, observability

        for bp in matched:
            components.append(
                {
                    "id": bp.component_id,
                    "name": bp.component_name,
                    "stack": bp.component_stack,
                    "responsibility_en": bp.responsibility_en,
                    "responsibility_ar": bp.responsibility_ar,
                    "scaling": "Horizontal stateless replicas with health probes",
                }
            )
            entities.extend(bp.entities)
            apis.extend(bp.apis)
            risks.extend(bp.risks)
            base_points += bp.story_points
            needs_queue = needs_queue or bp.needs_queue
            needs_cache = needs_cache or bp.needs_cache
            needs_vector_db = needs_vector_db or bp.needs_vector_db
            for ext in bp.external_integrations:
                if ext not in externals:
                    externals.append(ext)

        # Add shared observability & audit entity
        entities.append(
            {
                "name": "audit_logs",
                "primary_key": "id (BIGSERIAL)",
                "columns": [
                    "id BIGSERIAL PK",
                    "actor_id UUID INDEX",
                    "action VARCHAR(64) NOT NULL",
                    "resource_type VARCHAR(64) NOT NULL",
                    "resource_id VARCHAR(128) NOT NULL",
                    "trace_id VARCHAR(64) INDEX",
                    "created_at TIMESTAMPTZ NOT NULL",
                ],
                "relationships": ["Append-only immutable audit trail"],
            }
        )

        # Scale & compliance adjustments
        mult, scale_en, scale_ar = _scale_multiplier(scale)
        compliance_tags = [c.strip().upper() for c in (compliance or []) if c.strip()]
        if any(k in lowered for k in ("pci", "card", "بطاقة", "دفع")) and "PCI-DSS" not in compliance_tags:
            compliance_tags.append("PCI-DSS")
        if any(k in lowered for k in ("gdpr", "privacy", "pii", "خصوصية")) and "GDPR" not in compliance_tags:
            compliance_tags.append("GDPR")
        if "OWASP-ASVS-L2" not in compliance_tags:
            compliance_tags.append("OWASP-ASVS-L2")

        total_points = int(round(base_points * mult))
        if total_points <= 8:
            tshirt = "S"
            est_days = max(3, int(round(total_points * 0.6)))
        elif total_points <= 16:
            tshirt = "M"
            est_days = max(6, int(round(total_points * 0.75)))
        elif total_points <= 26:
            tshirt = "L"
            est_days = max(12, int(round(total_points * 0.85)))
        else:
            tshirt = "XL"
            est_days = max(20, int(round(total_points * 0.95)))

        mermaid_diagram = self._build_mermaid(
            matched=matched,
            needs_cache=needs_cache,
            needs_queue=needs_queue,
            needs_vector_db=needs_vector_db,
            externals=externals,
        )

        spec_id = "ARCH-" + hashlib.sha256(combined.encode("utf-8")).hexdigest()[:8].upper()
        display_title = title.strip() if title and title.strip() else _slug_title(raw_ticket)

        domains_en = ", ".join(bp.label_en for bp in matched)
        domains_ar = "، ".join(bp.label_ar for bp in matched)

        summary_en = (
            f"System Design Spec {spec_id} for '{display_title}'. "
            f"Covers {len(matched)} core domain capability group(s) ({domains_en}), "
            f"{len(entities)} database entities, {len(apis)} versioned API contracts, "
            f"targeted for {scale_en}."
        )
        summary_ar = (
            f"مواصفة التصميم المعماري {spec_id} لمشروع '{display_title}'. "
            f"تغطي {len(matched)} نطاقات وظيفية رئيسية ({domains_ar})، "
            f"مع {len(entities)} جداول قاعدة بيانات و{len(apis)} واجهات API مُرقّمة، "
            f"بمستوى تشغيل: {scale_ar}."
        )

        coder_plan = [
            {
                "phase": 1,
                "task_en": "Bootstrap project skeleton, typed settings, database migrations & audit logging",
                "task_ar": "تأسيس هيكل المشروع وإعدادات البيئة وترحيلات قاعدة البيانات وسجل التدقيق",
            },
            {
                "phase": 2,
                "task_en": f"Implement core service modules: {', '.join(bp.component_name for bp in matched)}",
                "task_ar": f"تطوير الخدمات الأساسية: {'، '.join(bp.label_ar for bp in matched)}",
            },
            {
                "phase": 3,
                "task_en": "Enforce OWASP controls (parameterized SQL, secret env injection, RBAC, rate limits)",
                "task_ar": "تطبيق ضوابط أمان OWASP (استعلامات آمنة، حقن الأسرار من البيئة، صلاحيات RBAC، وتحديد المعدل)",
            },
            {
                "phase": 4,
                "task_en": "Add automated unit/integration tests, OpenTelemetry tracing, and CI/CD merge gates",
                "task_ar": "إضافة الاختبارات الآلية وتتبع OpenTelemetry وبوابات الدمج التلقائية في CI/CD",
            },
        ]

        nfrs = {
            "availability_slo": "99.95%" if mult > 1.2 else ("99.5%" if mult < 1.0 else "99.9%"),
            "p95_latency_ms": 180 if needs_cache else 250,
            "security_baseline": compliance_tags,
            "observability": ["Structured JSON Logs", "OpenTelemetry Distributed Traces", "Prometheus /health & /metrics"],
            "localization": "Full Arabic (RTL) + English (LTR) payload & error code support",
        }

        result: Dict[str, Any] = {
            "agent": self.name,
            "spec_id": spec_id,
            "title": display_title,
            "detected_language": detected_lang,
            "scale_profile": {"en": scale_en, "ar": scale_ar},
            "domains": [{"key": bp.key, "en": bp.label_en, "ar": bp.label_ar} for bp in matched],
            "summary_en": summary_en,
            "summary_ar": summary_ar,
            "components": components,
            "entities": entities,
            "api_contracts": apis,
            "mermaid_diagram": mermaid_diagram,
            "non_functional_requirements": nfrs,
            "risks": risks,
            "complexity": {
                "story_points": total_points,
                "tshirt_size": tshirt,
                "estimated_engineering_days": est_days,
                "risk_level": "HIGH" if any(r["severity"] == "CRITICAL" for r in risks) else "MEDIUM",
                "recommended_squad": {
                    "backend_engineers": 2 if total_points >= 14 else 1,
                    "frontend_engineers": 1,
                    "security_qa_engineers": 1,
                },
            },
            "coder_implementation_plan": coder_plan,
        }

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        output_serialized = json.dumps(result, ensure_ascii=False)
        local_budget = budget or BudgetGovernor()
        usage = local_budget.record(self.name, combined, output_serialized, elapsed_ms)
        result["telemetry"] = usage.to_dict()
        return result

    @staticmethod
    def _build_mermaid(
        matched: List[DomainBlueprint],
        needs_cache: bool,
        needs_queue: bool,
        needs_vector_db: bool,
        externals: List[str],
    ) -> str:
        lines = [
            "flowchart TB",
            '    Client["Web / Mobile / AI Clients (AR & EN)"] --> APIGateway["API Gateway & WAF (TLS + JWT + Rate Limit)"]',
        ]
        for bp in matched:
            lines.append(f'    APIGateway --> {bp.component_id}["{bp.component_name}"]')
            lines.append(f'    {bp.component_id} --> PrimaryDB[("PostgreSQL Primary + Audit Log")]')
            if bp.needs_cache:
                lines.append(f'    {bp.component_id} --> RedisCache[("Redis Cache & Rate Limiter")]')
            if bp.needs_queue:
                lines.append(f'    {bp.component_id} --> EventBus{{"Async Message Queue + DLQ"}}')
            if bp.needs_vector_db:
                lines.append(f'    {bp.component_id} --> VectorDB[("pgvector / Semantic Index")]')
            for ext in bp.external_integrations:
                lines.append(f'    {bp.component_id} --> {ext}["External: {ext}"]')

        if needs_queue:
            lines.append('    EventBus --> Workers["Background Workers & Retries"]')
        if needs_cache and not any(bp.needs_cache for bp in matched):
            lines.append('    APIGateway --> RedisCache[("Redis Cache")]')
        if needs_vector_db and not any(bp.needs_vector_db for bp in matched):
            lines.append('    APIGateway --> VectorDB[("Vector Index")]')
        lines.append('    APIGateway -.-> Obs["Observability: OpenTelemetry + Metrics"]')
        return "\n".join(lines)
