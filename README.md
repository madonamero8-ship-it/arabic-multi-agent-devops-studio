<div align="center">

# 🤖 Arabic Multi-Agent DevOps Studio
### استوديو DevOps العربي متعدد الوكلاء لهندسة البرمجيات وفحص الأمن السيبراني OWASP والاختبارات الآلية

**Autonomous 5-Agent Software Engineering, OWASP Top-10 Security Audit & QA Squad Studio**
*with Native Zero-Dependency JSON-RPC 2.0 MCP Server & Bilingual Arabic/English Explanations*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20External%20Deps-10B981)](pyproject.toml)
[![MCP Native](https://img.shields.io/badge/MCP-JSON--RPC%202.0%20Native-06B6D4)](src/devops_studio/mcp_server.py)
[![OWASP Top-10](https://img.shields.io/badge/Security-OWASP%20Top--10%20AST-F43F5E)](src/devops_studio/security_auditor_agent.py)
[![Bilingual AR/EN](https://img.shields.io/badge/Language-Arabic%20RTL%20%2B%20English-8B5CF6)](web/index.html)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B)](LICENSE)

Built by **Eng. Ibrahim Elghazaly** — AI Solutions Lead @ **ELARABY Group** | Founder @ **Learn AI Academy**
🌐 [Learn AI Academy](https://tantajobs.com) · 🤖 [AI Agents Directory](https://tantajobs.com/for-agents) · 💬 [WhatsApp +20 109 803 0332](https://wa.me/201098030332)

</div>

---

## 🎯 Overview | نظرة عامة

**Arabic Multi-Agent DevOps Studio** is a production-grade, zero-dependency multi-agent engineering platform that turns Arabic, English, or bilingual feature tickets and source code / git diffs into **enterprise system architectures, static AST OWASP Top-10 security audits, auto-generated runnable `unittest` QA suites, and deterministic CI/CD Merge Gate decisions** — accessible simultaneously through:

1. **Native MCP Server (`stdio` JSON-RPC 2.0)** for Claude Code, Claude Desktop, Cursor, Antigravity, and any AI agent.
2. **Mission Control Dark-Mode RTL/EN Web Dashboard** (works both via `server.py` and directly standalone in any browser).
3. **Production REST API & CLI** ready for GitHub Actions, Docker, and enterprise DevSecOps pipelines.

> **بالعربية:** منصة هندسية متكاملة ومفتوحة المصدر تعتمد على فريق من **5 وكلاء ذكاء اصطناعي متخصصين** (المدير، المهندس المعماري، مهندس الكود، مدقق الأمن السيبراني OWASP، ومهندس ضمان الجودة QA) مع **خادم MCP أصلي** ولوحة تحكم تفاعلية تدعم العربية (RTL) والإنجليزية، لتحليل التذاكر البرمجية، كشف الثغرات الأمنية بالسطر ورقم العمود مع كود الإصلاح، توليد اختبارات `unittest` جاهزة للتشغيل، وإصدار قرار بوابة الدمج (`APPROVE` / `REQUEST_CHANGES` / `BLOCK_SECURITY`).

---

## 🏗️ Multi-Agent Squad Architecture | معمارية فريق الوكلاء

```mermaid
flowchart LR
    Input["Arabic/English PRD, Source Code or Git Diff"] --> Director["1. Director & Budget Governor\n(Diff Parser + Token/USD Cap)"]
    Director --> Architect["2. System Architect\n(DB Entities + APIs + Mermaid)"]
    Architect --> Coder["3. Coder Quality Reviewer\n(Maintainability + Diff Hygiene)"]
    Coder --> Security["4. Security OWASP Auditor\n(Python AST + JS/TS Secrets/OWASP)"]
    Security --> QA["5. QA Test Engineer\n(McCabe Complexity + Unittest Gen)"]
    QA --> Gate{"Weighted Release\nReadiness Gate\n(0-100)"}

    Gate -->|"0 CRIT/HIGH & >=75"| Approve["APPROVE"]
    Gate -->|"HIGH or <75"| Changes["REQUEST_CHANGES"]
    Gate -->|"CRITICAL or Sec<50"| Block["BLOCK_SECURITY"]

    MCP["Native MCP Server\n(JSON-RPC 2.0 stdio)"] -.-> Director
    HTTP["HTTP API Server\n(server.py)"] -.-> Director
    UI["Mission Control UI\n(web/index.html RTL/EN)"] -.-> HTTP
```

---

## ✨ Enterprise Capabilities | القدرات الرئيسية

| Agent / Module | Real Engine Implementation (Zero Stubs) | Bilingual Output |
|---|---|---|
| **🏛️ `ArchitectAgent`** (`architect_agent.py`) | Parses Arabic, English, or mixed PRDs across 6+ enterprise domains (Auth/RBAC, Payments/Paymob/Stripe, ERP/Inventory, WhatsApp/Email Notifications, AI/RAG Agents, BI Analytics) -> outputs DB schema entities, versioned REST API contracts, component topology, Mermaid `flowchart TB`, risks, and story-point estimates. | Full EN + AR summaries, domains, risks & coder plan |
| **🔒 `SecurityAuditorAgent`** (`security_auditor_agent.py`) | Real Python `ast.NodeVisitor` + JS/TS pattern scanner detecting: Hardcoded API keys/secrets (AWS, Stripe, GitHub, OpenAI, private keys, password vars), SQL Injection (`f-string`/concat/`format`/template literal), `eval`/`exec`, `subprocess(..., shell=True)`/`os.system`, unsafe `pickle`/`yaml.load`, DOM XSS (`innerHTML`/`dangerouslySetInnerHTML`), weak MD5/SHA1 password hashing, `verify=False`, `debug=True`. | Exact line/column, OWASP & CWE IDs, EN + AR explanation & concrete Fix Patch |
| **🧪 `QATestAgent`** (`qa_test_agent.py`) | Real Python AST inspector (plus JS/TS parser) calculating exact **McCabe Cyclomatic Complexity**, return-type & docstring coverage, raised exceptions, external I/O detection, missing null/boundary guards, and auto-generating **syntax-verified runnable `unittest` test code**. | Bilingual EN + AR edge-case checklist & QA Score |
| **🎯 `PRReviewerAgent`** (`pr_reviewer_agent.py`) | Director orchestrator coordinating all 5 agents + `BudgetGovernor` (token & USD cap) on raw code or unified `git diff`. Outputs weighted Release Readiness Score (Security 45%, QA 25%, Coder 15%, Architecture 15%), Merge Gate, 5-step handoff timeline, and GitHub Markdown PR review comment. | Bilingual GitHub PR Review Comment + live timeline |
| **🔌 `MCPServer`** (`mcp_server.py`) | Zero-dependency JSON-RPC 2.0 `stdio` MCP server supporting both newline-delimited JSON and `Content-Length` framing. Exposes `design_architecture`, `audit_code_security`, `generate_qa_tests`, and `review_pull_request`. | Structured JSON + bilingual fields |
| **🖥️ Mission Control UI** (`web/index.html`) | Dark engineering studio RTL/EN interface with animated 5-agent squad timeline, live status LEDs, token cost tracker, 3 preloaded realistic code samples, 3 Arabic/English ticket presets, SVG score gauge, and Mermaid renderer. **Works both via `server.py` and standalone (`file://`)!** | One-click AR (RTL) / EN (LTR) switch |

---

## 🚀 Quickstart | التشغيل السريع

### 1. Run Locally (Zero Dependencies — Python 3.10+ only!)

```bash
git clone https://github.com/madonamero8-ship-it/arabic-multi-agent-devops-studio.git
cd arabic-multi-agent-devops-studio

# Start the Mission Control Web Dashboard + REST API on http://127.0.0.1:8080
PYTHONPATH=src python3 -m devops_studio.server
```

Open **http://127.0.0.1:8080/** in your browser — or open `web/index.html` directly in any browser in **Standalone Mode**!

### 2. Run via Docker / Docker Compose

```bash
cp .env.example .env
docker compose up --build
```

### 3. Run Directly from CLI (CI/CD Ready)

```bash
# Full 5-agent PR Review with Bilingual GitHub Markdown Comment
PYTHONPATH=src python3 -m devops_studio.cli review examples/sample_vulnerable_checkout.py \
  --title "feat(payments): express checkout" --markdown

# Static OWASP Security Audit (returns non-zero exit code on CRITICAL/HIGH findings)
PYTHONPATH=src python3 -m devops_studio.cli audit examples/sample_vulnerable_frontend.ts

# AST Complexity Analysis + Auto-Generated Unittest File
PYTHONPATH=src python3 -m devops_studio.cli qa examples/sample_clean_service.py \
  --out-tests /tmp/test_generated.py

# Bilingual Arabic Ticket -> System Design Spec & Mermaid Diagram
PYTHONPATH=src python3 -m devops_studio.cli architect \
  "بناء منصة طلبات ومخزون ERP مع بوابة دفع Paymob وإشعارات واتساب" --scale enterprise
```

---

## 🔌 Native MCP Server Setup | ربط خادم MCP مع وكلاء الذكاء الاصطناعي

Connect **Claude Code**, **Claude Desktop**, **Cursor**, or **Antigravity** directly to all 4 studio tools over `stdio` JSON-RPC 2.0:

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "arabic-devops-studio": {
      "command": "python3",
      "args": ["-m", "devops_studio.mcp_server"],
      "env": {
        "PYTHONPATH": "/ABSOLUTE/PATH/TO/arabic-multi-agent-devops-studio/src"
      }
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "arabic-devops-studio": {
      "command": "python3",
      "args": ["-m", "devops_studio.mcp_server"],
      "env": {
        "PYTHONPATH": "${workspaceFolder}/src"
      }
    }
  }
}
```

### Exposed MCP Tools

| MCP Tool Name | Description |
|---|---|
| `design_architecture` | Bilingual Arabic/English PRD/ticket -> System Design Spec, DB entities, API contracts & Mermaid diagram |
| `audit_code_security` | Real Python AST + JS/TS OWASP Top-10 & Secrets scan with line numbers, bilingual explanations & fix patches |
| `generate_qa_tests` | AST McCabe cyclomatic complexity report, missing edge-case checklist & runnable Python `unittest` skeleton |
| `review_pull_request` | Full 5-agent Director orchestration + Token Budget Governor -> Release Readiness Score, Merge Gate & PR comment |

---

## 🌐 HTTP REST API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Live Mission Control Dashboard (`web/index.html`) |
| `GET` | `/api/health` | Studio health, version, uptime, and 5-agent roster |
| `GET` | `/api/samples` | Preloaded vulnerable/clean code samples & bilingual tickets |
| `GET` | `/api/mcp-manifest` | Live MCP tool schemas & client integration snippets |
| `POST` | `/api/architect` | Generate System Design Spec (`{ "ticket": "...", "title": "...", "scale": "enterprise" }`) |
| `POST` | `/api/security-audit` | Run OWASP Top-10 & Secrets scan (`{ "code": "...", "filename": "app.py" }`) |
| `POST` | `/api/qa-plan` | Analyze complexity & generate unittest code (`{ "code": "...", "module_name": "billing" }`) |
| `POST` | `/api/pr-review` | Run full 5-agent squad review & Merge Gate (`{ "code_or_diff": "...", "pr_title": "..." }`) |

---

## ⚖️ Weighted Release Readiness Score & Merge Gate Policy

$$\text{Readiness Score} = 0.45 \cdot S_{\text{Security}} + 0.25 \cdot S_{\text{QA}} + 0.15 \cdot S_{\text{Coder}} + 0.15 \cdot S_{\text{Architecture}}$$

- **🛑 `BLOCK_SECURITY`**: Triggered automatically if **any `CRITICAL` OWASP vulnerability** exists OR `security_score < 50` (score capped at ≤ 45).
- **⚠️ `REQUEST_CHANGES`**: Triggered if any `HIGH` finding exists OR `readiness_score < 75` OR `qa_score < 65`.
- **✅ `APPROVE`**: Zero `CRITICAL`/`HIGH` vulnerabilities, verified QA testability, and `readiness_score >= 75`.

---

## 🧪 Automated Test Suite

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Verifies every agent end-to-end: Python AST SQLi / `eval` / `exec` / `shell=True` / `pickle` / `yaml.load` / MD5 / hardcoded secrets, TypeScript DOM XSS `innerHTML` & AWS keys, clean code `APPROVE` pass, AST McCabe cyclomatic complexity & syntax/execution of auto-generated `unittest` code, Arabic & English Architect specs, Director unified `git diff` parsing & Budget Governor, live MCP JSON-RPC 2.0 `initialize` / `tools/list` / `tools/call` (both newline & `Content-Length` framing), and live HTTP REST API endpoints.

---

## 👨‍🏫 Author & Learn AI Academy | عن المطوّر

Built with ❤️ for the Arab & global AI engineering community by:

**Eng. Ibrahim Elghazaly**
- AI Solutions Lead @ **ELARABY Group**
- Founder @ **Learn AI Academy**
- 🌐 Website: **[https://tantajobs.com](https://tantajobs.com)**
- 🤖 AI Agents & Open-Source Tools Hub: **[https://tantajobs.com/for-agents](https://tantajobs.com/for-agents)**
- 💬 Direct WhatsApp (Consulting, Enterprise Multi-Agent Systems & Training): **[+20 109 803 0332](https://wa.me/201098030332)**

---

## 📄 License

Released under the [MIT License](LICENSE).
