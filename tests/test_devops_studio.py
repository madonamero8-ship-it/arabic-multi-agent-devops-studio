"""Comprehensive automated unit & integration test suite for Arabic Multi-Agent DevOps Studio.

Covers:
- OWASP Top-10 & Secrets AST + Regex Security Auditor (Python & JS/TS)
- AST Cyclomatic Complexity Analyzer & Runnable Generated Unittest Execution
- Bilingual Arabic/English System Architect Agent
- Director / PR Reviewer Orchestrator, Unified Git Diff Parsing & Budget Governor
- Native JSON-RPC 2.0 MCP Server (direct + binary stdio newline & Content-Length framing)
- Live HTTP REST API Server & Dashboard serving
- CLI end-to-end execution against real examples/
"""

from __future__ import annotations

import ast
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from devops_studio import (
    ArchitectAgent,
    BudgetGovernor,
    MergeGate,
    PRReviewerAgent,
    QATestAgent,
    SecurityAuditorAgent,
)
from devops_studio.cli import main as cli_main
from devops_studio.mcp_server import MCPServer
from devops_studio.server import create_server


class TestSecurityAuditorAgent(unittest.TestCase):
    """Verify real AST + pattern OWASP Top-10 & Secrets detections."""

    def setUp(self) -> None:
        self.auditor = SecurityAuditorAgent()

    def test_01_detects_python_sql_injection_with_exact_line_and_bilingual_patch(self) -> None:
        code = (
            "def fetch_user(cursor, email):\n"
            "    query = f\"SELECT * FROM users WHERE email = '{email}'\"\n"
            "    cursor.execute(query)\n"
            "    return cursor.fetchone()\n"
        )
        res = self.auditor.audit(code, filename="repo.py")
        self.assertTrue(res["ast_analyzed"])
        self.assertFalse(res["passed"])
        self.assertGreaterEqual(res["severity_counts"]["CRITICAL"], 1)
        sqli = [f for f in res["findings"] if f["cwe_id"] == "CWE-89"]
        self.assertTrue(sqli)
        self.assertEqual(sqli[0]["line"], 2)
        self.assertIn("SQL", sqli[0]["title_en"])
        self.assertIn("SQL", sqli[0]["title_ar"])
        self.assertIn("%s", sqli[0]["fix_patch"])

    def test_02_detects_eval_and_exec_arbitrary_code_execution(self) -> None:
        code = (
            "def run_formula(expr, stmt):\n"
            "    x = eval(expr)\n"
            "    exec(stmt)\n"
            "    return x\n"
        )
        res = self.auditor.audit(code, filename="calc.py")
        rce = [f for f in res["findings"] if f["cwe_id"] == "CWE-95"]
        self.assertEqual(len(rce), 2)
        self.assertEqual({f["line"] for f in rce}, {2, 3})
        self.assertTrue(all(f["severity"] == "CRITICAL" for f in rce))

    def test_03_detects_subprocess_shell_true_and_os_system(self) -> None:
        code = (
            "import os, subprocess\n"
            "def convert(name):\n"
            "    subprocess.run(f'cat {name}', shell=True)\n"
            "    os.system(f'rm -rf /tmp/{name}')\n"
        )
        res = self.auditor.audit(code, filename="ops.py")
        cmd = [f for f in res["findings"] if f["cwe_id"] == "CWE-78"]
        self.assertEqual(len(cmd), 2)
        self.assertEqual({f["line"] for f in cmd}, {3, 4})
        self.assertTrue(all(f["severity"] == "CRITICAL" for f in cmd))

    def test_04_detects_hardcoded_secrets_and_api_keys(self) -> None:
        # Dynamically construct stripe-like key string in memory to avoid static secret alerts
        fake_stripe = "sk_" + "live_" + "51DemoKeyUnitTestValue987654321"
        code = (
            f'STRIPE_API_KEY = "{fake_stripe}"\n'
            'DB_PASSWORD = "ProdSuperSecretPassword99!"\n'
        )
        res = self.auditor.audit(code, filename="config.py")
        secrets = [f for f in res["findings"] if f["cwe_id"] == "CWE-798"]
        self.assertEqual(len(secrets), 2)
        self.assertEqual(res["severity_counts"]["CRITICAL"], 2)
        self.assertIn("os.environ", secrets[0]["fix_patch"])

    def test_05_detects_unsafe_pickle_and_yaml_load(self) -> None:
        code = (
            "import pickle, yaml\n"
            "def load_data(blob, text):\n"
            "    a = pickle.loads(blob)\n"
            "    b = yaml.load(text)\n"
            "    c = yaml.load(text, Loader=yaml.SafeLoader)\n"
            "    return a, b, c\n"
        )
        res = self.auditor.audit(code, filename="loader.py")
        deser = [f for f in res["findings"] if f["cwe_id"] == "CWE-502"]
        # Line 3 (pickle.loads) and line 4 (unsafe yaml.load) flagged; line 5 (SafeLoader) clean!
        self.assertEqual({f["line"] for f in deser}, {3, 4})

    def test_06_detects_weak_md5_password_hashing_and_tls_verify_false(self) -> None:
        code = (
            "import hashlib, requests\n"
            "def hash_user_password(password):\n"
            "    return hashlib.md5(password.encode()).hexdigest()\n"
            "def fetch_external(url):\n"
            "    return requests.get(url, verify=False)\n"
        )
        res = self.auditor.audit(code, filename="auth.py")
        cwes = {f["cwe_id"]: f["severity"] for f in res["findings"]}
        self.assertEqual(cwes.get("CWE-328"), "HIGH")
        self.assertEqual(cwes.get("CWE-295"), "HIGH")

    def test_07_detects_typescript_dom_xss_and_sqli_and_aws_key(self) -> None:
        ts_path = REPO_ROOT / "examples" / "sample_vulnerable_frontend.ts"
        res = self.auditor.audit(ts_path.read_text(encoding="utf-8"), filename="ProfileBanner.ts")
        self.assertEqual(res["language"], "typescript")
        cwes = {f["cwe_id"] for f in res["findings"]}
        self.assertIn("CWE-79", cwes)   # innerHTML XSS
        self.assertIn("CWE-95", cwes)   # eval
        self.assertIn("CWE-89", cwes)   # SQLi template literal
        self.assertIn("CWE-798", cwes)  # AWS + JWT secret
        self.assertFalse(res["passed"])

    def test_08_clean_production_code_passes_zero_findings(self) -> None:
        clean_path = REPO_ROOT / "examples" / "sample_clean_service.py"
        res = self.auditor.audit(clean_path.read_text(encoding="utf-8"), filename=clean_path.name)
        self.assertTrue(res["passed"])
        self.assertEqual(res["total_findings"], 0)
        self.assertEqual(res["security_score"], 100)


class TestQATestAgent(unittest.TestCase):
    """Verify real Python AST complexity analysis & runnable generated unittest code."""

    def setUp(self) -> None:
        self.qa = QATestAgent()

    def test_09_python_ast_complexity_and_class_inspection(self) -> None:
        code = (
            "class PricingEngine:\n"
            "    def compute_tier(self, amount: float, vip: bool, coupon: str) -> float:\n"
            "        if amount <= 0:\n"
            "            raise ValueError('invalid')\n"
            "        if vip and amount > 1000:\n"
            "            return amount * 0.8\n"
            "        elif coupon == 'SAVE10' or coupon == 'WELCOME':\n"
            "            return amount * 0.9\n"
            "        return amount\n"
        )
        res = self.qa.analyze_and_generate(code, module_name="pricing", filename="pricing.py")
        self.assertTrue(res["ast_analyzed"])
        self.assertEqual(res["metrics"]["total_classes"], 1)
        self.assertEqual(res["metrics"]["total_callables"], 1)
        sym = res["symbols"][0]
        self.assertEqual(sym["qualified_name"], "PricingEngine.compute_tier")
        # 1 base + 3 If + 2 BoolOp extra operands = 6
        self.assertGreaterEqual(sym["cyclomatic_complexity"], 6)
        self.assertIn("ValueError", sym["raises_exceptions"])
        self.assertTrue(len(res["edge_case_checklist"]) >= 2)

    def test_10_generated_unittest_skeleton_is_syntactically_valid_and_runnable(self) -> None:
        clean_path = REPO_ROOT / "examples" / "sample_clean_service.py"
        res = self.qa.analyze_and_generate(
            clean_path.read_text(encoding="utf-8"),
            module_name="order_pricing_service",
            filename=clean_path.name,
        )
        gen_code = res["generated_unittest_code"]
        self.assertTrue(res["generated_code_syntax_valid"])
        ast.parse(gen_code)  # Must parse cleanly

        # Actually execute the auto-generated unittest file in a subprocess and confirm 100% PASS!
        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = Path(tmpdir) / "test_generated.py"
            test_file.write_text(gen_code, encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(test_file), "-v"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, f"Generated tests failed:\n{proc.stderr}")
            self.assertIn("OK", proc.stderr)

    def test_11_typescript_function_analysis_and_qa_plan(self) -> None:
        ts_path = REPO_ROOT / "examples" / "sample_vulnerable_frontend.ts"
        res = self.qa.analyze_and_generate(
            ts_path.read_text(encoding="utf-8"),
            module_name="profile_banner",
            filename="ProfileBanner.ts",
        )
        self.assertEqual(res["language"], "typescript")
        self.assertGreaterEqual(res["metrics"]["total_callables"], 2)
        self.assertTrue(res["generated_code_syntax_valid"])


class TestArchitectAgent(unittest.TestCase):
    """Verify Arabic & English PRD to System Design Spec generation."""

    def setUp(self) -> None:
        self.architect = ArchitectAgent()

    def test_12_arabic_erp_payment_whatsapp_ticket_produces_complete_spec(self) -> None:
        ticket = (
            "نريد بناء منصة لإدارة الطلبات والمخزون (ERP) مع تسجيل دخول بصلاحيات الأدوار، "
            "وبوابة دفع فواتير واشتراكات، وإرسال إشعارات عبر واتساب، ولوحة تحليلات ومؤشرات أداء."
        )
        spec = self.architect.design(ticket=ticket, title="منصة ERP العربية", scale="enterprise")
        self.assertEqual(spec["detected_language"], "ar")
        domain_keys = {d["key"] for d in spec["domains"]}
        self.assertTrue({"auth", "payments", "orders_erp", "notifications", "analytics"}.issubset(domain_keys))
        self.assertGreaterEqual(len(spec["entities"]), 6)
        self.assertGreaterEqual(len(spec["api_contracts"]), 5)
        self.assertTrue(spec["mermaid_diagram"].startswith("flowchart TB"))
        self.assertIn("PaymentService", spec["mermaid_diagram"])
        self.assertIn("ARCH-", spec["spec_id"])
        self.assertGreaterEqual(spec["complexity"]["story_points"], 20)

    def test_13_english_ai_agents_rag_ticket_includes_vector_db_and_risks(self) -> None:
        ticket = (
            "Build a multi-agent AI assistant with Arabic/English RAG vector search, "
            "OAuth2 JWT authentication, and KPI telemetry dashboard."
        )
        spec = self.architect.design(ticket=ticket, scale="production")
        domain_keys = {d["key"] for d in spec["domains"]}
        self.assertIn("ai_agents", domain_keys)
        self.assertIn("auth", domain_keys)
        self.assertIn("VectorDB", spec["mermaid_diagram"])
        self.assertTrue(any(r["id"] == "RISK-AI-01" for r in spec["risks"]))


class TestPRReviewerAndBudgetGovernor(unittest.TestCase):
    """Verify unified 5-agent Director orchestrator, Merge Gate, diff parsing & Budget Governor."""

    def setUp(self) -> None:
        self.reviewer = PRReviewerAgent()

    def test_14_director_blocks_merge_on_critical_vulnerabilities(self) -> None:
        vuln_path = REPO_ROOT / "examples" / "sample_vulnerable_checkout.py"
        res = self.reviewer.review(
            code_or_diff=vuln_path.read_text(encoding="utf-8"),
            pr_title="feat(payments): express checkout",
            filename=vuln_path.name,
        )
        self.assertEqual(res["merge_gate"], MergeGate.BLOCK_SECURITY.value)
        self.assertLessEqual(res["release_readiness_score"], 45)
        self.assertEqual(len(res["timeline"]), 5)
        agents = [ev["agent"] for ev in res["timeline"]]
        self.assertEqual(agents, ["Director", "Architect", "Coder", "Security OWASP", "QA Engineer"])
        self.assertIn("BLOCK_SECURITY", res["pr_review_comment_md"])
        self.assertIn("حظر الدمج", res["gate_reason_ar"])

    def test_15_director_approves_clean_production_microservice(self) -> None:
        clean_path = REPO_ROOT / "examples" / "sample_clean_service.py"
        res = self.reviewer.review(
            code_or_diff=clean_path.read_text(encoding="utf-8"),
            pr_title="feat(orders): VAT pricing calculator",
            filename=clean_path.name,
        )
        self.assertEqual(res["merge_gate"], MergeGate.APPROVE.value)
        self.assertGreaterEqual(res["release_readiness_score"], 85)
        self.assertEqual(res["reports"]["security"]["total_findings"], 0)
        self.assertTrue(res["budget"]["within_budget"])

    def test_16_director_parses_unified_git_diff_and_blocks_injected_vulns(self) -> None:
        diff_path = REPO_ROOT / "examples" / "sample_pr_diff.diff"
        res = self.reviewer.review(
            code_or_diff=diff_path.read_text(encoding="utf-8"),
            pr_title="fix(billing): invoice export",
        )
        self.assertEqual(res["input_type"], "git_diff")
        self.assertIn("services/billing.py", res["files_analyzed"])
        self.assertEqual(res["merge_gate"], MergeGate.BLOCK_SECURITY.value)
        cwes = {f["cwe_id"] for f in res["reports"]["security"]["findings"]}
        self.assertIn("CWE-89", cwes)
        self.assertIn("CWE-78", cwes)

    def test_17_budget_governor_tracks_tokens_and_enforces_cap(self) -> None:
        gov = BudgetGovernor(max_budget_usd=0.01, max_tokens=1_000)
        gov.record("Architect", "a" * 2000, "b" * 3000, duration_ms=10.5)
        rep = gov.report()
        self.assertGreater(rep["total_tokens"], 1_000)
        self.assertFalse(rep["within_budget"])
        self.assertEqual(rep["status"], "BUDGET_EXCEEDED")


class TestMCPServer(unittest.TestCase):
    """Verify native JSON-RPC 2.0 MCP server methods and stdio framings."""

    def setUp(self) -> None:
        self.mcp = MCPServer()

    def test_18_mcp_initialize_ping_tools_list_and_resources(self) -> None:
        init = self.mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "arabic-multi-agent-devops-studio")
        self.assertIn("tools", init["result"]["capabilities"])

        ping = self.mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"})
        self.assertEqual(ping["result"], {})

        tools_resp = self.mcp.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        self.assertEqual(
            tool_names,
            {"design_architecture", "audit_code_security", "generate_qa_tests", "review_pull_request"},
        )

        # Notification returns None (no response)
        notif = self.mcp.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(notif)

        res_read = self.mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "devops-studio://policy/owasp-merge-gate"},
            }
        )
        self.assertIn("BLOCK_SECURITY", res_read["result"]["contents"][0]["text"])

    def test_19_mcp_tools_call_executes_all_four_agents(self) -> None:
        # 1. design_architecture
        r1 = self.mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "design_architecture", "arguments": {"ticket": "نظام فواتير ودفع إلكتروني"}},
            }
        )
        self.assertFalse(r1["result"]["isError"])
        self.assertIn("flowchart TB", r1["result"]["structuredContent"]["mermaid_diagram"])

        # 2. audit_code_security
        r2 = self.mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "audit_code_security", "arguments": {"code": "eval(user_input)"}},
            }
        )
        self.assertEqual(r2["result"]["structuredContent"]["severity_counts"]["CRITICAL"], 1)

        # 3. generate_qa_tests
        r3 = self.mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "generate_qa_tests", "arguments": {"code": "def add(a: int, b: int) -> int:\n    return a + b\n"}},
            }
        )
        self.assertTrue(r3["result"]["structuredContent"]["generated_code_syntax_valid"])

        # 4. review_pull_request
        r4 = self.mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "review_pull_request",
                    "arguments": {"code_or_diff": "import os\nos.system(cmd)", "pr_title": "bad pr"},
                },
            }
        )
        self.assertEqual(r4["result"]["structuredContent"]["merge_gate"], "BLOCK_SECURITY")

        # Unknown tool -> JSON-RPC -32602 error
        r_err = self.mcp.handle_request(
            {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "nonexistent", "arguments": {}}}
        )
        self.assertEqual(r_err["error"]["code"], -32602)

    def test_20_mcp_stdio_supports_newline_and_content_length_framing(self) -> None:
        # Newline-delimited JSON-RPC
        req1 = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8") + b"\n"
        out1 = io.BytesIO()
        self.mcp.serve_stdio(stdin=io.BytesIO(req1), stdout=out1)
        parsed1 = json.loads(out1.getvalue().decode("utf-8").strip())
        self.assertEqual(len(parsed1["result"]["tools"]), 4)

        # Content-Length framed JSON-RPC
        body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {}}).encode("utf-8")
        framed = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        out2 = io.BytesIO()
        self.mcp.serve_stdio(stdin=io.BytesIO(framed), stdout=out2)
        raw_out2 = out2.getvalue()
        self.assertTrue(raw_out2.startswith(b"Content-Length:"))
        _, json_part = raw_out2.split(b"\r\n\r\n", 1)
        parsed2 = json.loads(json_part.decode("utf-8"))
        self.assertEqual(parsed2["id"], 2)


class TestHTTPServerAndCLI(unittest.TestCase):
    """Live HTTP REST API + Mission Control Dashboard + CLI integration tests."""

    @classmethod
    def setUpClass(cls) -> None:
        os.environ["STUDIO_QUIET_LOGS"] = "true"
        cls.server = create_server(host="127.0.0.1", port=0)
        cls.port = cls.server.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _get(self, path: str) -> tuple[int, str]:
        with urllib.request.urlopen(f"{self.base_url}{path}", timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")

    def _post_json(self, path: str, payload: dict) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_21_http_api_endpoints_and_dashboard_live(self) -> None:
        # Dashboard HTML
        status, html = self._get("/")
        self.assertEqual(status, 200)
        self.assertIn("Arabic Multi-Agent DevOps Studio", html)

        # GET /api/health
        status, body = self._get("/api/health")
        self.assertEqual(status, 200)
        health = json.loads(body)
        self.assertEqual(health["status"], "healthy")
        self.assertEqual(len(health["squad_agents"]), 5)

        # GET /api/mcp-manifest
        status, body = self._get("/api/mcp-manifest")
        self.assertEqual(status, 200)
        manifest = json.loads(body)
        self.assertEqual(len(manifest["tools"]), 4)

        # POST /api/architect
        status, arch = self._post_json(
            "/api/architect",
            {"ticket": "بناء متجر إلكتروني مع دفع إلكتروني وإشعارات واتساب", "scale": "enterprise"},
        )
        self.assertEqual(status, 200)
        self.assertIn("flowchart TB", arch["mermaid_diagram"])

        # POST /api/security-audit
        status, sec = self._post_json(
            "/api/security-audit",
            {"code": "def f(x):\n    return eval(x)\n", "filename": "calc.py"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(sec["severity_counts"]["CRITICAL"], 1)

        # POST /api/qa-plan
        status, qa = self._post_json(
            "/api/qa-plan",
            {"code": "def multiply(a: int, b: int) -> int:\n    return a * b\n", "module_name": "math_ops"},
        )
        self.assertEqual(status, 200)
        self.assertTrue(qa["generated_code_syntax_valid"])

        # POST /api/pr-review
        clean_code = (REPO_ROOT / "examples" / "sample_clean_service.py").read_text(encoding="utf-8")
        status, pr = self._post_json(
            "/api/pr-review",
            {"code_or_diff": clean_code, "pr_title": "Clean PR", "filename": "order_pricing_service.py"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(pr["merge_gate"], "APPROVE")

        # 400 validation on empty body
        req = urllib.request.Request(
            f"{self.base_url}/api/security-audit",
            data=json.dumps({}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=5)
        self.assertEqual(ctx.exception.code, 400)

    def test_22_cli_commands_audit_review_and_architect(self) -> None:
        clean_file = str(REPO_ROOT / "examples" / "sample_clean_service.py")
        vuln_file = str(REPO_ROOT / "examples" / "sample_vulnerable_checkout.py")

        buf = io.StringIO()
        old_stdout = sys.stdout
        try:
            sys.stdout = buf
            rc_clean = cli_main(["review", clean_file, "--title", "Clean Check"])
            self.assertEqual(rc_clean, 0)

            rc_vuln = cli_main(["audit", vuln_file])
            self.assertEqual(rc_vuln, 2)

            rc_arch = cli_main(["architect", "Build payment gateway and WhatsApp alerts"])
            self.assertEqual(rc_arch, 0)
        finally:
            sys.stdout = old_stdout


if __name__ == "__main__":
    unittest.main(verbosity=2)
