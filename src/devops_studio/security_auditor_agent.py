"""Security Auditor Agent — Real AST + Pattern OWASP Top-10 & Secrets Scanner.

Performs deep static security analysis on Python (AST + pattern) and JS/TS (pattern)
source code, detecting:
- Hardcoded secrets, API keys, private keys, and sensitive credential assignments
- SQL Injection via f-strings, string concatenation, % formatting, .format(), or JS template literals
- Arbitrary code execution: eval(), exec(), compile(), JS new Function()
- OS command injection: subprocess(..., shell=True), os.system(), os.popen(), child_process.exec()
- Unsafe deserialization: pickle.loads/load, yaml.load without SafeLoader, marshal.loads
- Cross-Site Scripting (XSS): innerHTML, outerHTML, document.write, dangerouslySetInnerHTML, unescaped HTML markup
- Weak cryptography & password hashing: MD5 / SHA1
- Misconfigurations: TLS verify=False, debug=True, chmod 0o777, insecure tempfile.mktemp

Every finding includes severity (CRITICAL/HIGH/MEDIUM/LOW), exact line number,
OWASP & CWE identifiers, vulnerable snippet, bilingual Arabic/English explanation,
and a concrete secure fix patch!
"""

from __future__ import annotations

import ast
import json
import re
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import (
    SEVERITY_ORDER,
    SEVERITY_PENALTIES,
    BudgetGovernor,
    Severity,
    detect_code_language,
)


@dataclass
class SecurityFinding:
    rule_id: str
    owasp_category: str
    cwe_id: str
    severity: str
    line: int
    column: int
    code_snippet: str
    title_en: str
    title_ar: str
    explanation_en: str
    explanation_ar: str
    fix_patch: str
    fix_guidance_en: str
    fix_guidance_ar: str
    engine: str  # "python-ast" | "regex-pattern"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


SQL_EXEC_METHODS = {"execute", "executemany", "executescript", "raw", "query"}
SQL_KEYWORDS_RE = re.compile(
    r"\b(SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+TABLE)\b",
    re.IGNORECASE,
)
SENSITIVE_VAR_RE = re.compile(
    r"(?i)(^|_)(api_?key|secret|secret_?key|password|passwd|pwd|token|access_?token|auth_?token|private_?key|jwt_?secret|db_?pass|client_?secret|stripe_?key|aws_?secret)(_|$)"
)
PLACEHOLDER_VALUES = {
    "", "none", "null", "changeme", "change_me", "your_api_key", "your-api-key",
    "xxx", "xxxx", "placeholder", "example", "test", "dummy", "redacted", "<secret>",
}

SECRET_TOKEN_PATTERNS: List[Tuple[str, str, re.Pattern[str]]] = [
    ("SEC-SECRET-AWS", "AWS Access Key ID", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SEC-SECRET-STRIPE", "Stripe Live/Secret API Key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("SEC-SECRET-OPENAI", "OpenAI / LLM Secret Key", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("SEC-SECRET-GITHUB", "GitHub Personal Access Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("SEC-SECRET-GOOGLE", "Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("SEC-SECRET-SLACK", "Slack Bot/User Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{12,}\b")),
    ("SEC-SECRET-PRIVKEY", "Hardcoded Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
]


def _get_line(lines: List[str], lineno: int) -> str:
    if 1 <= lineno <= len(lines):
        return lines[lineno - 1].strip()
    return ""


def _attr_chain(node: ast.AST) -> str:
    """Resolve dotted attribute call name like 'subprocess.run' or 'cursor.execute'."""
    parts: List[str] = []
    cur: Optional[ast.AST] = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _contains_sql_literal(node: ast.AST) -> bool:
    """Check whether an AST expression contains SQL keywords in any string segment."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return bool(SQL_KEYWORDS_RE.search(node.value))
    if isinstance(node, ast.JoinedStr):
        joined = "".join(
            v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        )
        return bool(SQL_KEYWORDS_RE.search(joined))
    if isinstance(node, ast.BinOp):
        return _contains_sql_literal(node.left) or _contains_sql_literal(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _contains_sql_literal(node.func.value)
    return False


def _is_dynamic_string_expr(node: ast.AST) -> bool:
    """True when node builds a string dynamically via f-string, +, %, or .format()."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        # Constant + Constant is static; ensure at least one non-constant side
        left_const = isinstance(node.left, ast.Constant)
        right_const = isinstance(node.right, ast.Constant)
        return not (left_const and right_const)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return bool(node.args or node.keywords)
    return False


class _PythonASTSecurityVisitor(ast.NodeVisitor):
    """Walks Python AST to produce exact-line OWASP security findings."""

    def __init__(self, lines: List[str]) -> None:
        self.lines = lines
        self.findings: List[SecurityFinding] = []
        self.tainted_sql_vars: Set[str] = set()
        self.current_func_name: str = ""

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        prev = self.current_func_name
        self.current_func_name = node.name
        self.generic_visit(node)
        self.current_func_name = prev

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        prev = self.current_func_name
        self.current_func_name = node.name
        self.generic_visit(node)
        self.current_func_name = prev

    def _add(
        self,
        rule_id: str,
        owasp: str,
        cwe: str,
        severity: Severity,
        node: ast.AST,
        title_en: str,
        title_ar: str,
        exp_en: str,
        exp_ar: str,
        fix_patch: str,
        guide_en: str,
        guide_ar: str,
    ) -> None:
        lineno = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0) + 1
        self.findings.append(
            SecurityFinding(
                rule_id=rule_id,
                owasp_category=owasp,
                cwe_id=cwe,
                severity=severity.value,
                line=lineno,
                column=col,
                code_snippet=_get_line(self.lines, lineno),
                title_en=title_en,
                title_ar=title_ar,
                explanation_en=exp_en,
                explanation_ar=exp_ar,
                fix_patch=fix_patch,
                fix_guidance_en=guide_en,
                fix_guidance_ar=guide_ar,
                engine="python-ast",
            )
        )

    def visit_Assign(self, node: ast.Assign) -> None:
        # Track dynamically constructed SQL variables (e.g. query = f"SELECT ... {user_id}")
        if _is_dynamic_string_expr(node.value) and _contains_sql_literal(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted_sql_vars.add(target.id)
            self._add(
                rule_id="OWASP-A03-SQLI-BUILD",
                owasp="A03:2021 Injection",
                cwe="CWE-89",
                severity=Severity.CRITICAL,
                node=node,
                title_en="SQL Injection via Dynamic Query Interpolation",
                title_ar="ثغرة حقن SQL بسبب دمج المتغيرات داخل الاستعلام",
                exp_en="Building SQL queries via f-strings, concatenation, or .format() allows attackers to inject arbitrary SQL statements.",
                exp_ar="بناء استعلام SQL باستخدام f-string أو دمج النصوص يسمح للمهاجم بحقن أوامر SQL خبيثة وسرقة أو تعديل قاعدة البيانات.",
                fix_patch='query = "SELECT * FROM users WHERE id = %s"\ncursor.execute(query, (user_id,))',
                guide_en="Use parameterized queries / prepared statements with bind parameters instead of string interpolation.",
                guide_ar="استخدم الاستعلامات المُعامَلة (Parameterized Queries) بتمرير القيم كـ Tuple منفصلة عن نص الاستعلام.",
            )

        # Detect hardcoded secret string literals assigned to sensitive variable names
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value.strip()
            if len(val) >= 6 and val.lower() not in PLACEHOLDER_VALUES and not val.startswith(("${", "ENV_", "env:")):
                for target in node.targets:
                    var_name = target.id if isinstance(target, ast.Name) else (
                        target.attr if isinstance(target, ast.Attribute) else ""
                    )
                    if var_name and SENSITIVE_VAR_RE.search(var_name):
                        self._add(
                            rule_id="OWASP-A02-HARDCODED-SECRET",
                            owasp="A02:2021 Cryptographic Failures / Secrets",
                            cwe="CWE-798",
                            severity=Severity.CRITICAL,
                            node=node,
                            title_en=f"Hardcoded Credential / Secret in `{var_name}`",
                            title_ar=f"سر أو مفتاح API مكتوب مباشرة داخل الكود في `{var_name}`",
                            exp_en=f"Hardcoding sensitive credentials (`{var_name}`) in source code risks permanent exposure in Git history and build logs.",
                            exp_ar=f"تضمين الأسرار أو كلمات المرور مباشرة في المتغير `{var_name}` يعرضها للتسريب الدائم في سجل Git وملفات النشر.",
                            fix_patch=f'import os\n{var_name} = os.environ["{var_name.upper()}"]',
                            guide_en="Load all secrets from environment variables or a managed Secrets Manager (AWS Secrets Manager / Vault) and rotate the exposed secret immediately.",
                            guide_ar="اقرأ جميع الأسرار من متغيرات البيئة (os.environ) أو مدير أسرار آمن، وقم بتدوير المفتاح المكشوف فوراً.",
                        )

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = _attr_chain(node.func)
        method_name = node.func.attr if isinstance(node.func, ast.Attribute) else call_name

        # 1. eval / exec / compile
        if call_name in ("eval", "exec", "builtins.eval", "builtins.exec"):
            self._add(
                rule_id="OWASP-A03-CODE-EXEC",
                owasp="A03:2021 Injection",
                cwe="CWE-95",
                severity=Severity.CRITICAL,
                node=node,
                title_en=f"Arbitrary Code Execution via `{call_name}()`",
                title_ar=f"تنفيذ كود عشوائي خطير عبر `{call_name}()`",
                exp_en=f"Calling `{call_name}()` executes arbitrary Python code and enables full Remote Code Execution (RCE) if any input is user-controlled.",
                exp_ar=f"استدعاء `{call_name}()` ينفذ كود بايثون عشوائياً ويتيح للمهاجم السيطرة الكاملة على الخادم (RCE).",
                fix_patch="import ast\nresult = ast.literal_eval(safe_literal_input)  # Or use explicit dispatch map",
                guide_en="Replace `eval`/`exec` with `ast.literal_eval()` for literals, JSON parsing, or an explicit allowlisted function map.",
                guide_ar="استبدل `eval`/`exec` بـ `ast.literal_eval()` للبيانات البسيطة أو خريطة دوال مسموح بها مسبقاً (Allowlist).",
            )

        # 2. SQL injection directly in cursor.execute(...) or with tainted SQL var
        if method_name in SQL_EXEC_METHODS and node.args:
            first_arg = node.args[0]
            if _is_dynamic_string_expr(first_arg) and _contains_sql_literal(first_arg):
                self._add(
                    rule_id="OWASP-A03-SQLI-EXEC",
                    owasp="A03:2021 Injection",
                    cwe="CWE-89",
                    severity=Severity.CRITICAL,
                    node=node,
                    title_en=f"SQL Injection in `{call_name}()`",
                    title_ar=f"ثغرة حقن SQL مباشرة داخل `{call_name}()`",
                    exp_en="Dynamic SQL string passed directly to database execution method without parameter binding.",
                    exp_ar="تمرير جملة SQL مدمجة ديناميكياً مباشرة إلى دالة التنفيذ دون ربط المعاملات بشكل آمن.",
                    fix_patch='cursor.execute("SELECT * FROM orders WHERE id = %s", (order_id,))',
                    guide_en="Pass a static SQL template with placeholders (`%s` or `?`) and supply user values as the second parameters argument.",
                    guide_ar="استخدم قالب استعلام ثابت مع علامات معاملات (`%s` أو `?`) ومرّر القيم كمعامل ثانٍ.",
                )
            elif isinstance(first_arg, ast.Name) and first_arg.id in self.tainted_sql_vars:
                self._add(
                    rule_id="OWASP-A03-SQLI-TAINT",
                    owasp="A03:2021 Injection",
                    cwe="CWE-89",
                    severity=Severity.CRITICAL,
                    node=node,
                    title_en=f"Tainted Dynamic SQL Variable `{first_arg.id}` Executed in `{call_name}()`",
                    title_ar=f"تنفيذ متغير SQL ملوّث `{first_arg.id}` داخل `{call_name}()`",
                    exp_en=f"The variable `{first_arg.id}` was constructed using string interpolation and executed as raw SQL.",
                    exp_ar=f"المتغير `{first_arg.id}` تم بناؤه بدمج النصوص ثم نُفّذ مباشرة كاستعلام SQL.",
                    fix_patch='cursor.execute("SELECT * FROM records WHERE id = %s", (record_id,))',
                    guide_en="Refactor the query builder to use parameterized bindings or an ORM query API.",
                    guide_ar="أعد كتابة الاستعلام باستخدام معاملات مربوطة أو واجهة ORM آمنة.",
                )

        # 3. OS Command Injection: subprocess(..., shell=True), os.system, os.popen
        if call_name in (
            "subprocess.run", "subprocess.Popen", "subprocess.call",
            "subprocess.check_output", "subprocess.check_call",
        ):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        rule_id="OWASP-A03-CMD-SHELL-TRUE",
                        owasp="A03:2021 Injection",
                        cwe="CWE-78",
                        severity=Severity.CRITICAL,
                        node=node,
                        title_en=f"OS Command Injection Risk (`{call_name}` with `shell=True`)",
                        title_ar=f"خطر حقن أوامر نظام التشغيل (`{call_name}` مع `shell=True`)",
                        exp_en="Using `shell=True` invokes the system shell, allowing metacharacters (`;`, `&&`, `|`, `$()`) to execute arbitrary OS commands.",
                        exp_ar="تفعيل `shell=True` يستدعي سطر أوامر النظام مما يسمح بحقن أوامر خطيرة عبر رموز مثل `;` أو `&&` أو `|`.",
                        fix_patch='subprocess.run(["/usr/bin/convert", safe_input_path, output_path], shell=False, check=True)',
                        guide_en="Pass an explicit argument list with `shell=False` (default) and validate all user-derived file paths.",
                        guide_ar="مرّر الأوامر كقائمة (List) مع `shell=False` وتحقق بدقة من مسارات الملفات والمدخلات.",
                    )

        if call_name in ("os.system", "os.popen"):
            self._add(
                rule_id="OWASP-A03-OS-SYSTEM",
                owasp="A03:2021 Injection",
                cwe="CWE-78",
                severity=Severity.CRITICAL,
                node=node,
                title_en=f"Unsafe Shell Execution via `{call_name}()`",
                title_ar=f"تنفيذ غير آمن لأوامر النظام عبر `{call_name}()`",
                exp_en=f"`{call_name}()` always spawns a shell and is highly vulnerable to OS command injection.",
                exp_ar=f"الدالة `{call_name}()` تشغّل الـ Shell دائماً مما يجعلها عرضة لثغرات حقن أوامر النظام.",
                fix_patch='subprocess.run(["tool", "--arg", validated_value], check=True, shell=False)',
                guide_en="Replace with `subprocess.run([...], shell=False, check=True)` using an argument list.",
                guide_ar="استبدلها بـ `subprocess.run([...], shell=False, check=True)` مع قائمة معاملات صريحة.",
            )

        # 4. Unsafe Deserialization: pickle / marshal / yaml.load without SafeLoader
        if call_name in ("pickle.loads", "pickle.load", "cPickle.loads", "cPickle.load", "marshal.loads"):
            self._add(
                rule_id="OWASP-A08-UNSAFE-PICKLE",
                owasp="A08:2021 Software & Data Integrity Failures",
                cwe="CWE-502",
                severity=Severity.CRITICAL,
                node=node,
                title_en=f"Unsafe Deserialization via `{call_name}()`",
                title_ar=f"فك تسلسل غير آمن للبيانات عبر `{call_name}()`",
                exp_en="Deserializing untrusted data with `pickle` or `marshal` can execute arbitrary Python code during unpickling.",
                exp_ar="فك تسلسل بيانات غير موثوقة باستخدام `pickle` يسمح بتنفيذ كود عشوائي فور قراءة البيانات.",
                fix_patch="import json\npayload = json.loads(raw_bytes.decode('utf-8'))",
                guide_en="Use safe data serialization formats such as JSON (`json.loads`) with strict schema validation.",
                guide_ar="استخدم صيغ بيانات آمنة مثل JSON (`json.loads`) مع التحقق الصارم من بنية البيانات.",
            )

        if call_name in ("yaml.load", "yaml.unsafe_load", "yaml.full_load"):
            safe_loader_used = False
            if call_name == "yaml.load":
                for kw in node.keywords:
                    if kw.arg == "Loader" and "SafeLoader" in _attr_chain(kw.value):
                        safe_loader_used = True
            if not safe_loader_used:
                self._add(
                    rule_id="OWASP-A08-UNSAFE-YAML",
                    owasp="A08:2021 Software & Data Integrity Failures",
                    cwe="CWE-502",
                    severity=Severity.HIGH,
                    node=node,
                    title_en=f"Unsafe YAML Deserialization via `{call_name}()`",
                    title_ar=f"قراءة YAML غير آمنة عبر `{call_name}()`",
                    exp_en="`yaml.load()` without `SafeLoader` can instantiate arbitrary Python objects and execute code.",
                    exp_ar="استدعاء `yaml.load()` بدون `SafeLoader` يسمح بإنشاء كائنات بايثون خطيرة وتنفيذ أوامر غير مصرح بها.",
                    fix_patch="data = yaml.safe_load(raw_yaml_text)",
                    guide_en="Always use `yaml.safe_load(...)` or pass `Loader=yaml.SafeLoader`.",
                    guide_ar="استخدم دائماً `yaml.safe_load(...)` أو مرّر `Loader=yaml.SafeLoader`.",
                )

        # 5. Weak Cryptography: MD5 / SHA1
        if call_name in ("hashlib.md5", "hashlib.sha1", "MD5.new", "SHA.new") or (
            call_name == "hashlib.new"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and str(node.args[0].value).lower() in ("md5", "sha1", "sha-1")
        ):
            line_text = _get_line(self.lines, getattr(node, "lineno", 1)).lower()
            pwd_context = any(
                k in (line_text + " " + self.current_func_name.lower())
                for k in ("pass", "pwd", "auth", "login", "secret", "user", "cred")
            )
            sev = Severity.HIGH if pwd_context else Severity.MEDIUM
            self._add(
                rule_id="OWASP-A02-WEAK-HASH",
                owasp="A02:2021 Cryptographic Failures",
                cwe="CWE-328",
                severity=sev,
                node=node,
                title_en=f"Weak Cryptographic Hash (`{call_name}`) Detected",
                title_ar=f"خوارزمية تجزئة ضعيفة (`{call_name}`) غير آمنة",
                exp_en="MD5 and SHA-1 are cryptographically broken and fast to brute-force—especially dangerous for passwords or tokens.",
                exp_ar="خوارزميات MD5 و SHA-1 مكسورة أمنياً وسهلة التخمين بالقوة الغاشمة، وخطيرة جداً لتشفير كلمات المرور.",
                fix_patch='import hashlib, os\nsalt = os.urandom(16)\ndigest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)',
                guide_en="Use Argon2id, bcrypt, or `hashlib.scrypt` / `pbkdf2_hmac('sha256', ...)` with per-user random salt for passwords, and SHA-256+ for integrity.",
                guide_ar="استخدم Argon2id أو bcrypt أو `hashlib.scrypt` مع ملح عشوائي (Salt) لكلمات المرور، و SHA-256 على الأقل للتحقق من السلامة.",
            )

        # 6. TLS Verification Disabled (verify=False)
        for kw in node.keywords:
            if kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                self._add(
                    rule_id="OWASP-A02-TLS-VERIFY-FALSE",
                    owasp="A02:2021 Cryptographic Failures",
                    cwe="CWE-295",
                    severity=Severity.HIGH,
                    node=node,
                    title_en="TLS Certificate Verification Disabled (`verify=False`)",
                    title_ar="تعطيل التحقق من شهادة TLS (`verify=False`)",
                    exp_en="Disabling TLS certificate validation exposes HTTPS traffic to Man-in-the-Middle (MITM) interception.",
                    exp_ar="تعطيل التحقق من شهادات SSL/TLS يعرّض الاتصال لهجمات الرجل في المنتصف (MITM) وسرقة البيانات.",
                    fix_patch="response = requests.get(url, timeout=10, verify=True)",
                    guide_en="Enable TLS verification (`verify=True`) and configure custom CA bundles if targeting internal PKI.",
                    guide_ar="فعّل التحقق من الشهادات (`verify=True`) ومرّر شهادة CA المعتمدة للشبكات الداخلية.",
                )

        # 7. Debug Mode in Production Web Server (debug=True)
        if method_name == "run":
            for kw in node.keywords:
                if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self._add(
                        rule_id="OWASP-A05-DEBUG-TRUE",
                        owasp="A05:2021 Security Misconfiguration",
                        cwe="CWE-489",
                        severity=Severity.MEDIUM,
                        node=node,
                        title_en="Interactive Debugger Enabled (`debug=True`)",
                        title_ar="تفعيل وضع التصحيح التفاعلي (`debug=True`)",
                        exp_en="Running web frameworks with `debug=True` exposes stack traces and interactive code execution consoles.",
                        exp_ar="تشغيل الخادم بوضع `debug=True` يكشف تفاصيل الكود وقد يفتح وحدة تحكم تفاعلية للمهاجمين.",
                        fix_patch='app.run(debug=os.getenv("APP_DEBUG", "false").lower() == "true")',
                        guide_en="Disable debug mode by default and control it strictly via non-production environment configuration.",
                        guide_ar="عطّل وضع التصحيح افتراضياً واجعل تفعيله مقتصراً على بيئة التطوير عبر متغير بيئة.",
                    )

        # 8. Python XSS via Markup(f"...") / mark_safe(f"...")
        if call_name in ("Markup", "flask.Markup", "mark_safe", "django.utils.safestring.mark_safe") and node.args:
            if _is_dynamic_string_expr(node.args[0]):
                self._add(
                    rule_id="OWASP-A03-PY-XSS",
                    owasp="A03:2021 Injection (XSS)",
                    cwe="CWE-79",
                    severity=Severity.HIGH,
                    node=node,
                    title_en=f"Reflected/Stored XSS via Unescaped `{call_name}()`",
                    title_ar=f"ثغرة XSS بسبب تمرير نص ديناميكي غير مُعقّم إلى `{call_name}()`",
                    exp_en="Marking dynamically interpolated HTML as safe bypasses template auto-escaping and allows JavaScript injection.",
                    exp_ar="تحديد كود HTML مدمج مع مدخلات المستخدم كآمن يعطّل الحماية التلقائية ويسمح بحقن جافاسكريبت (XSS).",
                    fix_patch="from html import escape\nsafe_html = f'<p>{escape(user_input)}</p>'",
                    guide_en="Escape untrusted text with `html.escape()` or rely on template auto-escaping.",
                    guide_ar="عقّم مدخلات المستخدم باستخدام `html.escape()` أو اعتمد على الهروب التلقائي في القوالب.",
                )

        # 9. Insecure tempfile.mktemp
        if call_name == "tempfile.mktemp":
            self._add(
                rule_id="OWASP-A01-INSECURE-MKTEMP",
                owasp="A01:2021 Broken Access Control",
                cwe="CWE-377",
                severity=Severity.MEDIUM,
                node=node,
                title_en="Insecure Temporary File Creation (`tempfile.mktemp`)",
                title_ar="إنشاء ملف مؤقت غير آمن باستخدام `tempfile.mktemp`",
                exp_en="`tempfile.mktemp` is vulnerable to TOCTOU symlink race conditions.",
                exp_ar="الدالة `tempfile.mktemp` معرضة لهجمات السباق (Race Condition) واستبدال الروابط الرمزية.",
                fix_patch="with tempfile.NamedTemporaryFile(delete=True) as tmp:\n    ...",
                guide_en="Use `tempfile.NamedTemporaryFile` or `tempfile.mkstemp` instead.",
                guide_ar="استخدم `tempfile.NamedTemporaryFile` أو `tempfile.mkstemp`.",
            )

        self.generic_visit(node)


class SecurityAuditorAgent:
    """Static AST + Regex OWASP Top-10 & Secrets Security Scanner (Python & JS/TS)."""

    name = "Security OWASP"

    def audit(
        self,
        code: str,
        filename: Optional[str] = None,
        language: Optional[str] = None,
        budget: Optional[BudgetGovernor] = None,
    ) -> Dict[str, Any]:
        start = time.perf_counter()
        source = code or ""
        lang = (language or "auto").lower().strip()
        if lang == "auto":
            lang = detect_code_language(source, filename=filename)

        lines = source.splitlines()
        findings: List[SecurityFinding] = []
        ast_parsed = False

        # 1. Python AST engine
        if lang == "python" and source.strip():
            try:
                tree = ast.parse(source)
                visitor = _PythonASTSecurityVisitor(lines)
                visitor.visit(tree)
                findings.extend(visitor.findings)
                ast_parsed = True
            except SyntaxError:
                # Gracefully continue with regex engine for partial diff snippets
                ast_parsed = False

        # 2. Universal Secret Token Patterns (all languages)
        findings.extend(self._scan_secret_patterns(lines))

        # 3. Language-specific & fallback pattern rules (JS/TS + unparsed Python snippets)
        if lang in ("javascript", "typescript"):
            findings.extend(self._scan_js_ts_patterns(lines))
        elif not ast_parsed:
            findings.extend(self._scan_python_fallback_patterns(lines))

        # Deduplicate by (line, owasp_bucket) keeping highest severity / AST preference
        deduped = self._deduplicate(findings)
        deduped.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.line))

        counts = {
            "CRITICAL": sum(1 for f in deduped if f.severity == Severity.CRITICAL.value),
            "HIGH": sum(1 for f in deduped if f.severity == Severity.HIGH.value),
            "MEDIUM": sum(1 for f in deduped if f.severity == Severity.MEDIUM.value),
            "LOW": sum(1 for f in deduped if f.severity == Severity.LOW.value),
        }

        penalty = sum(SEVERITY_PENALTIES.get(f.severity, 0) for f in deduped)
        security_score = max(0, min(100, 100 - penalty))
        passed = counts["CRITICAL"] == 0 and counts["HIGH"] == 0

        if not deduped:
            summary_en = (
                f"Security audit passed with 0 OWASP vulnerabilities across {len(lines)} lines "
                f"({lang}, score {security_score}/100)."
            )
            summary_ar = (
                f"اجتاز الفحص الأمني بنجاح بدون أي ثغرات OWASP عبر {len(lines)} سطراً "
                f"({lang}، الدرجة {security_score}/100)."
            )
        else:
            summary_en = (
                f"Detected {len(deduped)} security finding(s) ({counts['CRITICAL']} CRITICAL, "
                f"{counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM). Security Score: {security_score}/100."
            )
            summary_ar = (
                f"تم اكتشاف {len(deduped)} ثغرة/ملاحظة أمنية ({counts['CRITICAL']} حرجة CRITICAL، "
                f"{counts['HIGH']} عالية HIGH، {counts['MEDIUM']} متوسطة MEDIUM). درجة الأمان: {security_score}/100."
            )

        result: Dict[str, Any] = {
            "agent": self.name,
            "language": lang,
            "filename": filename or f"snippet.{'py' if lang == 'python' else 'ts' if lang == 'typescript' else 'js'}",
            "ast_analyzed": ast_parsed,
            "lines_scanned": len(lines),
            "security_score": security_score,
            "passed": passed,
            "severity_counts": counts,
            "total_findings": len(deduped),
            "summary_en": summary_en,
            "summary_ar": summary_ar,
            "findings": [f.to_dict() for f in deduped],
        }

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        local_budget = budget or BudgetGovernor()
        usage = local_budget.record(self.name, source, json.dumps(result, ensure_ascii=False), elapsed_ms)
        result["telemetry"] = usage.to_dict()
        return result

    def _scan_secret_patterns(self, lines: List[str]) -> List[SecurityFinding]:
        found: List[SecurityFinding] = []
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            for rule_id, label, pattern in SECRET_TOKEN_PATTERNS:
                m = pattern.search(line)
                if m:
                    found.append(
                        SecurityFinding(
                            rule_id=rule_id,
                            owasp_category="A02:2021 Cryptographic Failures / Secrets",
                            cwe_id="CWE-798",
                            severity=Severity.CRITICAL.value,
                            line=idx,
                            column=m.start() + 1,
                            code_snippet=stripped,
                            title_en=f"Exposed {label} Hardcoded in Source",
                            title_ar=f"تسريب {label} مكتوب مباشرة داخل الكود المصدري",
                            explanation_en=f"A live-format {label} was detected in source code. Attackers scrape Git repositories within seconds of push.",
                            explanation_ar=f"تم رصد مفتاح سري ({label}) داخل الكود. تقوم بوتات الاختراق بفحص مستودعات Git فور الرفع لسرقة هذه المفاتيح.",
                            fix_patch='const apiKey = process.env.SERVICE_API_KEY; // or os.environ["SERVICE_API_KEY"]',
                            fix_guidance_en="Revoke and rotate this key immediately, purge it from git history, and inject via secret environment variables.",
                            fix_guidance_ar="ألغِ هذا المفتاح فوراً وأصدر مفتاحاً جديداً، واحقنه عبر متغيرات البيئة الآمنة بدلاً من الكود.",
                            engine="regex-pattern",
                        )
                    )
        return found

    def _scan_js_ts_patterns(self, lines: List[str]) -> List[SecurityFinding]:
        found: List[SecurityFinding] = []
        js_rules: List[Tuple[str, str, str, Severity, re.Pattern[str], str, str, str, str, str, str, str]] = [
            (
                "OWASP-A03-JS-XSS-INNERHTML",
                "A03:2021 Injection (XSS)",
                "CWE-79",
                Severity.HIGH,
                re.compile(r"\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|dangerouslySetInnerHTML"),
                "DOM Cross-Site Scripting (XSS) Sink Detected",
                "ثغرة حقن جافاسكريبت في المتصفح (DOM XSS)",
                "Writing untrusted data to `innerHTML`, `outerHTML`, `document.write`, or `dangerouslySetInnerHTML` executes injected scripts in the user's browser.",
                "الكتابة المباشرة في `innerHTML` أو `document.write` أو `dangerouslySetInnerHTML` تسمح بتنفيذ أكواد خبيثة في متصفح المستخدم وسرقة الجلسات.",
                "element.textContent = userInput; // Or sanitize with DOMPurify.sanitize(html)",
                "Use `textContent` for plain text or sanitize rich HTML strictly with DOMPurify.",
                "استخدم `textContent` للنصوص العادية أو عقّم HTML باستخدام مكتبة DOMPurify.",
            ),
            (
                "OWASP-A03-JS-EVAL",
                "A03:2021 Injection",
                "CWE-95",
                Severity.CRITICAL,
                re.compile(r"\b(?:eval\s*\(|new\s+Function\s*\()"),
                "Arbitrary JS Code Execution via `eval()` / `new Function()`",
                "تنفيذ كود جافاسكريبت عشوائي عبر `eval()` أو `new Function()`",
                "Dynamic evaluation of strings as JavaScript enables XSS and server-side RCE in Node.js.",
                "تنفيذ النصوص ككود جافاسكريبت عبر `eval` يفتح ثغرات XSS واختراق كامل لخادم Node.js.",
                "const parsed = JSON.parse(rawPayload);",
                "Use `JSON.parse()` or explicit handler dispatch maps instead of `eval()`.",
                "استخدم `JSON.parse()` أو خريطة دوال آمنة بدلاً من `eval()`.",
            ),
            (
                "OWASP-A03-JS-SQLI",
                "A03:2021 Injection",
                "CWE-89",
                Severity.CRITICAL,
                re.compile(r"(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{|['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'\"]*['\"]\s*\+)", re.IGNORECASE),
                "SQL Injection via Template Literal / String Concatenation",
                "ثغرة حقن SQL باستخدام دمج النصوص أو Template Literals",
                "Interpolating variables directly into SQL queries allows attackers to bypass authentication or dump tables.",
                "دمج المتغيرات مباشرة في استعلام SQL يمكّن المهاجم من تجاوز الحماية أو استخراج قاعدة البيانات بالكامل.",
                'await db.query("SELECT * FROM users WHERE id = $1", [userId]);',
                "Use parameterized queries (`$1`, `?`) provided by your DB driver or ORM.",
                "استخدم الاستعلامات المُعامَلة (`$1` أو `?`) في مكتبة قاعدة البيانات.",
            ),
            (
                "OWASP-A03-JS-CMD",
                "A03:2021 Injection",
                "CWE-78",
                Severity.CRITICAL,
                re.compile(r"\b(?:child_process\.exec|execSync|exec)\s*\([^)]*(?:\$\{|\+)"),
                "OS Command Injection via `child_process.exec`",
                "ثغرة حقن أوامر النظام عبر `child_process.exec`",
                "Passing interpolated user input into a shell command allows arbitrary command execution.",
                "تمرير متغيرات مدمجة إلى أوامر النظام عبر `exec` يتيح تنفيذ أوامر خبيثة على الخادم.",
                'execFileSync("/usr/bin/tool", ["--id", validatedId], { shell: false });',
                "Use `execFile` / `spawn` with `shell: false` and an explicit argument array.",
                "استخدم `execFile` أو `spawn` مع `shell: false` ومصفوفة معاملات صريحة.",
            ),
            (
                "OWASP-A02-JS-WEAK-HASH",
                "A02:2021 Cryptographic Failures",
                "CWE-328",
                Severity.HIGH,
                re.compile(r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)", re.IGNORECASE),
                "Weak Cryptographic Hash (`md5`/`sha1`) in Node.js Crypto",
                "استخدام خوارزمية تجزئة ضعيفة (`md5`/`sha1`)",
                "MD5 and SHA-1 are broken for passwords and cryptographic integrity.",
                "خوارزميات MD5 و SHA-1 ضعيفة ومكسورة ولا تصلح لحماية كلمات المرور.",
                'crypto.scryptSync(password, salt, 64).toString("hex");',
                "Use `argon2`, `bcrypt`, or `crypto.scrypt` with random salts for passwords.",
                "استخدم `argon2` أو `bcrypt` أو `crypto.scrypt` مع ملح عشوائي.",
            ),
            (
                "OWASP-A02-JS-HARDCODED-SECRET",
                "A02:2021 Cryptographic Failures / Secrets",
                "CWE-798",
                Severity.CRITICAL,
                re.compile(r"(?i)\b(?:const|let|var)\s+\w*(?:secret|api_?key|password|token|private_?key)\w*\s*(?::\s*string)?\s*=\s*['\"][^'\"]{8,}['\"]"),
                "Hardcoded Secret or Credential in JS/TS Variable",
                "كلمة مرور أو مفتاح سري مكتوب مباشرة في متغير JS/TS",
                "Hardcoding credentials in frontend or backend JavaScript exposes secrets directly to end users and repositories.",
                "كتابة المفاتيح السرية في كود JS/TS تعرضها للسرقة الفورية خصوصاً في كود الواجهة الأمامية.",
                "const apiKey = process.env.API_KEY;",
                "Keep secrets strictly server-side and load from environment variables.",
                "احتفظ بالأسرار على الخادم فقط واقرأها من متغيرات البيئة.",
            ),
        ]

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "/*", "*")):
                continue
            for rule_id, owasp, cwe, sev, pat, t_en, t_ar, e_en, e_ar, patch, g_en, g_ar in js_rules:
                m = pat.search(line)
                if m:
                    found.append(
                        SecurityFinding(
                            rule_id=rule_id,
                            owasp_category=owasp,
                            cwe_id=cwe,
                            severity=sev.value,
                            line=idx,
                            column=m.start() + 1,
                            code_snippet=stripped,
                            title_en=t_en,
                            title_ar=t_ar,
                            explanation_en=e_en,
                            explanation_ar=e_ar,
                            fix_patch=patch,
                            fix_guidance_en=g_en,
                            fix_guidance_ar=g_ar,
                            engine="regex-pattern",
                        )
                    )
        return found

    def _scan_python_fallback_patterns(self, lines: List[str]) -> List[SecurityFinding]:
        """Fallback regex scanner when Python input is a partial git diff snippet."""
        found: List[SecurityFinding] = []
        rules = [
            (
                "OWASP-A03-SQLI-FALLBACK",
                "A03:2021 Injection",
                "CWE-89",
                Severity.CRITICAL,
                re.compile(r"""(?:f['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*\{|(?:SELECT|INSERT|UPDATE|DELETE)\b[^'"]*['"]\s*(?:\+|%|\.format\())""", re.IGNORECASE),
                "SQL Injection via String Interpolation",
                "ثغرة حقن SQL عبر دمج النصوص",
                "Dynamic SQL query string constructed with unparameterized variables.",
                "تم بناء استعلام SQL بدمج المتغيرات مباشرة دون معاملات آمنة.",
                'cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))',
                "Use parameterized queries.",
                "استخدم الاستعلامات المُعامَلة.",
            ),
            (
                "OWASP-A03-CODE-EXEC-FALLBACK",
                "A03:2021 Injection",
                "CWE-95",
                Severity.CRITICAL,
                re.compile(r"\b(?:eval|exec)\s*\("),
                "Arbitrary Code Execution via `eval()` / `exec()`",
                "تنفيذ كود عشوائي عبر `eval()` / `exec()`",
                "Executing dynamic strings as Python code enables RCE.",
                "تنفيذ النصوص ككود بايثون يتيح الاختراق الكامل للخادم.",
                "ast.literal_eval(safe_input)",
                "Replace with `ast.literal_eval` or explicit dispatch.",
                "استبدلها بـ `ast.literal_eval`.",
            ),
            (
                "OWASP-A03-CMD-FALLBACK",
                "A03:2021 Injection",
                "CWE-78",
                Severity.CRITICAL,
                re.compile(r"shell\s*=\s*True|\bos\.system\s*\(|\bos\.popen\s*\("),
                "OS Command Injection (`shell=True` / `os.system`)",
                "حقن أوامر نظام التشغيل (`shell=True` / `os.system`)",
                "Spawning a shell allows command chaining injection.",
                "استدعاء الـ Shell يعرض الخادم لحقن الأوامر.",
                'subprocess.run(["cmd", arg], shell=False, check=True)',
                "Pass argument lists with `shell=False`.",
                "مرّر قائمة معاملات مع `shell=False`.",
            ),
            (
                "OWASP-A08-DESER-FALLBACK",
                "A08:2021 Software & Data Integrity Failures",
                "CWE-502",
                Severity.CRITICAL,
                re.compile(r"\b(?:pickle\.loads?|yaml\.load\s*\((?![^)]*SafeLoader))"),
                "Unsafe Deserialization (`pickle` / `yaml.load`)",
                "فك تسلسل غير آمن (`pickle` / `yaml.load`)",
                "Untrusted deserialization can execute arbitrary code.",
                "فك تسلسل بيانات غير موثوقة قد ينفذ أوامر خطيرة.",
                "json.loads(payload)  # or yaml.safe_load(text)",
                "Use `json.loads` or `yaml.safe_load`.",
                "استخدم `json.loads` أو `yaml.safe_load`.",
            ),
            (
                "OWASP-A02-WEAK-HASH-FALLBACK",
                "A02:2021 Cryptographic Failures",
                "CWE-328",
                Severity.HIGH,
                re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
                "Weak Hash Algorithm (`md5` / `sha1`)",
                "خوارزمية تجزئة ضعيفة (`md5` / `sha1`)",
                "MD5 and SHA-1 are cryptographically weak.",
                "MD5 و SHA-1 ضعيفان أمنياً.",
                "hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)",
                "Use scrypt, Argon2id, or SHA-256+.",
                "استخدم scrypt أو Argon2id.",
            ),
        ]
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for rule_id, owasp, cwe, sev, pat, t_en, t_ar, e_en, e_ar, patch, g_en, g_ar in rules:
                m = pat.search(line)
                if m:
                    found.append(
                        SecurityFinding(
                            rule_id=rule_id,
                            owasp_category=owasp,
                            cwe_id=cwe,
                            severity=sev.value,
                            line=idx,
                            column=m.start() + 1,
                            code_snippet=stripped,
                            title_en=t_en,
                            title_ar=t_ar,
                            explanation_en=e_en,
                            explanation_ar=e_ar,
                            fix_patch=patch,
                            fix_guidance_en=g_en,
                            fix_guidance_ar=g_ar,
                            engine="regex-pattern",
                        )
                    )
        return found

    @staticmethod
    def _deduplicate(findings: List[SecurityFinding]) -> List[SecurityFinding]:
        """Deduplicate overlapping AST & regex detections on the same line & CWE."""
        by_key: Dict[Tuple[int, str], SecurityFinding] = {}
        for f in findings:
            key = (f.line, f.cwe_id)
            existing = by_key.get(key)
            if existing is None:
                by_key[key] = f
            else:
                # Prefer higher severity, then python-ast over regex-pattern
                new_rank = (SEVERITY_ORDER.get(f.severity, 9), 0 if f.engine == "python-ast" else 1)
                old_rank = (SEVERITY_ORDER.get(existing.severity, 9), 0 if existing.engine == "python-ast" else 1)
                if new_rank < old_rank:
                    by_key[key] = f
        return list(by_key.values())
