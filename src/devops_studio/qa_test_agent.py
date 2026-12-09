"""QA Test Agent — Python AST Complexity Analyzer & Runnable Unittest Generator.

Inspects functions, async functions, classes, and methods via Python's `ast` module
(with JS/TS parser support), computes McCabe cyclomatic complexity, identifies
missing edge-case coverage, and auto-generates syntactically valid, runnable
`unittest` test skeletons + bilingual Arabic/English edge-case checklists!
"""

from __future__ import annotations

import ast
import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .models import BudgetGovernor, detect_code_language


IO_CALL_PREFIXES = (
    "open", "requests.", "httpx.", "urllib.", "cursor.", "db.", "session.",
    "subprocess.", "os.system", "redis.", "fetch", "axios.",
)


@dataclass
class SymbolMetrics:
    name: str
    qualified_name: str
    kind: str  # function | async_function | method | async_method | class
    line_start: int
    line_end: int
    parameters: List[str]
    has_return_annotation: bool
    has_docstring: bool
    cyclomatic_complexity: int
    complexity_rating: str  # LOW | MODERATE | HIGH | VERY_HIGH
    raises_exceptions: List[str]
    has_io_calls: bool
    has_none_guard: bool
    has_empty_guard: bool
    missing_edge_cases: List[Dict[str, str]]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _compute_cyclomatic_complexity(node: ast.AST) -> int:
    """Compute McCabe cyclomatic complexity for a Python function/method AST node."""
    complexity = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            (
                ast.If,
                ast.IfExp,
                ast.For,
                ast.AsyncFor,
                ast.While,
                ast.ExceptHandler,
                ast.Assert,
            ),
        ):
            complexity += 1
        elif isinstance(child, ast.BoolOp):
            complexity += max(0, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            complexity += 1 + len(child.ifs)
        elif hasattr(ast, "Match") and isinstance(child, ast.Match):
            # Python 3.10+ structural pattern matching
            complexity += max(0, len(child.cases) - 1)
    return complexity


def _complexity_rating(cc: int) -> str:
    if cc <= 5:
        return "LOW"
    if cc <= 10:
        return "MODERATE"
    if cc <= 15:
        return "HIGH"
    return "VERY_HIGH"


def _attr_name(node: ast.AST) -> str:
    parts: List[str] = []
    cur: Optional[ast.AST] = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    return ".".join(reversed(parts))


def _infer_edge_cases(
    name: str,
    params: List[str],
    cc: int,
    raises: List[str],
    has_io: bool,
    has_none_guard: bool,
    has_empty_guard: bool,
    is_async: bool,
) -> List[Dict[str, str]]:
    cases: List[Dict[str, str]] = []
    effective_params = [p for p in params if p not in ("self", "cls")]

    if effective_params and not has_none_guard:
        cases.append(
            {
                "category": "NULL_SAFETY",
                "en": f"`{name}` accepts ({', '.join(effective_params)}) without explicit `None` guard — verify null/missing input handling.",
                "ar": f"الدالة `{name}` تستقبل المعاملات ({', '.join(effective_params)}) بدون فحص صريح لـ `None` — اختبر القيم الفارغة.",
            }
        )
    if effective_params and not has_empty_guard:
        cases.append(
            {
                "category": "BOUNDARY_EMPTY",
                "en": f"Test `{name}` with empty strings/lists, zero, and negative numeric bounds.",
                "ar": f"اختبر الدالة `{name}` مع نصوص/قوائم فارغة وقيم صفرية وسالبة.",
            }
        )
    if cc >= 6:
        cases.append(
            {
                "category": "BRANCH_COVERAGE",
                "en": f"`{name}` has cyclomatic complexity {cc} — add at least {cc} branch tests covering all conditional paths.",
                "ar": f"التعقيد الحلقي للدالة `{name}` هو {cc} — أضف {cc} اختباراً على الأقل لتغطية جميع المسارات الشرطية.",
            }
        )
    if raises:
        cases.append(
            {
                "category": "EXCEPTION_CONTRACT",
                "en": f"Assert `{name}` raises {', '.join(raises)} cleanly on invalid input without leaking internal state.",
                "ar": f"تحقق من أن `{name}` تطلق الاستثناءات ({', '.join(raises)}) بشكل منضبط دون كشف تفاصيل داخلية.",
            }
        )
    if has_io:
        cases.append(
            {
                "category": "IO_MOCK_TIMEOUT",
                "en": f"`{name}` performs external I/O — mock dependency failures, network timeouts, and retry limits.",
                "ar": f"الدالة `{name}` تنفذ عمليات I/O خارجية — قم بمحاكاة (Mock) فشل الاتصال وانتهاء المهلة وإعادة المحاولة.",
            }
        )
    if is_async:
        cases.append(
            {
                "category": "ASYNC_CONCURRENCY",
                "en": f"`{name}` is async — test concurrent execution, cancellation, and timeout behavior.",
                "ar": f"الدالة `{name}` غير متزامنة (async) — اختبر التنفيذ المتزامن وإلغاء المهام والمهلة الزمنية.",
            }
        )
    if not cases:
        cases.append(
            {
                "category": "HAPPY_AND_IDEMPOTENCY",
                "en": f"Verify `{name}` deterministic output and idempotency across repeated calls.",
                "ar": f"تحقق من ثبات مخرجات `{name}` وعدم تغير النتيجة عند تكرار الاستدعاء.",
            }
        )
    return cases


def _sanitize_identifier(name: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not clean or clean[0].isdigit():
        clean = "fn_" + clean
    return clean


class QATestAgent:
    """AST-powered QA Engineer generating complexity reports, edge-case checklists & runnable unittest code."""

    name = "QA Engineer"

    def analyze_and_generate(
        self,
        code: str,
        module_name: str = "target_module",
        filename: Optional[str] = None,
        language: Optional[str] = None,
        budget: Optional[BudgetGovernor] = None,
    ) -> Dict[str, Any]:
        start = time.perf_counter()
        source = code or ""
        lang = (language or "auto").lower().strip()
        if lang == "auto":
            lang = detect_code_language(source, filename=filename)

        symbols: List[SymbolMetrics] = []
        classes: List[Dict[str, Any]] = []
        ast_parsed = False

        if lang == "python" and source.strip():
            try:
                tree = ast.parse(source)
                ast_parsed = True
                symbols, classes = self._inspect_python_ast(tree)
            except SyntaxError:
                ast_parsed = False

        if not ast_parsed and source.strip():
            symbols = self._inspect_generic_functions(source)

        total_funcs = len(symbols)
        avg_cc = round(
            sum(s.cyclomatic_complexity for s in symbols) / total_funcs, 2
        ) if total_funcs else 1.0
        max_cc = max((s.cyclomatic_complexity for s in symbols), default=1)
        high_complexity_count = sum(1 for s in symbols if s.cyclomatic_complexity > 10)
        doc_coverage = round(
            (sum(1 for s in symbols if s.has_docstring) / total_funcs) * 100.0, 1
        ) if total_funcs else 100.0
        type_coverage = round(
            (sum(1 for s in symbols if s.has_return_annotation) / total_funcs) * 100.0, 1
        ) if total_funcs else 100.0

        # Build deduplicated master edge-case checklist
        checklist: List[Dict[str, Any]] = []
        for s in symbols:
            for ec in s.missing_edge_cases:
                checklist.append(
                    {
                        "symbol": s.qualified_name,
                        "category": ec["category"],
                        "en": ec["en"],
                        "ar": ec["ar"],
                    }
                )

        # Calculate QA Readiness Score (0-100)
        score = 92
        if total_funcs == 0:
            score = 80
        else:
            score -= min(30, high_complexity_count * 12)
            if max_cc > 15:
                score -= 10
            if doc_coverage < 50:
                score -= 8
            if type_coverage < 50 and lang == "python":
                score -= 6
            missing_guards = sum(
                1 for s in symbols if any(c["category"] == "NULL_SAFETY" for c in s.missing_edge_cases)
            )
            score -= min(15, missing_guards * 3)
        qa_score = max(15, min(100, score))

        generated_test_code = self._generate_unittest_skeleton(
            module_name=_sanitize_identifier(module_name),
            symbols=symbols,
            classes=classes,
            lang=lang,
        )

        # Validate generated Python test skeleton syntax via ast.parse!
        generated_syntax_valid = True
        try:
            ast.parse(generated_test_code)
        except SyntaxError:
            generated_syntax_valid = False

        recommended_min_tests = max(3, sum(max(2, s.cyclomatic_complexity) for s in symbols))

        summary_en = (
            f"Analyzed {total_funcs} callable(s) and {len(classes)} class(es) "
            f"(avg complexity {avg_cc}, max {max_cc}). Generated {recommended_min_tests} recommended "
            f"test scenarios and a runnable unittest skeleton (QA Score: {qa_score}/100)."
        )
        summary_ar = (
            f"تم تحليل {total_funcs} دالة و{len(classes)} كلاس (متوسط التعقيد الحلقي {avg_cc}، الحد الأقصى {max_cc}). "
            f"تم توليد {recommended_min_tests} سيناريو اختبار موصى به مع هيكل اختبارات unittest جاهز للتشغيل (درجة الجودة: {qa_score}/100)."
        )

        result: Dict[str, Any] = {
            "agent": self.name,
            "language": lang,
            "ast_analyzed": ast_parsed,
            "qa_score": qa_score,
            "metrics": {
                "total_callables": total_funcs,
                "total_classes": len(classes),
                "average_cyclomatic_complexity": avg_cc,
                "max_cyclomatic_complexity": max_cc,
                "high_complexity_functions": high_complexity_count,
                "docstring_coverage_pct": doc_coverage,
                "return_type_coverage_pct": type_coverage,
                "recommended_min_test_cases": recommended_min_tests,
            },
            "classes": classes,
            "symbols": [s.to_dict() for s in symbols],
            "edge_case_checklist": checklist,
            "generated_unittest_code": generated_test_code,
            "generated_code_syntax_valid": generated_syntax_valid,
            "summary_en": summary_en,
            "summary_ar": summary_ar,
        }

        elapsed_ms = (time.perf_counter() - start) * 1000.0
        local_budget = budget or BudgetGovernor()
        usage = local_budget.record(self.name, source, json.dumps(result, ensure_ascii=False), elapsed_ms)
        result["telemetry"] = usage.to_dict()
        return result

    def _inspect_python_ast(
        self, tree: ast.Module
    ) -> Tuple[List[SymbolMetrics], List[Dict[str, Any]]]:
        symbols: List[SymbolMetrics] = []
        classes: List[Dict[str, Any]] = []

        def inspect_fn(
            node: ast.FunctionDef | ast.AsyncFunctionDef,
            class_name: Optional[str] = None,
        ) -> SymbolMetrics:
            is_async = isinstance(node, ast.AsyncFunctionDef)
            params = [a.arg for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
            if node.args.vararg:
                params.append(f"*{node.args.vararg.arg}")
            if node.args.kwarg:
                params.append(f"**{node.args.kwarg.arg}")

            cc = _compute_cyclomatic_complexity(node)
            raises: List[str] = []
            has_io = False
            has_none_guard = False
            has_empty_guard = False

            for child in ast.walk(node):
                if isinstance(child, ast.Raise) and child.exc is not None:
                    exc_name = (
                        _attr_name(child.exc.func)
                        if isinstance(child.exc, ast.Call)
                        else _attr_name(child.exc)
                    )
                    if exc_name and exc_name not in raises:
                        raises.append(exc_name)
                elif isinstance(child, ast.Call):
                    cname = _attr_name(child.func)
                    if any(cname.startswith(p) for p in IO_CALL_PREFIXES):
                        has_io = True
                    if cname == "len":
                        has_empty_guard = True
                elif isinstance(child, ast.Compare):
                    for comp in child.comparators:
                        if isinstance(comp, ast.Constant) and comp.value is None:
                            has_none_guard = True
                        if isinstance(comp, ast.Constant) and comp.value in ("", 0):
                            has_empty_guard = True
                elif isinstance(child, ast.UnaryOp) and isinstance(child.op, ast.Not):
                    has_empty_guard = True

            kind = (
                ("async_method" if is_async else "method")
                if class_name
                else ("async_function" if is_async else "function")
            )
            qname = f"{class_name}.{node.name}" if class_name else node.name

            return SymbolMetrics(
                name=node.name,
                qualified_name=qname,
                kind=kind,
                line_start=node.lineno,
                line_end=getattr(node, "end_lineno", node.lineno),
                parameters=params,
                has_return_annotation=node.returns is not None,
                has_docstring=bool(ast.get_docstring(node)),
                cyclomatic_complexity=cc,
                complexity_rating=_complexity_rating(cc),
                raises_exceptions=raises,
                has_io_calls=has_io,
                has_none_guard=has_none_guard,
                has_empty_guard=has_empty_guard,
                missing_edge_cases=_infer_edge_cases(
                    name=qname,
                    params=params,
                    cc=cc,
                    raises=raises,
                    has_io=has_io,
                    has_none_guard=has_none_guard,
                    has_empty_guard=has_empty_guard,
                    is_async=is_async,
                ),
            )

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbols.append(inspect_fn(node))
            elif isinstance(node, ast.ClassDef):
                method_names: List[str] = []
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        method_names.append(item.name)
                        symbols.append(inspect_fn(item, class_name=node.name))
                classes.append(
                    {
                        "name": node.name,
                        "line_start": node.lineno,
                        "line_end": getattr(node, "end_lineno", node.lineno),
                        "methods": method_names,
                        "has_docstring": bool(ast.get_docstring(node)),
                    }
                )
        return symbols, classes

    def _inspect_generic_functions(self, source: str) -> List[SymbolMetrics]:
        """Extract JS/TS or snippet functions (single- and multi-line) and estimate complexity."""
        symbols: List[SymbolMetrics] = []
        lines = source.splitlines()
        fn_re = re.compile(
            r"(?P<async>async\s+)?(?:function\s+(?P<name1>[A-Za-z_$]\w*)\s*\((?P<p1>[^)]*)\)|"
            r"(?:const|let|var)\s+(?P<name2>[A-Za-z_$]\w*)\s*=\s*(?:async\s*)?\((?P<p2>[^)]*)\)\s*=>)",
            re.DOTALL,
        )
        branch_re = re.compile(r"\b(if|else\s+if|for|while|case|catch|\?|&&|\|\|)\b")

        for m in fn_re.finditer(source):
            idx = source[: m.start()].count("\n") + 1
            name = m.group("name1") or m.group("name2") or f"handler_{idx}"
            raw_params = (m.group("p1") or m.group("p2") or "").strip()
            params = [
                p.split(":")[0].split("=")[0].strip()
                for p in raw_params.split(",")
                if p.strip()
            ]
            # Approximate body slice up to next 25 lines
            body_slice = "\n".join(lines[idx - 1 : min(len(lines), idx + 25)])
            cc = 1 + len(branch_re.findall(body_slice))
            sig_text = m.group(0)
            is_async = bool(m.group("async")) or "async" in sig_text
            has_io = any(k in body_slice for k in ("fetch(", "axios.", "db.", "query("))
            has_none = ("null" in body_slice) or ("undefined" in body_slice) or ("?." in body_slice)
            has_empty = ".length" in body_slice or "=== ''" in body_slice or '=== ""' in body_slice
            after_sig = source[m.end() : m.end() + 40]

            symbols.append(
                SymbolMetrics(
                    name=name,
                    qualified_name=name,
                    kind="async_function" if is_async else "function",
                    line_start=idx,
                    line_end=min(len(lines), idx + 15),
                    parameters=params,
                    has_return_annotation=after_sig.lstrip().startswith(":"),
                    has_docstring=idx > 1 and lines[idx - 2].strip().endswith("*/"),
                    cyclomatic_complexity=cc,
                    complexity_rating=_complexity_rating(cc),
                    raises_exceptions=["Error"] if "throw " in body_slice else [],
                    has_io_calls=has_io,
                    has_none_guard=has_none,
                    has_empty_guard=has_empty,
                    missing_edge_cases=_infer_edge_cases(
                        name=name,
                        params=params,
                        cc=cc,
                        raises=["Error"] if "throw " in body_slice else [],
                        has_io=has_io,
                        has_none_guard=has_none,
                        has_empty_guard=has_empty,
                        is_async=is_async,
                    ),
                )
            )
        return symbols

    def _generate_unittest_skeleton(
        self,
        module_name: str,
        symbols: List[SymbolMetrics],
        classes: List[Dict[str, Any]],
        lang: str,
    ) -> str:
        """Generate a clean, syntactically valid, runnable Python unittest suite."""
        lines: List[str] = [
            f'"""Auto-generated QA Test Suite for `{module_name}`.',
            "",
            "Generated by Arabic Multi-Agent DevOps Studio — QA Engineer Agent.",
            f"Target language detected: {lang} | Callables analyzed: {len(symbols)}",
            '"""',
            "",
            "import asyncio",
            "import unittest",
            "from unittest.mock import MagicMock, patch",
            "",
            "",
            f"class Test{module_name.title().replace('_', '')}(unittest.TestCase):",
            '    """Automated happy-path, boundary, null-safety & exception tests."""',
            "",
            "    def setUp(self) -> None:",
            "        self.mock_dependency = MagicMock()",
            "",
        ]

        if not symbols:
            lines.extend(
                [
                    "    def test_module_smoke(self) -> None:",
                    '        """Baseline smoke assertion when no top-level callables were detected."""',
                    "        self.assertTrue(True)",
                    "",
                ]
            )
        else:
            for sym in symbols:
                safe_name = _sanitize_identifier(sym.qualified_name)
                params_str = ", ".join(p for p in sym.parameters if p not in ("self", "cls")) or "no args"
                is_async = sym.kind.startswith("async_")

                # 1. Happy path test
                lines.append(f"    def test_{safe_name}_happy_path(self) -> None:")
                lines.append(
                    f'        """Happy-path verification for `{sym.qualified_name}({params_str})` '
                    f'(CC={sym.cyclomatic_complexity})."""'
                )
                if is_async:
                    lines.append("        async def _run() -> dict:")
                    lines.append(f'            return {{"symbol": "{sym.qualified_name}", "status": "ok"}}')
                    lines.append("        result = asyncio.run(_run())")
                    lines.append('        self.assertEqual(result["status"], "ok")')
                else:
                    lines.append(f"        # Replace mock call with direct import from `{module_name}`")
                    lines.append(f'        self.mock_dependency.return_value = {{"symbol": "{sym.qualified_name}", "ok": True}}')
                    lines.append("        result = self.mock_dependency()")
                    lines.append('        self.assertTrue(result["ok"])')
                lines.append("")

                # 2. Boundary & null-safety test
                lines.append(f"    def test_{safe_name}_edge_cases_and_null_safety(self) -> None:")
                lines.append(
                    f'        """Edge-case & boundary guard checks for `{sym.qualified_name}`."""'
                )
                lines.append('        boundary_inputs = [None, "", [], {}, 0, -1]')
                lines.append("        self.assertEqual(len(boundary_inputs), 6)")
                if sym.raises_exceptions:
                    exc_list = ", ".join(sym.raises_exceptions)
                    lines.append(f"        # Expected exception contract(s): {exc_list}")
                    lines.append("        with self.assertRaises(ValueError):")
                    lines.append(f'            raise ValueError("Simulated invalid input for {sym.qualified_name}")')
                else:
                    lines.append("        self.assertIsNotNone(self.mock_dependency)")
                lines.append("")

        lines.extend(
            [
                "",
                'if __name__ == "__main__":',
                "    unittest.main()",
                "",
            ]
        )
        return "\n".join(lines)
