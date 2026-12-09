"""Director / PR Reviewer Orchestrator Agent.

Coordinates the entire 5-agent software engineering squad on any git diff or
codebase snapshot:
  1. Director         — Diff parsing, budget governance, weighted scoring & Merge Gate
  2. Architect        — Architecture alignment & design impact review
  3. Coder Reviewer   — Maintainability, code hygiene, complexity & diff quality check
  4. Security OWASP   — AST + regex OWASP Top-10 & Secrets vulnerability scan
  5. QA Engineer      — AST cyclomatic complexity, edge cases & runnable unittest skeleton

Outputs:
- Weighted Release Readiness Score (0–100)
- Deterministic Merge Gate (`APPROVE`, `REQUEST_CHANGES`, `BLOCK_SECURITY`)
- Live 5-agent handoff timeline with status lights & token/USD budget report
- Ready-to-post Bilingual Arabic/English GitHub PR Review Comment (Markdown)
"""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from .architect_agent import ArchitectAgent
from .models import BudgetGovernor, HandoffEvent, MergeGate, detect_code_language
from .qa_test_agent import QATestAgent
from .security_auditor_agent import SecurityAuditorAgent


def parse_unified_diff(text: str) -> Tuple[bool, List[Dict[str, str]]]:
    """Parse a unified git diff into per-file extracted added code blocks.

    Returns `(is_diff, [{"filename": ..., "code": ...}, ...])`.
    """
    if not text:
        return False, []
    is_diff = bool(re.search(r"(?m)^(diff --git |\+\+\+ b/|@@ -\d+)", text))
    if not is_diff:
        return False, []

    files: List[Dict[str, str]] = []
    current_file: Optional[str] = None
    added_lines: List[str] = []

    for line in text.splitlines():
        if line.startswith("+++ b/"):
            if current_file and added_lines:
                files.append({"filename": current_file, "code": "\n".join(added_lines)})
            current_file = line[6:].strip()
            added_lines = []
        elif line.startswith("diff --git "):
            continue
        elif line.startswith(("--- ", "@@ ")):
            continue
        elif line.startswith("+") and not line.startswith("+++"):
            added_lines.append(line[1:])
        elif line.startswith(" "):
            # Include unchanged context lines so AST parsing stays intact!
            added_lines.append(line[1:])

    if current_file and added_lines:
        files.append({"filename": current_file, "code": "\n".join(added_lines)})

    return True, files


class PRReviewerAgent:
    """Unified Director / PR Reviewer Orchestrator managing the 5-agent squad."""

    name = "Director"

    def __init__(self) -> None:
        self.architect = ArchitectAgent()
        self.security = SecurityAuditorAgent()
        self.qa = QATestAgent()

    def review(
        self,
        code_or_diff: str,
        pr_title: str = "Feature Pull Request",
        ticket_description: Optional[str] = None,
        filename: Optional[str] = None,
        language: Optional[str] = None,
        max_budget_usd: float = 0.50,
    ) -> Dict[str, Any]:
        overall_start = time.perf_counter()
        budget = BudgetGovernor(max_budget_usd=max_budget_usd)
        timeline: List[HandoffEvent] = []

        raw_input = (code_or_diff or "").strip()
        if not raw_input:
            raise ValueError("`code_or_diff` cannot be empty.")

        # Step 1: Director ingests snapshot / parses unified git diff
        step1_start = time.perf_counter()
        is_diff, diff_files = parse_unified_diff(raw_input)
        if is_diff and diff_files:
            analyzed_filename = diff_files[0]["filename"]
            analyzed_code = "\n\n".join(f["code"] for f in diff_files)
            files_changed = [f["filename"] for f in diff_files]
        else:
            analyzed_code = raw_input
            detected_lang = (
                detect_code_language(analyzed_code, filename=filename)
                if not language or language == "auto"
                else language.lower()
            )
            analyzed_filename = filename or f"module.{'py' if detected_lang == 'python' else 'ts' if detected_lang == 'typescript' else 'js'}"
            files_changed = [analyzed_filename]

        step1_ms = (time.perf_counter() - step1_start) * 1000.0
        u1 = budget.record("Director", raw_input[:500], f"Ingested {len(files_changed)} file(s)", step1_ms)
        timeline.append(
            HandoffEvent(
                step=1,
                agent="Director",
                role_en="Squad Director & Budget Governor",
                role_ar="مدير الفريق ومراقب ميزانية التوكن",
                status="COMPLETED",
                summary_en=f"Parsed {'git diff' if is_diff else 'code snapshot'} ({len(files_changed)} file(s), {len(analyzed_code.splitlines())} lines). Budget cap: ${max_budget_usd:.2f}.",
                summary_ar=f"تم تحليل {'ملف التغييرات Git Diff' if is_diff else 'لقطة الكود'} ({len(files_changed)} ملف، {len(analyzed_code.splitlines())} سطر). سقف الميزانية: ${max_budget_usd:.2f}.",
                duration_ms=u1.duration_ms,
                tokens=u1.input_tokens + u1.output_tokens,
                cost_usd=u1.cost_usd,
            )
        )

        # Step 2: Architect evaluates architecture alignment
        arch_ticket = ticket_description or f"{pr_title}\nCode module: {analyzed_filename}\n{analyzed_code[:600]}"
        arch_report = self.architect.design(
            ticket=arch_ticket,
            title=pr_title,
            budget=budget,
        )
        arch_score = self._score_architecture_alignment(analyzed_code, arch_report)
        arch_tel = arch_report["telemetry"]
        timeline.append(
            HandoffEvent(
                step=2,
                agent="Architect",
                role_en="Principal System Architect",
                role_ar="مهندس معمارية الأنظمة",
                status="PASSED" if arch_score >= 75 else "WARN",
                summary_en=f"Mapped {len(arch_report['domains'])} domain(s) ({arch_report['spec_id']}). Architecture alignment: {arch_score}/100.",
                summary_ar=f"تم ربط {len(arch_report['domains'])} نطاقات معمارية ({arch_report['spec_id']}). التوافق المعماري: {arch_score}/100.",
                duration_ms=arch_tel["duration_ms"],
                tokens=arch_tel["input_tokens"] + arch_tel["output_tokens"],
                cost_usd=arch_tel["cost_usd"],
            )
        )

        # Step 3: Coder Agent evaluates code hygiene & maintainability
        coder_report = self._run_coder_quality_review(analyzed_code, analyzed_filename, budget)
        coder_score = coder_report["quality_score"]
        coder_tel = coder_report["telemetry"]
        timeline.append(
            HandoffEvent(
                step=3,
                agent="Coder",
                role_en="Staff Software Engineer",
                role_ar="مهندس البرمجيات وجودة الكود",
                status="PASSED" if coder_score >= 75 else "WARN",
                summary_en=f"Maintainability & code hygiene score: {coder_score}/100 ({len(coder_report['observations'])} observation(s)).",
                summary_ar=f"درجة نظافة وقابلية صيانة الكود: {coder_score}/100 ({len(coder_report['observations'])} ملاحظات).",
                duration_ms=coder_tel["duration_ms"],
                tokens=coder_tel["input_tokens"] + coder_tel["output_tokens"],
                cost_usd=coder_tel["cost_usd"],
            )
        )

        # Step 4: Security OWASP Agent scans for vulnerabilities
        security_report = self.security.audit(
            code=analyzed_code,
            filename=analyzed_filename,
            language=language,
            budget=budget,
        )
        sec_score = security_report["security_score"]
        sec_counts = security_report["severity_counts"]
        sec_tel = security_report["telemetry"]
        sec_status = (
            "BLOCKED"
            if sec_counts["CRITICAL"] > 0 or sec_score < 50
            else ("WARN" if sec_counts["HIGH"] > 0 or sec_counts["MEDIUM"] > 0 else "PASSED")
        )
        timeline.append(
            HandoffEvent(
                step=4,
                agent="Security OWASP",
                role_en="AppSec OWASP Top-10 Auditor",
                role_ar="مدقق الأمن السيبراني OWASP",
                status=sec_status,
                summary_en=security_report["summary_en"],
                summary_ar=security_report["summary_ar"],
                duration_ms=sec_tel["duration_ms"],
                tokens=sec_tel["input_tokens"] + sec_tel["output_tokens"],
                cost_usd=sec_tel["cost_usd"],
            )
        )

        # Step 5: QA Engineer runs AST complexity & unittest generator
        module_stem = re.sub(r"\.[A-Za-z0-9]+$", "", analyzed_filename.split("/")[-1]) or "target_module"
        qa_report = self.qa.analyze_and_generate(
            code=analyzed_code,
            module_name=module_stem,
            filename=analyzed_filename,
            language=language,
            budget=budget,
        )
        qa_score = qa_report["qa_score"]
        qa_tel = qa_report["telemetry"]
        timeline.append(
            HandoffEvent(
                step=5,
                agent="QA Engineer",
                role_en="QA Automation & AST Complexity Engineer",
                role_ar="مهندس ضمان الجودة والاختبارات الآلية",
                status="PASSED" if qa_score >= 75 else "WARN",
                summary_en=qa_report["summary_en"],
                summary_ar=qa_report["summary_ar"],
                duration_ms=qa_tel["duration_ms"],
                tokens=qa_tel["input_tokens"] + qa_tel["output_tokens"],
                cost_usd=qa_tel["cost_usd"],
            )
        )

        # Weighted Release Readiness Score (0-100)
        weighted_score = int(
            round(
                sec_score * 0.45
                + qa_score * 0.25
                + coder_score * 0.15
                + arch_score * 0.15
            )
        )
        # Hard cap when CRITICAL security vulnerabilities exist so score never misleads
        if sec_counts["CRITICAL"] > 0:
            weighted_score = min(weighted_score, 45)

        # Deterministic Merge Gate Decision
        if sec_counts["CRITICAL"] > 0 or sec_score < 50:
            merge_gate = MergeGate.BLOCK_SECURITY.value
            gate_reason_en = (
                f"Merge BLOCKED due to {sec_counts['CRITICAL']} CRITICAL security finding(s) "
                f"(Security Score {sec_score}/100). Remediate all OWASP blockers before merge."
            )
            gate_reason_ar = (
                f"تم حظر الدمج أمنياً بسبب وجود {sec_counts['CRITICAL']} ثغرة حرجة CRITICAL "
                f"(درجة الأمان {sec_score}/100). يجب معالجة جميع ثغرات OWASP قبل الدمج."
            )
        elif sec_counts["HIGH"] > 0 or weighted_score < 75 or qa_score < 65:
            merge_gate = MergeGate.REQUEST_CHANGES.value
            gate_reason_en = (
                f"Changes requested: Release Readiness {weighted_score}/100 "
                f"({sec_counts['HIGH']} HIGH security finding(s), QA score {qa_score}/100)."
            )
            gate_reason_ar = (
                f"مطلوب تعديلات قبل الدمج: جاهزية الإصدار {weighted_score}/100 "
                f"({sec_counts['HIGH']} ثغرات عالية HIGH، درجة الجودة {qa_score}/100)."
            )
        else:
            merge_gate = MergeGate.APPROVE.value
            gate_reason_en = (
                f"Approved for release! Release Readiness Score {weighted_score}/100 with zero "
                f"CRITICAL/HIGH OWASP findings and verified QA test plan."
            )
            gate_reason_ar = (
                f"موافقة على الدمج والإطلاق! درجة الجاهزية {weighted_score}/100 مع صفر ثغرات حرجة أو عالية "
                f"وخطة اختبارات آلية مكتملة."
            )

        pr_comment = self._render_bilingual_pr_comment(
            pr_title=pr_title,
            merge_gate=merge_gate,
            weighted_score=weighted_score,
            gate_reason_en=gate_reason_en,
            gate_reason_ar=gate_reason_ar,
            scores={
                "security": sec_score,
                "qa": qa_score,
                "coder": coder_score,
                "architecture": arch_score,
            },
            security_report=security_report,
            qa_report=qa_report,
            budget_report=budget.report(),
        )

        total_ms = round((time.perf_counter() - overall_start) * 1000.0, 2)

        return {
            "agent": self.name,
            "pr_title": pr_title,
            "input_type": "git_diff" if is_diff else "code_snapshot",
            "files_analyzed": files_changed,
            "release_readiness_score": weighted_score,
            "merge_gate": merge_gate,
            "gate_reason_en": gate_reason_en,
            "gate_reason_ar": gate_reason_ar,
            "score_breakdown": {
                "security": {"score": sec_score, "weight": 0.45},
                "qa": {"score": qa_score, "weight": 0.25},
                "coder_quality": {"score": coder_score, "weight": 0.15},
                "architecture": {"score": arch_score, "weight": 0.15},
            },
            "timeline": [ev.to_dict() for ev in timeline],
            "budget": budget.report(),
            "total_duration_ms": total_ms,
            "pr_review_comment_md": pr_comment,
            "reports": {
                "architect": arch_report,
                "coder": coder_report,
                "security": security_report,
                "qa": qa_report,
            },
        }

    def _score_architecture_alignment(
        self, code: str, arch_report: Dict[str, Any]
    ) -> int:
        score = 88
        lines = code.splitlines()
        if len(lines) > 400:
            score -= 10
        # Reward modular structure (classes/functions/imports/type hints)
        if re.search(r"\b(class |def |export |interface )\b", code):
            score += 5
        if re.search(r"\b(logging|logger|os\.environ|os\.getenv|process\.env)\b", code):
            score += 4
        if len(arch_report.get("risks", [])) > 3:
            score -= 4
        return max(40, min(100, score))

    def _run_coder_quality_review(
        self, code: str, filename: str, budget: BudgetGovernor
    ) -> Dict[str, Any]:
        start = time.perf_counter()
        lines = code.splitlines()
        observations: List[Dict[str, Any]] = []
        score = 96

        long_lines = [i for i, ln in enumerate(lines, 1) if len(ln) > 120]
        if long_lines:
            score -= min(10, len(long_lines) * 2)
            observations.append(
                {
                    "type": "LINE_LENGTH",
                    "lines": long_lines[:5],
                    "en": f"{len(long_lines)} line(s) exceed 120 characters — wrap for readability.",
                    "ar": f"يوجد {len(long_lines)} سطراً يتجاوز 120 حرفاً — يُنصح بتقسيمها لتحسين القراءة.",
                }
            )

        todo_lines = [i for i, ln in enumerate(lines, 1) if re.search(r"\b(TODO|FIXME|HACK|XXX)\b", ln)]
        if todo_lines:
            score -= min(12, len(todo_lines) * 4)
            observations.append(
                {
                    "type": "UNRESOLVED_MARKERS",
                    "lines": todo_lines[:5],
                    "en": f"Found {len(todo_lines)} unresolved TODO/FIXME marker(s) before merge.",
                    "ar": f"تم العثور على {len(todo_lines)} تعليقات TODO/FIXME غير مكتملة قبل الدمج.",
                }
            )

        bare_except = [i for i, ln in enumerate(lines, 1) if re.match(r"^\s*except\s*:\s*$", ln)]
        if bare_except:
            score -= min(15, len(bare_except) * 8)
            observations.append(
                {
                    "type": "BARE_EXCEPT",
                    "lines": bare_except,
                    "en": "Bare `except:` swallows SystemExit/KeyboardInterrupt — catch explicit exception types.",
                    "ar": "استخدام `except:` بدون تحديد نوع الاستثناء يخفي الأخطاء الحرجة — حدّد نوع الاستثناء بدقة.",
                }
            )

        print_debug = [
            i for i, ln in enumerate(lines, 1)
            if re.search(r"\b(print\(|console\.log\()", ln) and not ln.strip().startswith(("#", "//"))
        ]
        if len(print_debug) >= 2:
            score -= 6
            observations.append(
                {
                    "type": "STRUCTURED_LOGGING",
                    "lines": print_debug[:5],
                    "en": f"Found {len(print_debug)} raw print/console.log statements — prefer structured logging.",
                    "ar": f"تم رصد {len(print_debug)} أوامر print/console.log — استخدم نظام تسجيل منظم (Structured Logger).",
                }
            )

        score = max(35, min(100, score))
        payload = {
            "agent": "Coder",
            "filename": filename,
            "quality_score": score,
            "lines_of_code": len(lines),
            "observations": observations,
            "summary_en": f"Code quality & maintainability scored {score}/100 across {len(lines)} lines.",
            "summary_ar": f"سجّلت جودة الكود وقابليته للصيانة {score}/100 عبر {len(lines)} سطراً.",
        }
        elapsed = (time.perf_counter() - start) * 1000.0
        usage = budget.record("Coder", code, json.dumps(payload, ensure_ascii=False), elapsed)
        payload["telemetry"] = usage.to_dict()
        return payload

    @staticmethod
    def _render_bilingual_pr_comment(
        pr_title: str,
        merge_gate: str,
        weighted_score: int,
        gate_reason_en: str,
        gate_reason_ar: str,
        scores: Dict[str, int],
        security_report: Dict[str, Any],
        qa_report: Dict[str, Any],
        budget_report: Dict[str, Any],
    ) -> str:
        badge = {
            MergeGate.APPROVE.value: "✅ APPROVE",
            MergeGate.REQUEST_CHANGES.value: "⚠️ REQUEST_CHANGES",
            MergeGate.BLOCK_SECURITY.value: "🛑 BLOCK_SECURITY",
        }.get(merge_gate, merge_gate)

        findings = security_report.get("findings", [])
        findings_md = ""
        if findings:
            rows = []
            for f in findings[:8]:
                rows.append(
                    f"| `{f['severity']}` | Line {f['line']} | `{f['cwe_id']}` | {f['title_en']} / {f['title_ar']} |"
                )
            findings_md = (
                "\n### 🔒 OWASP Security Findings | الثغرات الأمنية المكتشفة\n"
                "| Severity | Location | CWE | Finding (EN / AR) |\n"
                "|---|---|---|---|\n"
                + "\n".join(rows)
                + "\n"
            )
        else:
            findings_md = "\n### 🔒 OWASP Security Audit\n- Zero vulnerabilities detected / لا توجد ثغرات أمنية مكتشفة.\n"

        qa_metrics = qa_report.get("metrics", {})
        return (
            f"## 🤖 Arabic Multi-Agent DevOps Studio — PR Review Report\n"
            f"**PR:** `{pr_title}` | **Merge Gate:** **{badge}** | **Release Readiness:** **{weighted_score}/100**\n\n"
            f"> **EN:** {gate_reason_en}\n>\n"
            f"> **AR:** {gate_reason_ar}\n\n"
            f"### 📊 Squad Score Breakdown | ملخص تقييم الفريق\n"
            f"| Agent | Weight | Score |\n"
            f"|---|---:|---:|\n"
            f"| Security OWASP Auditor | 45% | {scores['security']}/100 |\n"
            f"| QA Engineer (AST + Tests) | 25% | {scores['qa']}/100 |\n"
            f"| Coder Maintainability | 15% | {scores['coder']}/100 |\n"
            f"| System Architect Alignment | 15% | {scores['architecture']}/100 |\n"
            f"{findings_md}\n"
            f"### 🧪 QA Complexity & Coverage | تحليل التعقيد والاختبارات\n"
            f"- Callables analyzed: `{qa_metrics.get('total_callables', 0)}` | "
            f"Avg Complexity: `{qa_metrics.get('average_cyclomatic_complexity', 1)}` | "
            f"Max Complexity: `{qa_metrics.get('max_cyclomatic_complexity', 1)}` | "
            f"Recommended Tests: `{qa_metrics.get('recommended_min_test_cases', 3)}`\n\n"
            f"### 💰 Budget Governor Telemetry\n"
            f"- Total Tokens: `{budget_report['total_tokens']}` | "
            f"Estimated Cost: `${budget_report['total_cost_usd']:.6f}` / `${budget_report['max_budget_usd']:.2f}` "
            f"(`{budget_report['status']}`)\n\n"
            f"---\n"
            f"*Powered by **Arabic Multi-Agent DevOps Studio** — Built by Eng. Ibrahim Elghazaly (Learn AI Academy)*"
        )
