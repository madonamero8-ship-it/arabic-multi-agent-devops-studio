"""Command-line interface for Arabic Multi-Agent DevOps Studio.

Usage examples:
    python -m devops_studio.cli serve --port 8080
    python -m devops_studio.cli mcp
    python -m devops_studio.cli audit path/to/file.py
    python -m devops_studio.cli qa path/to/file.py
    python -m devops_studio.cli review path/to/file_or_diff.patch --title "My PR"
    python -m devops_studio.cli architect "بناء نظام مدفوعات وإشعارات واتساب"
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .architect_agent import ArchitectAgent
from .mcp_server import MCPServer
from .pr_reviewer_agent import PRReviewerAgent
from .qa_test_agent import QATestAgent
from .security_auditor_agent import SecurityAuditorAgent
from .server import create_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devops-studio",
        description="Arabic Multi-Agent DevOps Studio — Autonomous Engineering, OWASP Security & QA Squad CLI",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Start HTTP API + Mission Control Dashboard server")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)

    sub.add_parser("mcp", help="Run native JSON-RPC 2.0 MCP server over stdio")

    p_audit = sub.add_parser("audit", help="Run OWASP Top-10 & Secrets security audit on a file")
    p_audit.add_argument("file", help="Path to Python/JS/TS source file")
    p_audit.add_argument("--language", default="auto")

    p_qa = sub.add_parser("qa", help="Analyze complexity and generate unittest skeleton for a file")
    p_qa.add_argument("file", help="Path to source file")
    p_qa.add_argument("--out-tests", help="Optional path to write generated unittest file")

    p_review = sub.add_parser("review", help="Run full 5-agent PR review & Merge Gate on a file or diff")
    p_review.add_argument("file", help="Path to source file or unified git diff")
    p_review.add_argument("--title", default="Feature Pull Request")
    p_review.add_argument("--budget", type=float, default=0.50)
    p_review.add_argument("--markdown", action="store_true", help="Print bilingual PR Markdown comment only")

    p_arch = sub.add_parser("architect", help="Generate System Design Spec from an Arabic/English ticket")
    p_arch.add_argument("ticket", help="Ticket or PRD description")
    p_arch.add_argument("--title", default=None)
    p_arch.add_argument("--scale", default="production", choices=["startup", "production", "enterprise"])

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        srv = create_server(host=args.host, port=args.port)
        print(f"Arabic Multi-Agent DevOps Studio v{__version__} listening on http://{args.host}:{args.port}/")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0

    if args.command == "mcp":
        MCPServer().serve_stdio()
        return 0

    if args.command == "audit":
        path = Path(args.file)
        report = SecurityAuditorAgent().audit(
            code=path.read_text(encoding="utf-8"),
            filename=path.name,
            language=args.language,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["passed"] else 2

    if args.command == "qa":
        path = Path(args.file)
        report = QATestAgent().analyze_and_generate(
            code=path.read_text(encoding="utf-8"),
            module_name=path.stem,
            filename=path.name,
        )
        if args.out_tests:
            Path(args.out_tests).write_text(report["generated_unittest_code"], encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    if args.command == "review":
        path = Path(args.file)
        report = PRReviewerAgent().review(
            code_or_diff=path.read_text(encoding="utf-8"),
            pr_title=args.title,
            filename=path.name,
            max_budget_usd=args.budget,
        )
        if args.markdown:
            print(report["pr_review_comment_md"])
        else:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["merge_gate"] == "APPROVE" else 1

    if args.command == "architect":
        report = ArchitectAgent().design(
            ticket=args.ticket,
            title=args.title,
            scale=args.scale,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
