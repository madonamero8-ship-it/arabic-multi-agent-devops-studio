"""Zero-Dependency Native JSON-RPC 2.0 MCP Server (stdio transport).

Exposes the Arabic Multi-Agent DevOps Studio squad directly to Claude Code,
Claude Desktop, Cursor, Antigravity, and any MCP-compatible AI Agent:
  - `design_architecture`  — Bilingual Arabic/English PRD -> System Design Spec & Mermaid
  - `audit_code_security`  — AST + Regex OWASP Top-10 & Secrets Security Scanner
  - `generate_qa_tests`    — AST Cyclomatic Complexity + Runnable Unittest Generator
  - `review_pull_request`  — Full 5-Agent Squad PR Review, Readiness Score & Merge Gate

Run via:
    python -m devops_studio.mcp_server
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, IO, List, Optional

from . import __author__, __organization__, __version__
from .architect_agent import ArchitectAgent
from .pr_reviewer_agent import PRReviewerAgent
from .qa_test_agent import QATestAgent
from .security_auditor_agent import SecurityAuditorAgent

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "design_architecture",
        "description": (
            "Generate a production System Design Spec from a bilingual Arabic/English "
            "feature ticket or PRD (DB entities, REST API contracts, component topology, "
            "Mermaid flowchart diagram, risk register, and story-point complexity estimate)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ticket": {
                    "type": "string",
                    "description": "Arabic, English, or bilingual feature ticket / PRD description.",
                },
                "title": {
                    "type": "string",
                    "description": "Optional short title for the system or feature.",
                },
                "scale": {
                    "type": "string",
                    "enum": ["startup", "production", "enterprise"],
                    "default": "production",
                    "description": "Target operational scale profile.",
                },
                "compliance": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional compliance tags (e.g., PCI-DSS, GDPR, SOC2).",
                },
            },
            "required": ["ticket"],
        },
    },
    {
        "name": "audit_code_security",
        "description": (
            "Run static AST + regex OWASP Top-10 & Secrets security audit on Python or JS/TS code. "
            "Detects hardcoded secrets, SQL injection, eval/exec, shell=True, unsafe pickle/yaml.load, "
            "DOM XSS innerHTML, weak MD5/SHA1 hashing, and outputs severity, exact line number, "
            "fix patch, and bilingual Arabic/English explanations."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Source code to scan for OWASP Top-10 and secret leaks.",
                },
                "filename": {
                    "type": "string",
                    "description": "Optional filename (e.g., checkout.py, app.ts) for language detection.",
                },
                "language": {
                    "type": "string",
                    "enum": ["auto", "python", "javascript", "typescript"],
                    "default": "auto",
                },
            },
            "required": ["code"],
        },
    },
    {
        "name": "generate_qa_tests",
        "description": (
            "Inspect Python (AST) or JS/TS functions/classes, compute McCabe cyclomatic complexity, "
            "identify missing edge-case coverage, and auto-generate a runnable Python unittest "
            "skeleton + bilingual Arabic/English QA checklist."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {
                    "type": "string",
                    "description": "Source code to analyze and generate tests for.",
                },
                "module_name": {
                    "type": "string",
                    "default": "target_module",
                    "description": "Logical module name used in generated test class.",
                },
                "filename": {
                    "type": "string",
                    "description": "Optional source filename.",
                },
                "language": {
                    "type": "string",
                    "enum": ["auto", "python", "javascript", "typescript"],
                    "default": "auto",
                },
            },
            "required": ["code"],
        },
    },
    {
        "name": "review_pull_request",
        "description": (
            "Orchestrate the full 5-agent engineering squad (Director, Architect, Coder, Security OWASP, "
            "QA Engineer) + Token/USD Budget Governor on a git diff or code snapshot. Outputs weighted "
            "Release Readiness Score (0-100), Merge Gate (APPROVE / REQUEST_CHANGES / BLOCK_SECURITY), "
            "agent handoff timeline, and bilingual Arabic/English GitHub PR review comment."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "code_or_diff": {
                    "type": "string",
                    "description": "Unified git diff or full source code snapshot to review.",
                },
                "pr_title": {
                    "type": "string",
                    "default": "Feature Pull Request",
                    "description": "Pull Request title.",
                },
                "ticket_description": {
                    "type": "string",
                    "description": "Optional linked Arabic/English ticket or PRD.",
                },
                "filename": {
                    "type": "string",
                    "description": "Optional filename when passing a raw code snapshot.",
                },
                "language": {
                    "type": "string",
                    "enum": ["auto", "python", "javascript", "typescript"],
                    "default": "auto",
                },
                "max_budget_usd": {
                    "type": "number",
                    "default": 0.50,
                    "description": "Maximum USD token budget cap for the Budget Governor.",
                },
            },
            "required": ["code_or_diff"],
        },
    },
]

MCP_RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "devops-studio://policy/owasp-merge-gate",
        "name": "Enterprise OWASP Merge Gate Policy (AR/EN)",
        "description": "Deterministic scoring weights and security block thresholds used by Director.",
        "mimeType": "application/json",
    }
]


def get_mcp_manifest() -> Dict[str, Any]:
    """Return full MCP server capabilities, tools, and copy-paste client configs."""
    return {
        "serverInfo": {
            "name": "arabic-multi-agent-devops-studio",
            "version": __version__,
            "author": __author__,
            "organization": __organization__,
            "website": "https://tantajobs.com/for-agents",
        },
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": "stdio (JSON-RPC 2.0 — supports newline-delimited & Content-Length framing)",
        "tools": MCP_TOOLS,
        "resources": MCP_RESOURCES,
        "client_configs": {
            "claude_desktop_config.json": {
                "mcpServers": {
                    "arabic-devops-studio": {
                        "command": "python3",
                        "args": ["-m", "devops_studio.mcp_server"],
                        "env": {"PYTHONPATH": "/path/to/arabic-multi-agent-devops-studio/src"},
                    }
                }
            },
            "cursor_mcp.json": {
                "mcpServers": {
                    "arabic-devops-studio": {
                        "command": "python3",
                        "args": ["-m", "devops_studio.mcp_server"],
                        "env": {"PYTHONPATH": "${workspaceFolder}/src"},
                    }
                }
            },
        },
    }


class MCPServer:
    """Zero-dependency JSON-RPC 2.0 MCP Server engine."""

    def __init__(self) -> None:
        self.architect = ArchitectAgent()
        self.security = SecurityAuditorAgent()
        self.qa = QATestAgent()
        self.reviewer = PRReviewerAgent()

    def handle_request(self, request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process a single JSON-RPC 2.0 request object and return response dict (or None for notifications)."""
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return self._error(None, -32600, "Invalid Request: expected JSON-RPC 2.0 object")

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") or {}

        if not isinstance(method, str):
            return self._error(req_id, -32600, "Invalid Request: missing string 'method'")

        # Notifications have no 'id' and must not return a response
        if method.startswith("notifications/") and req_id is None:
            return None

        try:
            if method == "initialize":
                return self._result(
                    req_id,
                    {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {
                            "tools": {"listChanged": False},
                            "resources": {"subscribe": False, "listChanged": False},
                        },
                        "serverInfo": {
                            "name": "arabic-multi-agent-devops-studio",
                            "version": __version__,
                        },
                    },
                )

            if method == "ping":
                return self._result(req_id, {})

            if method == "tools/list":
                return self._result(req_id, {"tools": MCP_TOOLS})

            if method == "tools/call":
                return self._handle_tool_call(req_id, params)

            if method == "resources/list":
                return self._result(req_id, {"resources": MCP_RESOURCES})

            if method == "resources/read":
                uri = params.get("uri")
                if uri == "devops-studio://policy/owasp-merge-gate":
                    policy = {
                        "weights": {"security": 0.45, "qa": 0.25, "coder": 0.15, "architecture": 0.15},
                        "gates": {
                            "BLOCK_SECURITY": "Any CRITICAL OWASP finding OR security_score < 50",
                            "REQUEST_CHANGES": "Any HIGH finding OR weighted_score < 75 OR qa_score < 65",
                            "APPROVE": "Zero CRITICAL/HIGH findings AND weighted_score >= 75",
                        },
                    }
                    return self._result(
                        req_id,
                        {
                            "contents": [
                                {
                                    "uri": uri,
                                    "mimeType": "application/json",
                                    "text": json.dumps(policy, indent=2),
                                }
                            ]
                        },
                    )
                return self._error(req_id, -32602, f"Unknown resource URI: {uri}")

            return self._error(req_id, -32601, f"Method not found: {method}")
        except ValueError as exc:
            return self._error(req_id, -32602, f"Invalid params: {exc}")
        except Exception as exc:  # pragma: no cover - defensive server guard
            return self._error(req_id, -32603, f"Internal error: {exc}")

    def _handle_tool_call(
        self, req_id: Any, params: Dict[str, Any]
    ) -> Dict[str, Any]:
        tool_name = params.get("name")
        args = params.get("arguments") or {}
        if not isinstance(tool_name, str) or not isinstance(args, dict):
            return self._error(req_id, -32602, "tools/call requires 'name' (str) and 'arguments' (object)")

        if tool_name == "design_architecture":
            if "ticket" not in args or not str(args["ticket"]).strip():
                return self._error(req_id, -32602, "Missing required argument: 'ticket'")
            output = self.architect.design(
                ticket=str(args["ticket"]),
                title=args.get("title"),
                scale=str(args.get("scale", "production")),
                compliance=args.get("compliance"),
            )
        elif tool_name == "audit_code_security":
            if "code" not in args:
                return self._error(req_id, -32602, "Missing required argument: 'code'")
            output = self.security.audit(
                code=str(args["code"]),
                filename=args.get("filename"),
                language=args.get("language", "auto"),
            )
        elif tool_name == "generate_qa_tests":
            if "code" not in args:
                return self._error(req_id, -32602, "Missing required argument: 'code'")
            output = self.qa.analyze_and_generate(
                code=str(args["code"]),
                module_name=str(args.get("module_name", "target_module")),
                filename=args.get("filename"),
                language=args.get("language", "auto"),
            )
        elif tool_name == "review_pull_request":
            if "code_or_diff" not in args or not str(args["code_or_diff"]).strip():
                return self._error(req_id, -32602, "Missing required argument: 'code_or_diff'")
            output = self.reviewer.review(
                code_or_diff=str(args["code_or_diff"]),
                pr_title=str(args.get("pr_title", "Feature Pull Request")),
                ticket_description=args.get("ticket_description"),
                filename=args.get("filename"),
                language=args.get("language", "auto"),
                max_budget_usd=float(args.get("max_budget_usd", 0.50)),
            )
        else:
            return self._error(req_id, -32602, f"Unknown tool: {tool_name}")

        return self._result(
            req_id,
            {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(output, ensure_ascii=False, indent=2),
                    }
                ],
                "structuredContent": output,
                "isError": False,
            },
        )

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }

    def serve_stdio(
        self,
        stdin: Optional[IO[bytes]] = None,
        stdout: Optional[IO[bytes]] = None,
    ) -> None:
        """Run JSON-RPC 2.0 MCP loop on binary stdio streams.

        Transparently detects whether the client sends `Content-Length:` headers
        or standard newline-delimited JSON lines and replies using the same framing.
        """
        in_stream = stdin or sys.stdin.buffer
        out_stream = stdout or sys.stdout.buffer

        while True:
            line = in_stream.readline()
            if not line:
                break
            stripped = line.strip()
            if not stripped:
                continue

            use_content_length = False
            raw_payload = stripped

            if stripped.lower().startswith(b"content-length:"):
                use_content_length = True
                try:
                    content_length = int(stripped.split(b":", 1)[1].strip())
                except ValueError:
                    continue
                # Consume remaining headers until blank line
                while True:
                    hdr = in_stream.readline()
                    if not hdr or hdr in (b"\r\n", b"\n"):
                        break
                raw_payload = in_stream.read(content_length)
                if not raw_payload:
                    break

            try:
                req = json.loads(raw_payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
                self._write_message(out_stream, resp, use_content_length)
                continue

            resp = self.handle_request(req)
            if resp is not None:
                self._write_message(out_stream, resp, use_content_length)

    @staticmethod
    def _write_message(
        out_stream: IO[bytes], payload: Dict[str, Any], use_content_length: bool
    ) -> None:
        encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        if use_content_length:
            header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
            out_stream.write(header + encoded)
        else:
            out_stream.write(encoded + b"\n")
        out_stream.flush()


def main() -> None:
    MCPServer().serve_stdio()


if __name__ == "__main__":
    main()
