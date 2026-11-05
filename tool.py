from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def audit(document: dict[str, Any]) -> dict[str, Any]:
    servers = document.get("servers", [])
    calls = document.get("calls", [])
    findings: list[dict[str, str]] = []
    server_ids = {item.get("id") for item in servers if isinstance(item, dict) and item.get("id")}
    tools: dict[str, dict[str, Any]] = {}
    for server in servers:
        if not isinstance(server, dict):
            findings.append({"severity": "error", "code": "invalid_server_record", "subject": "catalog"})
            continue
        for tool in server.get("tools", []):
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                findings.append({"severity": "error", "code": "invalid_tool_record", "subject": str(server.get("id", "?"))})
                continue
            key = f"{server.get('id')}:{tool['name']}"
            tools[key] = tool
            if not tool.get("description", "").strip():
                findings.append({"severity": "medium", "code": "missing_tool_description", "subject": key})
            if not isinstance(tool.get("input_schema"), dict):
                findings.append({"severity": "medium", "code": "missing_input_schema", "subject": key})
            annotations = tool.get("annotations", {})
            if not isinstance(annotations, dict):
                annotations = {}
            if "readOnlyHint" not in annotations or "destructiveHint" not in annotations or "openWorldHint" not in annotations:
                findings.append({"severity": "low", "code": "incomplete_annotations", "subject": key})
    for index, call in enumerate(calls):
        if not isinstance(call, dict):
            findings.append({"severity": "error", "code": "invalid_call_record", "subject": str(index)})
            continue
        subject = str(call.get("id", index))
        server = call.get("server_id")
        key = f"{server}:{call.get('tool_name')}"
        if server not in server_ids or key not in tools:
            findings.append({"severity": "high", "code": "unregistered_server_or_tool", "subject": subject})
            continue
        if call.get("authorized") is not True:
            findings.append({"severity": "high", "code": "no_authorization_evidence", "subject": subject})
        if call.get("input_trust") != "untrusted":
            findings.append({"severity": "medium", "code": "tool_input_not_marked_untrusted", "subject": subject})
        if call.get("result_trust") != "untrusted":
            findings.append({"severity": "medium", "code": "tool_result_not_marked_untrusted", "subject": subject})
        annotation = tools[key].get("annotations", {})
        if isinstance(annotation, dict) and annotation.get("destructiveHint") is True and not call.get("approval_id"):
            findings.append({"severity": "high", "code": "destructive_call_without_approval_reference", "subject": subject})
    return {"tools_checked": len(tools), "calls_checked": len(calls), "findings": findings,
            "note": "Annotations are hints; host-side authorization is the security boundary."}


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit exported MCP catalogs and traces; no protocol calls are made.")
    parser.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        data = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Input must be a JSON object.")
        report = audit(data)
        print(json.dumps(report, indent=2))
    except (OSError, json.JSONDecodeError, ValueError) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        return 2
    return 1 if any(x["severity"] in {"high", "error"} for x in report["findings"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
