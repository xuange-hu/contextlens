"""CLI 入口。text/json 双出口共用同一份 Report。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ._core import SEVERITY_ORDER, analyze, gate_reached

PROG = "contextlens"


def _render_text(report) -> str:
    lines = [
        f"{PROG} report",
        f"  sessions    : {report.sessions}",
        f"  total_bytes : {report.total_bytes}",
        f"  largest     : {report.largest_session}",
        "  by_session :",
    ]
    for s, e in sorted(report.by_session.items(), key=lambda kv: -kv[1]["bytes"]):
        lines.append(f"    {s:<20} bytes={e['bytes']:<12} closed={e['closed']} project={e['project']}")
    lines.append("  by_tool    :")
    for tool, e in sorted(report.by_tool.items(), key=lambda kv: -kv[1]["bytes"]):
        lines.append(f"    {tool:<18} outputs={e['outputs']:<5} bytes={e['bytes']}")
    lines.append("  findings    :")
    for f in sorted(report.findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 9)):
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.where} {f.message}")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)


def _render_json(report) -> str:
    return json.dumps({
        "sessions": report.sessions,
        "scanned": report.scanned,
        "total_bytes": report.total_bytes,
        "largest_session": report.largest_session,
        "by_session": report.by_session,
        "by_tool": report.by_tool,
        "findings": [{"rule": f.rule, "severity": f.severity, "where": f.where,
                      "message": f.message, "evidence": f.evidence}
                     for f in report.findings],
        "notes": report.notes,
    }, ensure_ascii=False, indent=2)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=PROG, description="audit AI coding agent session context bloat")
    ap.add_argument("--input", required=True, help="JSON session log with a 'sessions' array")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--fail-on", default="none", choices=["none", "critical", "high", "medium", "low"])
    ap.add_argument("--session-ceiling", type=int, default=50_000_000)
    ap.add_argument("--output-ceiling", type=int, default=1_000_000)
    ap.add_argument("--memory-ceiling", type=int, default=500_000)
    ap.add_argument("--heavy-use-bytes", type=int, default=1_000_000)
    args = ap.parse_args(argv)

    path = Path(args.input)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        print(f"{PROG}: cannot read {args.input}: {e}", file=sys.stderr)
        return 2
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        print(f"{PROG}: invalid JSON in {args.input}: {e}", file=sys.stderr)
        return 2

    report = analyze(data, session_ceiling=args.session_ceiling,
                     output_ceiling=args.output_ceiling,
                     memory_ceiling=args.memory_ceiling,
                     heavy_use_bytes=args.heavy_use_bytes)
    print(_render_json(report) if args.format == "json" else _render_text(report))
    return 1 if gate_reached(report.findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
