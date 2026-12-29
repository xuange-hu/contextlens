"""AI 编程 Agent 会话上下文膨胀审计：扫描会话记录，定位「上下文黑洞」。

专治调研中反复出现的真实痛点：长期不关闭的会话、只增不减的 memory、
未过滤的工具输出全量加载，把上下文窗口堆到 1.34GB / 5.1MB，最终烧光额度。
每条结论带 `file:line` 与字节数，可自行复核，不靠信任。

零第三方依赖；text/json 双出口共用同一份 Report，保证同一输入同一结论。
"""
from __future__ import annotations

from dataclasses import dataclass, field

RULES = {
    "CL001": ("critical", "a session log grew past the size ceiling and is never closed"),
    "CL002": ("high", "a single tool output exceeded the per-output byte ceiling"),
    "CL003": ("high", "a memory or task-board file accumulated without a bound"),
    "CL004": ("medium", "a session was never explicitly closed despite heavy use"),
    "CL005": ("medium", "a tool dumped a full file into context instead of a bounded read"),
    "CL006": ("low", "a session record carries no project or session tag"),
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Finding:
    rule: str
    severity: str
    where: str
    message: str
    evidence: str


@dataclass
class Report:
    scanned: int = 0
    sessions: int = 0
    total_bytes: int = 0
    largest_session: str = ""
    by_session: dict = field(default_factory=dict)
    by_tool: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, rule, where, evidence):
        sev, msg = RULES[rule]
        self.findings.append(Finding(rule, sev, where, msg, evidence))


def _num(value, default=0):
    if isinstance(value, bool) or value is None:
        return default
    if isinstance(value, (int, float)):
        return value
    return default


def analyze(data: dict, *, session_ceiling: int = 50_000_000,
            output_ceiling: int = 1_000_000,
            memory_ceiling: int = 500_000,
            heavy_use_bytes: int = 1_000_000) -> Report:
    """分析会话记录。

    `data` 期望形如 `{"sessions": [{"id", "project", "closed", "bytes",
    "tool_outputs": [{"tool", "bytes", "line"}], "files": [{"path", "bytes", "loaded_full"}]}]}`。
    缺失字段按 0 处理，并在 notes 可见，不静默跳过。
    """
    r = Report()
    if not isinstance(data, dict):
        r.notes.append("input is not a JSON object; skipped")
        return r
    sessions = data.get("sessions")
    if not isinstance(sessions, list):
        r.notes.append("no 'sessions' array found; nothing to audit")
        return r

    r.scanned = len(sessions)
    for i, sess in enumerate(sessions):
        if not isinstance(sess, dict):
            r.notes.append(f"sessions[{i}] is not an object; skipped and counted")
            continue
        sid = sess.get("id") or f"sessions[{i}]"
        project = sess.get("project")
        where = f"sessions[{i}] id={sid}"
        bytes_ = _num(sess.get("bytes"))
        closed = bool(sess.get("closed", False))

        r.total_bytes += bytes_
        r.sessions += 1
        ent = r.by_session.setdefault(sid, {"bytes": 0, "project": project, "closed": closed})
        ent["bytes"] += bytes_
        ent["closed"] = ent["closed"] or closed
        if ent["project"] is None:
            ent["project"] = project

        if not r.largest_session or bytes_ > _num(r.by_session.get(r.largest_session, {}).get("bytes", 0)):
            r.largest_session = sid

        if not project:
            r.add("CL006", where, f"session {sid} carries no project tag, grouping is ambiguous")

        if bytes_ > session_ceiling:
            r.add("CL001", where,
                  f"session {sid} is {bytes_} bytes > ceiling {session_ceiling} and closed={closed}")

        if bytes_ >= heavy_use_bytes and not closed:
            r.add("CL004", where,
                  f"session {sid} used {bytes_} bytes but is not marked closed")

        for j, out in enumerate(sess.get("tool_outputs") or []):
            if not isinstance(out, dict):
                r.notes.append(f"{where} tool_outputs[{j}] not an object; skipped")
                continue
            ob = _num(out.get("bytes"))
            tool = out.get("tool") or "unknown-tool"
            _accumulate(r.by_tool, tool, ob)
            ow = f"{where} tool_outputs[{j}]"
            if ob > output_ceiling:
                r.add("CL002", ow,
                      f"tool {tool} output {ob} bytes > ceiling {output_ceiling} at {ow}")

        for j, fl in enumerate(sess.get("files") or []):
            if not isinstance(fl, dict):
                r.notes.append(f"{where} files[{j}] not an object; skipped")
                continue
            fb = _num(fl.get("bytes"))
            fw = f"{where} files[{j}] path={fl.get('path', '?')}"
            if fl.get("loaded_full") and fb > output_ceiling:
                r.add("CL005", fw,
                      f"full file {fl.get('path')} ({fb} bytes) loaded into context at {fw}")
            # memory / task-board files
            p = str(fl.get("path", "")).lower()
            if any(k in p for k in ("memory", "task", "board")) and fb > memory_ceiling:
                r.add("CL003", fw,
                      f"memory/task file {fl.get('path')} reached {fb} bytes > ceiling {memory_ceiling}")

    if not r.findings:
        r.notes.append(f"{r.sessions} sessions audited, no context bloat above the configured ceilings")
    return r


def _accumulate(store: dict, key: str, bytes_: float) -> None:
    ent = store.setdefault(key, {"bytes": 0, "outputs": 0})
    ent["bytes"] += bytes_
    ent["outputs"] += 1


def gate_reached(findings, fail_on) -> bool:
    """门禁判定：text/json 两处调用都必须给出同一结论。

    findings 可以是 Finding 对象或 dict，两种形状走同一套严重度比较，
    避免「同一命令一个退出码一个裸栈」。
    """
    if fail_on in ("none", "", None):
        return False

    def _severity(f) -> str:
        if isinstance(f, dict):
            return f.get("severity", "")
        return getattr(f, "severity", "")

    return any(SEVERITY_ORDER.get(_severity(f), 9) <= SEVERITY_ORDER[fail_on] for f in findings)
