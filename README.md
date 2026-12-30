# contextlens

![tests](https://img.shields.io/badge/tests-14%20passing-brightgreen)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**30-second pitch (copy-paste)**
Audit where an AI coding agent's context actually goes. contextlens reads Codex / Claude Code / Gemini CLI session logs and attributes every byte of context growth to a project, session, or tool, then flags the context black holes — sessions left open, whole files loaded unfiltered, tool output piling up — with a file:line rule ID you can verify yourself instead of trusting the tool. Zero-dependency Python, runs in one command, exit=1 on critical so it drops straight into CI.

> **审计 AI 编程 Agent 的会话上下文膨胀，定位「上下文黑洞」，让每一份 token 消耗可归因、可复核。**

**解决谁的什么痛点**：长期不关闭的会话、只增不减的 memory、未过滤的工具输出全量加载，把上下文堆到 1.34GB，最终烧光额度却不知花在哪。

## 为什么需要它

长期不关闭的会话、只增不减的 memory、未过滤的工具输出全量加载，把上下文堆到 1.34GB，最终烧光额度却不知花在哪。

contextlens 把这些信号变成**可复核的证据**：每条结论带 `file:line` 与规则 ID，
你不必信任工具，可以自己验证。

## 快速开始（中文）

```bash
# 1. 安装（零依赖，Python 3.10+）
pip install -e .

# 2. 跑一次审计（用自带的真实夹具）
contextlens --input config/contextlens.json --fail-on none

# 3. 接入 CI 门禁
contextlens --input config/contextlens.json --fail-on critical
```

输出含 sessions/bytes/findings，每条带 file:line 与字节数

## Installation

```bash
pip install -e .
```

Requires Python 3.10+. Zero third-party dependencies.

## Quick Start

```bash
contextlens --input config/contextlens.json --fail-on high
```

## Rules

| 规则 ID | 级别 | 说明 |
|---|---|---|
| `CL001` | critical | 会话日志超过大小上限且未关闭 |
| `CL002` | high | 单条工具输出超过字节上限 |
| `CL003` | high | memory/任务板文件无界累积 |
| `CL004` | medium | 重负载会话未显式关闭 |
| `CL005` | medium | 工具把整文件灌进上下文而非有界读取 |
| `CL006` | low | 会话记录缺少项目或会话标签 |

## Design identity

- **Evidence-based output** — every finding carries a `file:line` and rule ID, reproducible not trusted.
- **Silence is failure** — skips and zero-results always emit a visible note.
- **text/json share one Report** — both exits give the same conclusion.
- **Zero dependencies** — standard library only.

## Limitations

- 输入格式为 JSON 台账/清单，不直接解析各 AI CLI 的原生日志格式。
- 阈值（ceiling/tolerance）为默认值，需按实际环境调参。
- 不做运行时拦截，只做离线审计与门禁判定。

## License

MIT
