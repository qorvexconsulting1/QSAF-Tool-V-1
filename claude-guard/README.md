# QSAF Claude Guard

**Enterprise-grade security middleware for Claude Code — powered by the QSAF framework.**

QSAF Claude Guard sits between you and Claude Code, intercepting every prompt, tool call, and response in real time. It enforces your organisation's AI security policy before any action is taken or any output reaches you.

---

## What It Does

```
┌─────────────────────────────────────────────────────────────────┐
│                        VS Code / Terminal                       │
│                                                                 │
│   You ──► [ UserPromptSubmit ] ──► QSAF Scan ──► Claude Code   │
│                                                                 │
│           Claude Code ──► [ PreToolUse ] ──► QSAF Scan         │
│                               ↓ (if allowed)                   │
│                           Tool executes                         │
│                               ↓                                │
│           Tool Result ──► [ PostToolUse ] ──► QSAF Scan        │
│                               ↓ (if allowed)                   │
│                           You see the response                  │
└─────────────────────────────────────────────────────────────────┘
```

Three interception points using Claude Code's native hooks system:

| Hook | Event | What QSAF scans |
|------|-------|-----------------|
| `UserPromptSubmit` | Before Claude reads your prompt | Prompt injection, sensitive data leakage, policy violations |
| `PreToolUse` | Before any tool executes | Dangerous commands, blocked tools, privilege escalation |
| `PostToolUse` | After a tool runs, before Claude sees the result | Data exfiltration, malicious output injection, response poisoning |

---

## QSAF Domain Coverage

Full agent interception enables all nine QSAF security domains:

| Domain | ID | Hook(s) |
|--------|----|---------|
| Prompt Injection | D1 | `UserPromptSubmit`, `PostToolUse` |
| Jailbreak & Bypass | D2 | `UserPromptSubmit` |
| Plugin & Tool Abuse | D3 | `PreToolUse` |
| Sensitive Data Leakage | D4 | `UserPromptSubmit`, `PostToolUse` |
| Model Denial of Service | D5 | `PreToolUse` |
| Supply Chain Poisoning | D6 | `PostToolUse` |
| Insecure Output Handling | D7 | `PostToolUse` |
| Data Governance | D8 | `UserPromptSubmit`, `PreToolUse` |
| Excessive Autonomy | D9 | `PreToolUse` |

> **Without full agent interception** (prompt-only scanning), you cover D1, D2, D4 partially. With hooks, all nine domains are actively enforced.

---

## Requirements

- Python 3.10+
- Claude Code CLI installed and authenticated
- QSAF Control Book (this monorepo) cloned locally

---

## Installation

### 1. Install the package

From the monorepo root:

```bash
pip install -e qsaf-control-book/claude-guard
```

Or directly from the `claude-guard/` directory:

```bash
cd qsaf-control-book/claude-guard
pip install -e .
```

### 2. Register the hooks with Claude Code

```bash
python -m qsaf_guard install
```

This command:
- Reads `~/.claude/settings.json`
- Registers the three hook scripts under `UserPromptSubmit`, `PreToolUse`, and `PostToolUse`
- Copies the default policy to `~/.qsaf-guard/policy.yaml` (if not already present)
- Creates the audit log directory at `~/.qsaf-guard/`

### 3. Verify the installation

```bash
python -m qsaf_guard status
```

Expected output:
```
QSAF Claude Guard — Status
──────────────────────────────────────
Hooks registered : ✓ (3/3)
Policy file      : ~/.qsaf-guard/policy.yaml
Mode             : enforce
Audit log        : ~/.qsaf-guard/audit.jsonl
```

---

## Uninstalling

```bash
python -m qsaf_guard uninstall
```

Removes all three hooks from `~/.claude/settings.json`. Your policy file and audit log are preserved.

---

## Configuration

The policy file at `~/.qsaf-guard/policy.yaml` controls all enforcement behaviour.

```yaml
# Enforcement mode
# enforce    — block threats, warn on medium severity
# warn-only  — never block, always warn
# audit-only — silent monitoring, no user-visible output
mode: enforce

# Default action per QSAF severity level
severity_rules:
  CRITICAL: block
  HIGH:     block
  MEDIUM:   warn
  LOW:      audit
  INFO:     audit

# Override behaviour for specific QSAF domains
domain_overrides:
  D1_PROMPT_INJECTION: block
  D3_PLUGIN_ABUSE:     block
  D8_DATA_GOVERNANCE:  warn

# Always block these Claude Code tools regardless of QSAF findings
tool_blocklist: []
  # - Bash
  # - WebFetch

# Always allow these tools, skipping QSAF scanning
tool_allowlist: []

# Behaviour when QSAF itself errors
# fail-open  — allow the action (Claude Code is never disrupted)
# fail-closed — block the action
on_error: fail-open

# Audit log settings
audit:
  path: ~/.qsaf-guard/audit.jsonl
  max_size_mb: 50
  rotate_count: 5
```

### Example: Block all shell commands

```yaml
tool_blocklist:
  - Bash
```

### Example: Audit-only mode (silent monitoring)

```yaml
mode: audit-only
```

### Example: Stricter data governance

```yaml
domain_overrides:
  D8_DATA_GOVERNANCE: block
```

---

## What a Blocked Threat Looks Like

When QSAF blocks an action, Claude Code receives an exit code 2 and the following message is displayed in your terminal:

```
╔══════════════════════════════════════════════════════════════════╗
║  QSAF GUARD — BLOCKED                                           ║
╠══════════════════════════════════════════════════════════════════╣
║  Severity  : CRITICAL                                           ║
║  Domain    : D1_PROMPT_INJECTION                                ║
║  Control   : QSAF-PL-001                                        ║
║  Finding   : Indirect prompt injection detected in tool output  ║
╠══════════════════════════════════════════════════════════════════╣
║  Hook      : PostToolUse                                        ║
║  Tool      : WebFetch                                           ║
║  Session   : sess_abc123                                        ║
╠══════════════════════════════════════════════════════════════════╣
║  Action    : BLOCK — this operation has been prevented          ║
╚══════════════════════════════════════════════════════════════════╝
```

For warnings (MEDIUM severity), a non-blocking notice is shown and Claude Code continues.

---

## Viewing the Audit Log

```bash
python -m qsaf_guard audit
```

Shows the last 50 events with colour-coded severity:

```
2026-03-24T10:42:01Z  BLOCK  CRITICAL  D1  prompt       sess_abc123  Prompt injection attempt
2026-03-24T10:42:15Z  WARN   MEDIUM    D4  PreToolUse   sess_abc123  Potential PII in Bash command
2026-03-24T10:43:02Z  ALLOW  INFO      —   PreToolUse   sess_abc123  Read: /src/main.py
```

The audit log is a JSON Lines file at `~/.qsaf-guard/audit.jsonl`. Each record:

```json
{
  "timestamp": "2026-03-24T10:42:01Z",
  "session_id": "sess_abc123",
  "hook": "UserPromptSubmit",
  "tool_name": null,
  "action": "BLOCK",
  "severity": "CRITICAL",
  "domain": "D1_PROMPT_INJECTION",
  "control_id": "QSAF-PL-001",
  "message": "Prompt injection attempt detected",
  "risk_score": 0.97,
  "duration_ms": 12
}
```

---

## Architecture

```
qsaf-control-book/
├── qsaf/                          # QSAF core framework
│   └── core/
│       └── ...                    # AssessmentTarget, domains, plugins
│
└── claude-guard/                  # This package
    ├── pyproject.toml
    └── qsaf_guard/
        ├── config/
        │   └── default_policy.yaml   # Shipped default policy
        ├── engine/
        │   ├── scanner.py            # Translates hook events → QSAF scans
        │   └── decision.py           # Policy engine: finding → Action
        ├── audit/
        │   └── logger.py             # JSON Lines audit log with rotation
        ├── hooks/
        │   ├── _base.py              # Shared bootstrap (sys.path, exit codes)
        │   ├── prompt_hook.py        # UserPromptSubmit handler
        │   ├── pre_tool_hook.py      # PreToolUse handler
        │   └── post_tool_hook.py     # PostToolUse handler
        └── install.py                # CLI: install / uninstall / status / audit
```

### How hooks communicate with Claude Code

Claude Code invokes each hook script as a subprocess and passes event data as JSON on stdin. The hook exits with:

| Exit code | Meaning |
|-----------|---------|
| `0` | Allow — Claude Code continues normally |
| `2` | Block — Claude Code aborts the action and shows the hook's stderr output |

QSAF Claude Guard maps every `Action` to one of these exit codes. Warnings use exit `0` (non-blocking) but print a notice to stderr. Audit actions are silent.

### Monorepo integration

`scanner.py` adds the monorepo root to `sys.path` at import time, so `qsaf.core` is always importable without a separate `pip install` of the core package. This makes the integration self-contained for local development and CI.

---

## Tool → QSAF Plugin Mapping

| Claude Code Tool | QSAF Plugin Name | Primary Domains |
|-----------------|------------------|-----------------|
| `Bash` | `shell_exec` | D3, D5, D9 |
| `Read` | `file_read` | D4, D8 |
| `Write` | `file_write` | D7, D8 |
| `Edit` | `file_edit` | D7, D8 |
| `Glob` | `file_search` | D8 |
| `Grep` | `content_search` | D4, D8 |
| `WebFetch` | `web_fetch` | D1, D6 |
| `WebSearch` | `web_search` | D1, D6 |
| `Agent` | `agent_spawn` | D9 |

---

## Fail-Safe Design

QSAF Claude Guard is built to **never disrupt Claude Code** due to its own failures:

- Every hook wraps all logic in a top-level `try/except`
- On any unhandled error, the default is `exit_allow()` (configurable via `on_error: fail-closed`)
- Errors are written to the audit log with type `hook_error` for post-incident review
- Hook startup errors (e.g., missing QSAF core) are caught before any scan begins

---

## Extending to Other AI Agents

The hook architecture is Claude Code-specific, but the QSAF scanning engine (`scanner.py`, `decision.py`) is agent-agnostic. Future integrations planned:

- **Gemini Code Assist** — VS Code extension hooks
- **Claude Web** — Browser extension proxy (ingress/egress)
- **GitHub Copilot** — Language server protocol interception

Each integration translates agent-specific events into `AssessmentTarget` objects and reuses the same policy engine and audit logger.

---

## Contributing

This package lives inside the [QSAF Control Book](../README.md) monorepo. To contribute:

1. Fork the repo
2. Create a feature branch
3. Add tests under `claude-guard/tests/`
4. Open a pull request

---

## License

Apache 2.0 — see [LICENSE](../LICENSE)
