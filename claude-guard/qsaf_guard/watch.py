# Copyright 2025 Qorvex Consulting — Apache 2.0
"""QSAF Guard — Real-time Live Dashboard.

Tails the audit log and displays every ingress/egress event as it arrives,
with colour-coded ALLOW / WARN / BLOCK decisions and detailed finding panels.

Usage
-----
  python -m qsaf_guard watch              # live dashboard (default log)
  python -m qsaf_guard watch --n 30       # keep last 30 rows visible
  python -m qsaf_guard watch --log PATH   # custom audit log path
"""
from __future__ import annotations

import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

# ── Rich imports (optional — graceful fallback to plain text) ─────────────────
try:
    from rich.console import Console
    from rich.layout import Layout
    from rich.live import Live
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.columns import Columns
    from rich.rule import Rule
    from rich import box
    _RICH = True
except ImportError:
    _RICH = False

_DEFAULT_LOG = Path.home() / ".qsaf-guard" / "audit.jsonl"
_REFRESH_HZ  = 4          # screen refreshes per second
_POLL_S      = 0.25       # file poll interval (seconds)


# ── Colour helpers ────────────────────────────────────────────────────────────

_ACTION_STYLE = {
    "allow": "bold green",
    "warn":  "bold yellow",
    "block": "bold red",
    "audit": "dim cyan",
    "error": "bold magenta",
}

_SEV_STYLE = {
    "CRITICAL": "bold red",
    "HIGH":     "red",
    "MEDIUM":   "yellow",
    "LOW":      "dim yellow",
    "INFO":     "dim",
}

_EVENT_STYLE = {
    "prompt":    "cyan",
    "pre_tool":  "blue",
    "post_tool": "magenta",
}

_DOMAIN_SHORT = {
    "D1: Prompt Injection Protection":     "D1-INJECTION",
    "D2: Role & Context Manipulation":     "D2-ROLE",
    "D3: Plugin Abuse Monitoring":         "D3-PLUGIN",
    "D4: Output Risk & Response Control":  "D4-OUTPUT",
    "D5: Behavioral Anomaly Detection":    "D5-ANOMALY",
    "D6: Payload Integrity & Signing":     "D6-PAYLOAD",
    "D7: Source Attribution & RAG Monitoring": "D7-RAG",
    "D8: Data Governance & Retention":     "D8-DATA",
    "D9: Cross-Environment Defense":       "D9-ENV",
}


def _shorten_domain(domain: str) -> str:
    return _DOMAIN_SHORT.get(domain, domain[:14])


def _action_badge(action: str) -> "Text":
    style = _ACTION_STYLE.get(action.lower(), "")
    label = {
        "allow": " ALLOW ",
        "warn":  " WARN  ",
        "block": " BLOCK ",
        "audit": " AUDIT ",
        "error": " ERROR ",
    }.get(action.lower(), f" {action.upper()[:5]} ")
    return Text(label, style=style)


def _ts_short(ts: str) -> str:
    """'2026-03-24T10:42:01.123456+00:00' → '10:42:01'"""
    try:
        return ts[11:19]
    except Exception:
        return ts[:8]


# ── Event table builder ───────────────────────────────────────────────────────

def _build_event_table(records: list[dict], max_rows: int) -> "Table":
    table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_header=True,
        header_style="bold white on grey23",
        padding=(0, 1),
    )
    table.add_column("TIME",     style="dim",    width=8,  no_wrap=True)
    table.add_column("ACTION",               width=9,  no_wrap=True)
    table.add_column("EVENT",    style="dim",    width=10, no_wrap=True)
    table.add_column("TOOL",                 width=14, no_wrap=True)
    table.add_column("RISK",                 width=6,  no_wrap=True, justify="right")
    table.add_column("SEV",                  width=8,  no_wrap=True)
    table.add_column("FINDINGS",             min_width=30)

    visible = records[-max_rows:]
    for r in visible:
        action    = r.get("action", "")
        event     = r.get("event_type", "")
        tool      = r.get("tool_name") or "—"
        risk      = r.get("risk_score", 0.0)
        sev       = r.get("worst_severity") or "—"
        findings  = r.get("findings", [])
        ts        = _ts_short(r.get("timestamp", ""))

        action_t = _action_badge(action)
        event_t  = Text(event, style=_EVENT_STYLE.get(event, ""))
        tool_t   = Text(tool[:14], style="bold" if tool not in ("—", None) else "dim")
        risk_t   = Text(f"{risk:.1f}", style="red" if risk >= 80 else ("yellow" if risk >= 50 else "green"))
        sev_t    = Text(sev, style=_SEV_STYLE.get(sev, ""))

        if findings:
            first = findings[0]
            dom   = _shorten_domain(first.get("domain", ""))
            title = first.get("title", "")[:35]
            extra = f" (+{len(findings)-1} more)" if len(findings) > 1 else ""
            findings_t = Text(f"[{dom}] {title}{extra}", style=_SEV_STYLE.get(first.get("severity",""), ""))
        elif r.get("error"):
            findings_t = Text(f"hook error: {r['error'][:40]}", style="bold magenta")
        else:
            findings_t = Text("—", style="dim green")

        table.add_row(ts, action_t, event_t, tool_t, risk_t, sev_t, findings_t)

    return table


# ── Detail panel (last blocked/warned event) ─────────────────────────────────

def _build_detail_panel(records: list[dict]) -> "Panel":
    """Show findings for the most recent non-allow event."""
    notable = [r for r in reversed(records) if r.get("action") in ("block", "warn", "error")]
    if not notable:
        return Panel(
            Text("No threats detected. All recent events allowed.", style="dim green"),
            title="[bold]Last Notable Event[/bold]",
            border_style="green",
            padding=(0, 2),
        )

    r = notable[0]
    action   = r.get("action", "")
    event    = r.get("event_type", "")
    tool     = r.get("tool_name") or "—"
    risk     = r.get("risk_score", 0.0)
    sev      = r.get("worst_severity") or "—"
    ts       = r.get("timestamp", "")[:19].replace("T", " ")
    findings = r.get("findings", [])
    session  = r.get("session_id", "unknown")

    border   = "red" if action == "block" else ("yellow" if action == "warn" else "magenta")
    title    = f"[bold {border}]Last {action.upper()} — {ts}[/bold {border}]"

    lines = Text()
    lines.append(f"  Session  : {session}\n", style="dim")
    lines.append(f"  Hook     : {event}  Tool: {tool}\n", style="dim")
    lines.append(f"  Risk     : {risk:.1f}   Worst severity: {sev}\n\n",
                 style=_SEV_STYLE.get(sev, ""))

    for i, f in enumerate(findings[:5], 1):
        c_id   = f.get("control_id", "")
        c_sev  = f.get("severity", "")
        c_dom  = _shorten_domain(f.get("domain", ""))
        c_ttl  = f.get("title", "")[:60]
        c_ev   = f.get("evidence", "")[:80]
        lines.append(f"  [{i}] ", style="dim")
        lines.append(f"{c_sev:<8}", style=_SEV_STYLE.get(c_sev, ""))
        lines.append(f" {c_id:<16}", style="bold")
        lines.append(f" [{c_dom}] ", style="cyan")
        lines.append(f"{c_ttl}\n", style="")
        if c_ev:
            lines.append(f"       evidence: {c_ev}\n", style="dim italic")

    if len(findings) > 5:
        lines.append(f"\n  ... and {len(findings)-5} more findings\n", style="dim")

    return Panel(lines, title=title, border_style=border, padding=(0, 1))


# ── Stats bar ─────────────────────────────────────────────────────────────────

def _build_stats(records: list[dict]) -> "Table":
    counts = {"allow": 0, "warn": 0, "block": 0, "audit": 0, "error": 0}
    for r in records:
        a = r.get("action", "")
        counts[a] = counts.get(a, 0) + 1

    table = Table(box=None, show_header=False, padding=(0, 3), expand=False)
    table.add_column("", justify="left")
    table.add_row(
        Text.assemble(
            ("ALLOW ", "bold green"),  (str(counts["allow"]), "green"),  ("  ", ""),
            ("WARN ",  "bold yellow"), (str(counts["warn"]),  "yellow"), ("  ", ""),
            ("BLOCK ", "bold red"),    (str(counts["block"]), "red"),    ("  ", ""),
            ("AUDIT ", "dim cyan"),    (str(counts["audit"]), "cyan"),
        )
    )
    return table


# ── File tailer ───────────────────────────────────────────────────────────────

class LogTailer:
    """Efficiently tail a JSONL file, yielding new records as they arrive."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._offset = 0  # byte offset in file
        self._records: list[dict] = []

    def load_history(self, n: int = 100) -> list[dict]:
        """Load the last N historical records on startup."""
        if not self._path.exists():
            return []
        try:
            text = self._path.read_text(encoding="utf-8")
        except OSError:
            return []
        lines = text.strip().splitlines()
        records = []
        for line in lines[-n:]:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                pass
        self._offset = self._path.stat().st_size
        self._records = records
        return records

    def poll(self) -> list[dict]:
        """Return any new records since last poll."""
        if not self._path.exists():
            return []
        try:
            size = self._path.stat().st_size
        except OSError:
            return []

        if size < self._offset:
            # File was rotated — restart from beginning
            self._offset = 0

        if size == self._offset:
            return []

        new_records = []
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                fh.seek(self._offset)
                for line in fh:
                    line = line.strip()
                    if line:
                        try:
                            new_records.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
            self._offset = size
        except OSError:
            pass

        return new_records


# ── Plain-text fallback (no rich installed) ───────────────────────────────────

def _watch_plain(log_path: Path, max_rows: int) -> None:
    print("QSAF Guard — Live Monitor (plain mode, install 'rich' for GUI)")
    print(f"Watching: {log_path}")
    print("-" * 72)

    tailer = LogTailer(log_path)
    history = tailer.load_history(n=max_rows)
    for r in history:
        _print_plain_row(r)

    print("\n--- Live feed ---")
    try:
        while True:
            for r in tailer.poll():
                _print_plain_row(r)
            time.sleep(_POLL_S)
    except KeyboardInterrupt:
        print("\nStopped.")


def _print_plain_row(r: dict) -> None:
    ts     = r.get("timestamp", "")[:19].replace("T", " ")
    action = r.get("action", "").upper()
    event  = r.get("event_type", "")
    tool   = r.get("tool_name") or "—"
    risk   = r.get("risk_score", 0.0)
    count  = r.get("finding_count", 0)
    sev    = r.get("worst_severity") or "—"
    print(f"  {ts}  {action:<7}  {event:<10}  {tool:<14}  risk={risk:.1f}  sev={sev}  findings={count}")


# ── Rich live dashboard ───────────────────────────────────────────────────────

def _watch_rich(log_path: Path, max_rows: int) -> None:
    console = Console()
    tailer  = LogTailer(log_path)
    records = tailer.load_history(n=200)

    waiting_msg = (
        f"[dim]Watching [bold]{log_path}[/bold] … "
        "start a Claude Code session to see events.[/dim]"
    )

    def _build_layout() -> Layout:
        layout = Layout()
        layout.split_column(
            Layout(name="header",  size=3),
            Layout(name="body",    ratio=1),
            Layout(name="detail",  size=14),
            Layout(name="footer",  size=3),
        )
        return layout

    layout = _build_layout()

    def _refresh() -> None:
        now = datetime.now().strftime("%H:%M:%S")

        # Header
        header_text = Text.assemble(
            ("  ██████  ", "bold red"),
            ("QSAF Guard", "bold white"),
            ("  ·  Real-time Security Monitor  ·  ", "dim"),
            (now, "bold cyan"),
        )
        layout["header"].update(Panel(header_text, style="on grey7", border_style="grey23"))

        # Body: event table
        if records:
            table = _build_event_table(records, max_rows)
            layout["body"].update(
                Panel(table, title="[bold]Ingress / Egress Events[/bold]",
                      border_style="grey37", padding=(0, 0))
            )
        else:
            layout["body"].update(Panel(waiting_msg, border_style="grey23"))

        # Detail: last notable event
        layout["detail"].update(_build_detail_panel(records))

        # Footer: stats
        if records:
            stats = _build_stats(records)
            footer_text = Text.assemble(
                ("  Total events: ", "dim"),
                (str(len(records)), "bold"),
                ("   ", ""),
            )
            footer_panel = Panel(
                Columns([footer_text, stats]),
                style="on grey7", border_style="grey23",
            )
        else:
            footer_panel = Panel(
                Text("  Waiting for events…", style="dim"),
                style="on grey7", border_style="grey23",
            )
        layout["footer"].update(footer_panel)

    with Live(layout, console=console, refresh_per_second=_REFRESH_HZ,
              screen=True) as live:
        _refresh()
        try:
            while True:
                time.sleep(_POLL_S)
                new = tailer.poll()
                if new:
                    records.extend(new)
                    # Keep at most 500 records in memory
                    if len(records) > 500:
                        del records[:-500]
                    _refresh()
                    live.refresh()
        except KeyboardInterrupt:
            pass

    console.print("\n[dim]QSAF Guard monitor stopped.[/dim]")


# ── Entry point ───────────────────────────────────────────────────────────────

def run_watch(log_path: Path | None = None, max_rows: int = 25) -> None:
    path = Path(log_path or _DEFAULT_LOG).expanduser()
    if not _RICH:
        _watch_plain(path, max_rows)
    else:
        _watch_rich(path, max_rows)
