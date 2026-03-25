# Copyright 2025 Qorvex Consulting
# Licensed under the Apache License, Version 2.0
"""QSAF CLI — qsaf assess / qsaf controls."""
from __future__ import annotations
import sys
import click
from rich.console import Console
from rich.table import Table
from qsaf.core.assessor import Assessor
from qsaf.core.control_factory import get_control_catalog
from qsaf.core.models import AssessmentTarget, Severity
from qsaf.core.policy import ControlPolicy
from qsaf.core.reporters.json_reporter import JSONReporter
from qsaf.core.reporters.markdown_reporter import MarkdownReporter
from qsaf.core.reporters.sarif_reporter import SARIFReporter

console = Console()


@click.group()
@click.version_option(package_name="qsaf-control-book")
def main() -> None:
    """QSAF: Qorvex Security AI Framework — Control Book CLI."""


@main.command()
@click.option("--prompt", default=None)
@click.option("--response", default=None)
@click.option("--tenant-id", default="default")
@click.option("--policy", type=click.Choice(["strict", "balanced", "permissive"]), default="balanced", show_default=True)
@click.option("--format", "fmt", type=click.Choice(["json", "markdown", "sarif", "table"]), default="table", show_default=True)
@click.option("--output", "-o", default=None)
def assess(prompt: str | None, response: str | None, tenant_id: str, policy: str, fmt: str, output: str | None) -> None:
    """Run QSAF controls against a prompt/response pair."""
    target = AssessmentTarget(prompt_text=prompt, response_text=response, tenant_id=tenant_id)
    policy_map = {"strict": ControlPolicy.strict, "balanced": ControlPolicy.balanced, "permissive": ControlPolicy.permissive}
    with console.status("[bold green]Running QSAF assessment..."):
        result = Assessor(policy=policy_map[policy]()).assess(target)

    if fmt == "table":
        console.print(f"\n[bold]Risk Score:[/bold] {result.overall_risk_score:.1f}/100  [bold]Findings:[/bold] {result.finding_count}")
        if result.findings:
            t = Table(title="QSAF Findings", show_lines=True)
            for col in ["Control ID", "Severity", "Title", "Risk"]:
                t.add_column(col)
            sev_style = {Severity.CRITICAL: "red", Severity.HIGH: "orange3", Severity.MEDIUM: "yellow", Severity.LOW: "blue", Severity.INFO: "grey70"}
            for f in sorted(result.findings, key=lambda x: list(Severity).index(x.severity)):
                s = sev_style.get(f.severity, "white")
                t.add_row(f.control_id, f"[{s}]{f.severity.value}[/{s}]", f.title, f"{f.risk_score:.1f}")
            console.print(t)
        else:
            console.print("[green]All controls passed.[/green]")
    else:
        reporters = {"json": JSONReporter(), "markdown": MarkdownReporter(), "sarif": SARIFReporter()}
        rendered = reporters[fmt].render_result(result)
        if output:
            reporters[fmt].write(rendered, output)
            console.print(f"[green]Report written to {output}[/green]")
        else:
            console.print(rendered)

    sys.exit(2 if result.critical_findings else 1 if result.high_findings else 0)


@main.command()
@click.option("--domain", default=None, help="Filter by domain prefix e.g. PI, RC")
def controls(domain: str | None) -> None:
    """List all 63 QSAF controls."""
    catalog = get_control_catalog()
    if domain:
        catalog = [c for c in catalog if domain.upper() in c.control_id]
    t = Table(title=f"QSAF Controls ({len(catalog)})", show_lines=True)
    for col in ["Control ID", "Title", "Domain", "Enforcement", "MAESTRO Layer"]:
        t.add_column(col)
    for c in catalog:
        t.add_row(c.control_id, c.title, c.domain, c.enforcement, c.maestro_layer)
    console.print(t)
