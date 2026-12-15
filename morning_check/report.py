"""Print results to the terminal and save a Markdown report."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.table import Table

from .checks import HIGH, MEDIUM, OrgResult

SEV_STYLE = {HIGH: "bold red", MEDIUM: "yellow"}


def print_results(results: list[OrgResult], console: Console) -> None:
    summary = Table(title="Morning check – summary", show_lines=False)
    for col in ("Tenant", "High", "Medium", "Check errors", "Endpoints online", "Open alerts"):
        summary.add_column(col, justify="left" if col == "Tenant" else "right")
    for r in results:
        high = sum(f.severity == HIGH for f in r.findings)
        med = sum(f.severity == MEDIUM for f in r.findings)
        summary.add_row(
            r.org,
            f"[bold red]{high}[/]" if high else "0",
            f"[yellow]{med}[/]" if med else "0",
            f"[magenta]{len(r.errors)}[/]" if r.errors else "0",
            str(r.stats.get("endpoints_online", "–")),
            str(r.stats.get("open_alerts", "–")),
        )
    console.print(summary)

    for r in results:
        if not (r.findings or r.errors or r.alerts):
            console.print(f"\n[green]✔ {r.org}: nothing to report[/]")
            continue
        console.print(f"\n[bold]{r.org}[/]")
        if r.findings:
            t = Table(show_header=True, header_style="bold")
            for col in ("Severity", "Check", "Subject", "Detail"):
                t.add_column(col)
            for f in r.findings:
                t.add_row(f"[{SEV_STYLE.get(f.severity, '')}]{f.severity}[/]", f.check, f.subject, f.detail)
            console.print(t)
        for err in r.errors:
            console.print(f"  [magenta]Check failed[/] {err}")
        if r.alerts:
            console.print("  Top open alerts:")
            for a in r.alerts[:5]:
                console.print(f"    {a.get('alerts')} × {a.get('kibana.alert.rule.name')} "
                              f"({a.get('kibana.alert.severity')})")


def write_markdown(results: list[OrgResult], report_dir: str, now: datetime) -> Path:
    out = Path(report_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"morning-check-{now:%Y-%m-%d-%H%M}.md"
    lines = [f"# Morning check – {now:%Y-%m-%d %H:%M} UTC", ""]
    lines += ["| Tenant | High | Medium | Check errors | Endpoints online | Open alerts |",
              "| --- | ---: | ---: | ---: | ---: | ---: |"]
    for r in results:
        lines.append(
            f"| {r.org} | {sum(f.severity == HIGH for f in r.findings)} "
            f"| {sum(f.severity == MEDIUM for f in r.findings)} | {len(r.errors)} "
            f"| {r.stats.get('endpoints_online', '–')} | {r.stats.get('open_alerts', '–')} |"
        )
    for r in results:
        lines += ["", f"## {r.org}", ""]
        if not (r.findings or r.errors):
            lines.append("Nothing to report.")
        for f in r.findings:
            lines.append(f"- **{f.severity.upper()}** · {f.check} · `{f.subject}` – {f.detail}")
        for err in r.errors:
            lines.append(f"- **CHECK FAILED** · {err}")
        if r.alerts:
            lines += ["", "Top open alerts:", ""]
            for a in r.alerts[:10]:
                lines.append(f"- {a.get('alerts')} × {a.get('kibana.alert.rule.name')} "
                             f"({a.get('kibana.alert.severity')})")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
