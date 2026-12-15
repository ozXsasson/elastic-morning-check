"""Command line entry point: python -m morning_check"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from rich.console import Console
from rich.prompt import Prompt

from .checks import HIGH, LiveSource, run_org
from .config import ConfigError, Org, load_config
from .elastic import ElasticClient
from .report import print_results, write_markdown


def parse_selection(text: str, count: int) -> list[int]:
    """Turn '1,3-4' or 'a' into zero-based indexes. Raises ValueError if invalid."""
    text = text.strip().lower()
    if text in ("a", "all", "*"):
        return list(range(count))
    picked: list[int] = []
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        try:
            if "-" in part:
                start, end = (int(x) for x in part.split("-", 1))
                numbers = range(start, end + 1)
            else:
                numbers = [int(part)]
        except ValueError:
            raise ValueError(f"'{part}' is not a number or range") from None
        for n in numbers:
            if not 1 <= n <= count:
                raise ValueError(f"{n} is not between 1 and {count}")
            if n - 1 not in picked:
                picked.append(n - 1)
    if not picked:
        raise ValueError("nothing selected")
    return picked


def choose_orgs(orgs: list[Org], names: list[str] | None, run_all: bool,
                console: Console) -> list[Org]:
    """Pick tenants from --org / --all, or ask the user when running interactively."""
    if run_all:
        return orgs
    if names:
        by_name = {o.name.lower(): o for o in orgs}
        wanted = [n.strip().lower() for item in names for n in item.split(",") if n.strip()]
        unknown = [n for n in wanted if n not in by_name]
        if unknown:
            raise ConfigError(f"Unknown tenant(s): {', '.join(unknown)}. "
                              f"Known: {', '.join(o.name for o in orgs)}")
        return [by_name[n] for n in wanted]
    if not sys.stdin.isatty():
        raise ConfigError("No tenant selected. Use --org NAME or --all when not running interactively.")

    console.print("\n[bold]Which tenants should I check?[/]")
    for i, org in enumerate(orgs, 1):
        console.print(f"  [cyan]{i}[/]. {org.name}")
    while True:
        answer = Prompt.ask("Enter numbers (e.g. 1,3 or 2-4) or [cyan]a[/] for all")
        try:
            return [orgs[i] for i in parse_selection(answer, len(orgs))]
        except ValueError as exc:
            console.print(f"[red]{exc}[/]")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="morning_check",
        description="Daily health check for Elastic Security tenants (read-only).",
    )
    parser.add_argument("-c", "--config", default="config.yaml", help="path to the config file")
    parser.add_argument("-o", "--org", action="append",
                        help="tenant to check; repeat or comma-separate for several")
    parser.add_argument("--all", action="store_true", help="check every tenant in the config")
    parser.add_argument("--list", action="store_true", help="list the tenants and exit")
    parser.add_argument("--demo", action="store_true", help="run on built-in demo data")
    parser.add_argument("--no-report", action="store_true", help="do not write a Markdown report")
    args = parser.parse_args(argv)

    console = Console(highlight=False)
    now = datetime.now(timezone.utc)

    try:
        if args.demo:
            from .demo import demo_settings
            settings, demo_sources = demo_settings()
        else:
            settings, demo_sources = load_config(args.config), None

        if args.list:
            for org in settings.orgs:
                console.print(org.name)
            return 0

        orgs = choose_orgs(settings.orgs, args.org, args.all, console)
    except ConfigError as exc:
        console.print(f"[red]Config error:[/] {exc}")
        return 2

    results = []
    for org in orgs:
        with console.status(f"Checking {org.name}…"):
            if demo_sources is not None:
                source = demo_sources[org.name]
            else:
                try:
                    source = LiveSource(ElasticClient(org))
                except ConfigError as exc:
                    console.print(f"[red]{exc}[/]")
                    continue
            results.append(run_org(org, source, settings.alert_window_hours, now))

    if not results:
        return 2
    print_results(results, console)
    if not args.no_report:
        path = write_markdown(results, settings.report_dir, now)
        console.print(f"\nReport saved to [bold]{path}[/]")

    if any(r.errors for r in results):
        return 2
    return 1 if any(f.severity == HIGH for r in results for f in r.findings) else 0


if __name__ == "__main__":
    sys.exit(main())
