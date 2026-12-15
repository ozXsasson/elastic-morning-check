"""The morning checks.

Each check has two parts:
- a *source* method that fetches raw data (live from Elastic, or from demo data)
- a pure *evaluate* function that turns that data into findings

Keeping the evaluation pure makes it easy to test without an Elastic cluster.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

from .config import Org

HIGH = "high"
MEDIUM = "medium"
INFO = "info"


@dataclass
class Finding:
    org: str
    check: str
    severity: str
    subject: str
    detail: str


@dataclass
class OrgResult:
    org: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    alerts: list[dict[str, Any]] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------- helpers


def parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def short_host(name: str | None) -> str:
    """Normalize a host name: lower case, without the domain part."""
    return (name or "").strip().lower().split(".")[0]


def hours_ago(ts: datetime, now: datetime) -> float:
    return round((now - ts).total_seconds() / 3600, 1)


# ---------------------------------------------------------------- evaluation


def evaluate_data_sources(
    org: Org, pattern: str, rows: list[dict[str, Any]], now: datetime
) -> list[Finding]:
    """Flag datasets whose newest event is older than the org's threshold."""
    if not rows:
        return [
            Finding(org.name, "Data sources", HIGH, pattern,
                    "No events at all in the last 7 days")
        ]
    findings = []
    limit = timedelta(hours=org.stale_after_hours)
    for row in rows:
        last = parse_ts(row.get("last_seen"))
        dataset = row.get("data_stream.dataset") or pattern
        if last and now - last > limit:
            findings.append(
                Finding(org.name, "Data sources", HIGH, dataset,
                        f"Last event {hours_ago(last, now)}h ago "
                        f"(threshold {org.stale_after_hours:g}h)")
            )
    return findings


def evaluate_blind_hosts(
    org: Org, agents: list[dict[str, Any]], process_rows: list[dict[str, Any]]
) -> list[Finding]:
    """Hosts whose agent is online but that sent no process events."""
    seen = {short_host(r.get("host.name")) for r in process_rows if r.get("events")}
    findings = []
    for agent in agents:
        meta = agent.get("local_metadata", {})
        host = meta.get("host", {}).get("hostname") or agent.get("id", "?")
        if short_host(host) in seen:
            continue
        os_name = meta.get("os", {}).get("platform", "unknown OS")
        findings.append(
            Finding(org.name, "Blind hosts", HIGH, host,
                    f"Agent online ({os_name}), but no process events in "
                    f"{org.blind_after_hours:g}h. Check Elastic Defend on this host.")
        )
    return findings


def evaluate_policy_status(org: Org, rows: list[dict[str, Any]]) -> list[Finding]:
    """Latest Elastic Defend policy response per host that is not 'success'.

    Rows must be sorted newest first.
    """
    latest: dict[str, dict[str, Any]] = {}
    for row in rows:
        host = short_host(row.get("host.name"))
        if host and host not in latest:
            latest[host] = row
    findings = []
    for row in latest.values():
        status = (row.get("Endpoint.policy.applied.status") or "").lower()
        if status and status != "success":
            findings.append(
                Finding(org.name, "Defend policy", MEDIUM if status == "warning" else HIGH,
                        row.get("host.name", "?"),
                        f"Endpoint policy status is '{status}'")
            )
    return findings


# ---------------------------------------------------------------- sources


class Source(Protocol):
    def data_source_rows(self, pattern: str) -> list[dict[str, Any]]: ...
    def endpoint_agents(self) -> list[dict[str, Any]]: ...
    def process_rows(self, hours: float) -> list[dict[str, Any]]: ...
    def policy_rows(self) -> list[dict[str, Any]]: ...
    def alert_rows(self, hours: float) -> list[dict[str, Any]]: ...


class LiveSource:
    """Fetches data from a real Elastic deployment."""

    def __init__(self, client):
        self.c = client

    def data_source_rows(self, pattern: str) -> list[dict[str, Any]]:
        return self.c.esql(
            f"FROM {pattern} | WHERE @timestamp > NOW() - 7 days "
            "| STATS last_seen = MAX(@timestamp), events = COUNT(*) BY data_stream.dataset "
            "| SORT last_seen ASC | LIMIT 500"
        )

    def endpoint_agents(self) -> list[dict[str, Any]]:
        policy_ids = self.c.endpoint_policy_ids()
        return [a for a in self.c.online_agents() if a.get("policy_id") in policy_ids]

    def process_rows(self, hours: float) -> list[dict[str, Any]]:
        return self.c.esql(
            f"FROM logs-endpoint.events.process-* "
            f"| WHERE @timestamp > NOW() - {int(hours)} hours "
            "| STATS events = COUNT(*) BY host.name | LIMIT 10000"
        )

    def policy_rows(self) -> list[dict[str, Any]]:
        return self.c.esql(
            "FROM metrics-endpoint.policy-* | WHERE @timestamp > NOW() - 24 hours "
            "| SORT @timestamp DESC "
            "| KEEP @timestamp, host.name, Endpoint.policy.applied.status | LIMIT 10000"
        )

    def alert_rows(self, hours: float) -> list[dict[str, Any]]:
        return self.c.esql(
            f"FROM .alerts-security.alerts-default "
            f"| WHERE @timestamp > NOW() - {int(hours)} hours "
            'AND kibana.alert.workflow_status == "open" '
            "| STATS alerts = COUNT(*) BY kibana.alert.rule.name, kibana.alert.severity "
            "| SORT alerts DESC | LIMIT 15"
        )


# ---------------------------------------------------------------- runner


def run_org(org: Org, source: Source, alert_window_hours: float,
            now: datetime | None = None) -> OrgResult:
    """Run every check for one org. A failing check is reported, not fatal."""
    now = now or datetime.now(timezone.utc)
    result = OrgResult(org.name)

    def attempt(name: str, fn):
        try:
            return fn()
        except Exception as exc:  # report the failure and keep going
            result.errors.append(f"{name}: {exc}")
            return None

    for pattern in org.data_sources:
        rows = attempt(f"Data sources ({pattern})", lambda p=pattern: source.data_source_rows(p))
        if rows is not None:
            result.findings += evaluate_data_sources(org, pattern, rows, now)
            result.stats["datasets"] = result.stats.get("datasets", 0) + len(rows)

    agents = attempt("Fleet agents", source.endpoint_agents)
    procs = attempt("Process events", lambda: source.process_rows(org.blind_after_hours))
    if agents is not None and procs is not None:
        result.findings += evaluate_blind_hosts(org, agents, procs)
        result.stats["endpoints_online"] = len(agents)

    policy = attempt("Defend policy", source.policy_rows)
    if policy is not None:
        result.findings += evaluate_policy_status(org, policy)

    alerts = attempt("Open alerts", lambda: source.alert_rows(alert_window_hours))
    if alerts is not None:
        result.alerts = alerts
        result.stats["open_alerts"] = sum(int(a.get("alerts") or 0) for a in alerts)

    return result
