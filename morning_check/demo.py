"""Demo mode: realistic fake data, so the tool runs without an Elastic cluster."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import Org, Settings

DEMO_FILE = Path(__file__).resolve().parent.parent / "demo" / "sample_data.json"


def _iso(hours_ago: float, now: datetime) -> str:
    return (now - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


class DemoSource:
    def __init__(self, data: dict[str, Any], now: datetime):
        self.d = data
        self.now = now

    def data_source_rows(self, pattern: str) -> list[dict[str, Any]]:
        rows = self.d.get("data_sources", {}).get(pattern, [])
        return [
            {"data_stream.dataset": r["dataset"], "events": r["events"],
             "last_seen": _iso(r["hours_ago"], self.now)}
            for r in rows
        ]

    def endpoint_agents(self) -> list[dict[str, Any]]:
        return [
            {"id": a["host"], "policy_id": "demo-policy",
             "local_metadata": {"host": {"hostname": a["host"]}, "os": {"platform": a["os"]}}}
            for a in self.d.get("agents", [])
        ]

    def process_rows(self, hours: float) -> list[dict[str, Any]]:
        return [{"host.name": h, "events": n} for h, n in self.d.get("process_events", {}).items()]

    def policy_rows(self) -> list[dict[str, Any]]:
        return [{"host.name": h, "Endpoint.policy.applied.status": s}
                for h, s in self.d.get("policy_status", {}).items()]

    def alert_rows(self, hours: float) -> list[dict[str, Any]]:
        return [{"kibana.alert.rule.name": a["rule"], "kibana.alert.severity": a["severity"],
                 "alerts": a["count"]} for a in sorted(self.d.get("alerts", []), key=lambda x: -x["count"])]


def demo_settings() -> tuple[Settings, dict[str, DemoSource]]:
    raw = json.loads(DEMO_FILE.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc)
    orgs, sources = [], {}
    for name, data in raw.items():
        org = Org(name=name, elasticsearch_url="https://demo.invalid", kibana_url=None,
                  api_key_env="DEMO", data_sources=list(data.get("data_sources", {})))
        orgs.append(org)
        sources[name] = DemoSource(data, now)
    return Settings(orgs=orgs), sources
