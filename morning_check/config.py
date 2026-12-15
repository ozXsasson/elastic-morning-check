"""Load the tenants (organizations) to check from a YAML file."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


class ConfigError(Exception):
    """Raised when the configuration file is missing or invalid."""


@dataclass
class Org:
    """One tenant: an Elasticsearch / Kibana deployment to check."""

    name: str
    elasticsearch_url: str
    kibana_url: str | None
    api_key_env: str
    data_sources: list[str] = field(default_factory=lambda: ["logs-*"])
    stale_after_hours: float = 6
    blind_after_hours: float = 24
    verify_tls: bool = True

    @property
    def api_key(self) -> str:
        key = os.environ.get(self.api_key_env)
        if not key:
            raise ConfigError(
                f"[{self.name}] environment variable {self.api_key_env} is not set"
            )
        return key


@dataclass
class Settings:
    orgs: list[Org]
    alert_window_hours: float = 24
    report_dir: str = "reports"


def load_config(path: str | Path) -> Settings:
    path = Path(path)
    if not path.exists():
        raise ConfigError(
            f"Config file {path} not found. Copy config.example.yaml to config.yaml and edit it."
        )
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    defaults = raw.get("defaults", {}) or {}
    orgs_raw = raw.get("orgs") or []
    if not orgs_raw:
        raise ConfigError("The config file has no 'orgs' entries.")

    orgs: list[Org] = []
    seen: set[str] = set()
    for item in orgs_raw:
        merged = {**defaults, **item}
        for required in ("name", "elasticsearch_url", "api_key_env"):
            if not merged.get(required):
                raise ConfigError(f"An org entry is missing '{required}': {item}")
        if merged["name"] in seen:
            raise ConfigError(f"Duplicate org name: {merged['name']}")
        seen.add(merged["name"])
        orgs.append(
            Org(
                name=merged["name"],
                elasticsearch_url=merged["elasticsearch_url"].rstrip("/"),
                kibana_url=(merged.get("kibana_url") or "").rstrip("/") or None,
                api_key_env=merged["api_key_env"],
                data_sources=merged.get("data_sources") or ["logs-*"],
                stale_after_hours=float(merged.get("stale_after_hours", 6)),
                blind_after_hours=float(merged.get("blind_after_hours", 24)),
                verify_tls=bool(merged.get("verify_tls", True)),
            )
        )

    return Settings(
        orgs=orgs,
        alert_window_hours=float(raw.get("alert_window_hours", 24)),
        report_dir=raw.get("report_dir", "reports"),
    )
