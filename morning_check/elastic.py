"""Read-only access to Elasticsearch (ES|QL) and Kibana (Fleet API).

Every call here only reads data. Use an API key with read privileges.
"""

from __future__ import annotations

from typing import Any

import requests

from .config import Org


class ElasticError(Exception):
    """Raised when Elasticsearch or Kibana returns an error."""


class ElasticClient:
    def __init__(self, org: Org, timeout: float = 60):
        self.org = org
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"ApiKey {org.api_key}",
                "Content-Type": "application/json",
            }
        )
        self.session.verify = org.verify_tls

    # ---------- Elasticsearch ----------

    def esql(self, query: str) -> list[dict[str, Any]]:
        """Run an ES|QL query and return rows as dictionaries."""
        resp = self.session.post(
            f"{self.org.elasticsearch_url}/_query",
            json={"query": query},
            timeout=self.timeout,
        )
        if resp.status_code >= 400:
            raise ElasticError(f"ES|QL {resp.status_code}: {resp.text[:300]}")
        data = resp.json()
        columns = [c["name"] for c in data.get("columns", [])]
        return [dict(zip(columns, row)) for row in data.get("values", [])]

    # ---------- Kibana / Fleet ----------

    def _kibana_get(self, path: str, params: dict[str, Any] | None = None) -> dict:
        if not self.org.kibana_url:
            raise ElasticError("kibana_url is not set for this org")
        resp = self.session.get(
            f"{self.org.kibana_url}{path}", params=params, timeout=self.timeout
        )
        if resp.status_code >= 400:
            raise ElasticError(f"Kibana {resp.status_code}: {resp.text[:300]}")
        return resp.json()

    def online_agents(self) -> list[dict[str, Any]]:
        """All Fleet agents that are currently online."""
        agents: list[dict[str, Any]] = []
        page = 1
        while True:
            data = self._kibana_get(
                "/api/fleet/agents",
                {"perPage": 1000, "page": page, "kuery": "status:online"},
            )
            items = data.get("items") or data.get("list") or []
            agents.extend(items)
            if len(items) < 1000:
                return agents
            page += 1

    def endpoint_policy_ids(self) -> set[str]:
        """IDs of agent policies that include the Elastic Defend integration."""
        data = self._kibana_get(
            "/api/fleet/package_policies",
            {
                "perPage": 1000,
                "kuery": "ingest-package-policies.package.name:endpoint",
            },
        )
        ids: set[str] = set()
        for item in data.get("items", []):
            if item.get("policy_id"):
                ids.add(item["policy_id"])
            ids.update(item.get("policy_ids") or [])
        return ids
