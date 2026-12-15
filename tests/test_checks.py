from datetime import datetime, timezone

import pytest

from morning_check.__main__ import choose_orgs, main, parse_selection
from morning_check.checks import (
    HIGH, MEDIUM, evaluate_blind_hosts, evaluate_data_sources, evaluate_policy_status, short_host,
)
from morning_check.config import ConfigError, Org

NOW = datetime(2026, 12, 15, 8, 0, tzinfo=timezone.utc)
ORG = Org(name="t1", elasticsearch_url="https://x", kibana_url=None, api_key_env="X",
          stale_after_hours=6, blind_after_hours=24)


def test_stale_dataset_is_flagged():
    rows = [
        {"data_stream.dataset": "fresh", "last_seen": "2026-12-15T07:30:00.000Z"},
        {"data_stream.dataset": "old", "last_seen": "2026-12-14T20:00:00.000Z"},
    ]
    findings = evaluate_data_sources(ORG, "logs-*", rows, NOW)
    assert [f.subject for f in findings] == ["old"]
    assert findings[0].severity == HIGH


def test_pattern_without_data_is_flagged():
    findings = evaluate_data_sources(ORG, "logs-firewall-*", [], NOW)
    assert findings and findings[0].subject == "logs-firewall-*"


def test_blind_host_matches_names_case_and_domain_insensitively():
    agents = [
        {"local_metadata": {"host": {"hostname": "SRV-01.corp.local"}, "os": {"platform": "windows"}}},
        {"local_metadata": {"host": {"hostname": "mac-02"}, "os": {"platform": "darwin"}}},
    ]
    procs = [{"host.name": "srv-01", "events": 10}]
    findings = evaluate_blind_hosts(ORG, agents, procs)
    assert [f.subject for f in findings] == ["mac-02"]


def test_policy_uses_latest_status_per_host():
    rows = [  # newest first
        {"host.name": "a", "Endpoint.policy.applied.status": "success"},
        {"host.name": "a", "Endpoint.policy.applied.status": "failure"},
        {"host.name": "b", "Endpoint.policy.applied.status": "warning"},
    ]
    findings = evaluate_policy_status(ORG, rows)
    assert [(f.subject, f.severity) for f in findings] == [("b", MEDIUM)]


def test_short_host():
    assert short_host("GLX-SQL01.globex.local") == "glx-sql01"


@pytest.mark.parametrize("text,expected", [
    ("1", [0]), ("1,3", [0, 2]), ("2-4", [1, 2, 3]), ("a", [0, 1, 2, 3]), (" 3, 1 ", [2, 0]),
])
def test_parse_selection(text, expected):
    assert parse_selection(text, 4) == expected


@pytest.mark.parametrize("text", ["0", "5", "x", ""])
def test_parse_selection_rejects_bad_input(text):
    with pytest.raises(ValueError):
        parse_selection(text, 4)


def test_choose_orgs_by_name():
    orgs = [ORG, Org(name="Tenant-B", elasticsearch_url="https://y", kibana_url=None, api_key_env="Y")]
    assert choose_orgs(orgs, ["tenant-b"], False, console=None) == [orgs[1]]
    with pytest.raises(ConfigError):
        choose_orgs(orgs, ["nope"], False, console=None)


def test_demo_run_finds_the_planted_issues(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    # acme-corp has a stale firewall dataset, a blind Mac and a failed policy -> exit code 1
    assert main(["--demo", "--org", "acme-corp"]) == 1
    assert list((tmp_path / "reports").glob("morning-check-*.md"))


def test_esql_response_is_turned_into_rows(monkeypatch):
    from morning_check.elastic import ElasticClient

    class FakeResp:
        status_code = 200
        def json(self):
            return {"columns": [{"name": "host.name"}, {"name": "events"}],
                    "values": [["srv-01", 5], ["srv-02", 0]]}

    monkeypatch.setenv("X", "key")
    client = ElasticClient(ORG)
    monkeypatch.setattr(client.session, "post", lambda *a, **k: FakeResp())
    assert client.esql("FROM x") == [{"host.name": "srv-01", "events": 5},
                                     {"host.name": "srv-02", "events": 0}]
