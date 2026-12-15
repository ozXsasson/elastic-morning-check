# Elastic Morning Check

A read-only Python tool that runs a daily health check on Elastic Security tenants — the kind of "morning check" a SOC / MDR analyst does before the shift really starts.

It answers four questions per tenant:

| Check | What it catches |
| --- | --- |
| **Data sources** | A dataset (firewall, identity, endpoint…) that stopped sending events |
| **Blind hosts** | An endpoint whose Fleet agent is *online*, but which sent **no process events** – it looks protected but the SOC can't see it |
| **Defend policy** | Hosts where the Elastic Defend policy failed or applied with warnings |
| **Open alerts** | The noisiest open detection rules in the last 24 hours |

Built for multi-tenant work (MSSP / MDR): pick the tenants you want at run time, from a menu or with a flag.

![Morning check output in demo mode](docs/demo-output.svg)

## Try it in 10 seconds (no Elastic needed)

```bash
pip install -r requirements.txt
python -m morning_check --demo
```

Demo mode uses two fictional tenants with planted problems: a stale firewall feed, a blind Mac and a failed Defend policy.

## Choosing tenants

![Interactive tenant menu](docs/tenant-menu.svg)

```bash
python -m morning_check                         # interactive menu: pick 1,3 or 2-4 or "a" for all
python -m morning_check --org tenant-a          # one tenant
python -m morning_check --org tenant-a,tenant-b # several
python -m morning_check --all                   # every tenant (for cron / scheduled runs)
python -m morning_check --list                  # show the tenants in the config
```

## Setup for real tenants

1. Copy `config.example.yaml` to `config.yaml` and list your tenants.
2. For each tenant, create a **read-only** API key and put it in the environment variable named by `api_key_env`:
   ```bash
   cp .env.example .env    # fill in the keys
   set -a; source .env; set +a
   ```
3. Run `python -m morning_check`.

`config.yaml`, `.env` and `reports/` are git-ignored, so tenant names and keys never reach the repository.

### Required privileges

The key needs read access only:

- Elasticsearch: `read` on `logs-*`, `metrics-endpoint.policy-*` and `.alerts-security.alerts-*`
- Kibana: read access to Fleet (agents and agent policies)

The tool sends only ES|QL queries and Fleet `GET` requests. It never changes anything.

## Output

- A colour summary in the terminal
- A Markdown report in `reports/morning-check-<date>.md`, ready to paste into a ticket or chat
- Exit code: `0` all clear · `1` high-severity findings · `2` a check or config failed — handy for scheduling and alerting

## How it works

![How elastic-morning-check works](docs/how-it-works.svg)

```
morning_check/
├── __main__.py   CLI, tenant selection
├── config.py     YAML config, API keys from environment variables
├── elastic.py    read-only ES|QL and Fleet API client
├── checks.py     data collection + pure evaluation functions
├── report.py     terminal and Markdown output
└── demo.py       fake data for demo mode
```

Each check is split into a *source* (fetch the data) and a pure *evaluate* function (decide what is wrong). That keeps the logic testable without a cluster:

```bash
pip install pytest
pytest -q
```

A check that fails (for example, a tenant without Kibana access) is reported and the run continues with the other checks and tenants.

## Ideas for next steps

- Send the summary to Slack / Teams / WhatsApp
- Compare with yesterday's report and show only what changed
- Detect hosts that stopped sending *network* or *file* events, not just process events

## License

MIT
