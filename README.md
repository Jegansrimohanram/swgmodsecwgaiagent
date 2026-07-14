# Security Workflow Agent

A self-hosted, read-only LangGraph/Python workflow that SSHes to the MongoDB host, correlates Aosta WAF, OpenResty access, and OpenResty error records, and writes a DOCX report locally.

## Setup

```bash
cd /root/security_workflow_agent
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
cp .env.example .env
```

Set `SSH_PASSWORD` (or preferably replace password authentication with an SSH key) in `.env`. The agent stays on the local host; only the read-only `mongosh` query runs remotely. Do not commit credentials or put passwords in source code.

## Run

```bash
security-agent --hours 24
```

For cron, install dependencies into `.venv` and use the included launcher:

```bash
chmod +x run_cron.sh
crontab cron.example
```

The launcher uses an absolute project path, loads `.env`, creates a lock so runs cannot overlap, writes execution logs to `logs/cron.log`, and returns exit status 75 when another run is active. Timestamped DOCX reports are written to the configured local `OUTPUT_DIR` (default `/root`).

The workflow executes three deterministic graph nodes: collect from MongoDB, analyze ModSecurity entries, and write the report. It does not modify MongoDB, block IPs, or call an LLM. An LLM can be added later as a separate report-explanation node after the deterministic findings are generated.

## Safety

The agent uses bounded queries, a five-second MongoDB server-selection timeout, and `secondaryPreferred` reads. Review and approval should be required before adding remediation actions such as firewall changes, WAF rule changes, or source blocking.
