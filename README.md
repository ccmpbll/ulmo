<img src="app/static/logo.png" alt="ulmo logo" width="265">

# ulmo

![Build Status](https://img.shields.io/github/actions/workflow/status/ccmpbll/ulmo/docker.yml) ![Tests](https://img.shields.io/github/actions/workflow/status/ccmpbll/ulmo/tests.yml) ![Docker Image Size](https://img.shields.io/docker/image-size/ccmpbll/ulmo/latest) ![Docker Pulls](https://img.shields.io/docker/pulls/ccmpbll/ulmo.svg) ![License](https://img.shields.io/badge/License-MIT-blue.svg)

A self-hosted web UI to edit, run and schedule Ansible playbooks, plus an API that lets scripts and AI
agents run allowlisted playbooks and SSH commands, with your approval where you want it.

## Features

- **Playbooks:** run with tags and a host limit (only the hosts the playbook targets), extra vars or an
  SSH password for one run. Live log with per-task progress, Play Recap, cancel, run timeout.
- **Schedules:** several per playbook, each with its own tags and limit. Hourly, daily, weekly or cron,
  in the time zone you choose. Pause without deleting.
- **Files:** edit playbooks, inventory and `ansible.cfg` in the browser, upload a zip, or import a Git
  repo once. Every save keeps a copy you can compare and restore. Read-only while a playbook runs.
- **Commands:** an allowlist of fixed SSH commands with typed parameters, per host.
- **Agent API:** per-agent tokens and roles, optional approval before anything runs, hourly limits, a
  kill switch and a full audit log.
- **Change proposals:** scripts can propose edits to commands, roles and files; you approve each diff.
- **Overview:** what needs you, what is running, and searchable history.
- Notifications via Pushover or [ntfy](https://ntfy.sh). Settings and schedules backup as YAML. No
  outside network needed.

## Running

```bash
curl -O https://raw.githubusercontent.com/ccmpbll/ulmo/main/docker-compose.yml
docker compose up -d
```

Open http://localhost:8000, create the first user, then upload your playbooks, inventory and
`ansible.cfg` under **Ansible → Files** (or **Settings → Ansible → Import from Git**).

```
.
├── ansible.cfg          # required
├── inventory.yaml
├── requirements.yaml    # collections, installed when it changes
└── playbooks/
```

**SSH keys:** paste them under **Settings → SSH keys**. They appear at `/home/ansible/.ssh/<name>` and
`/root/.ssh/<name>` (with `<name>.pub`), so name each key as your inventory's
`ansible_ssh_private_key_file` does. Keys must be unencrypted.

## Environment variables

| Variable | Default | |
|---|---|---|
| `TZ` | `UTC` | Time zone for schedules (e.g. `America/New_York`); Settings can override it |
| `ULMO_DATA_DIR` | `/data` | Where everything is kept |
| `ULMO_SECRET_KEY` | generated | Pin the session-signing key |
| `ULMO_SECURE_COOKIES` | off | `true` when served over HTTPS |
| `ULMO_DISABLE_AUTH` | off | `true` skips login; only behind your own access control. File edits, imports, restores and approvals are then refused |
| `ULMO_SSH_LINK_HOMES` | `/home/ansible,/root` | Where SSH keys are linked |

## Agent API

Create agents under **Agents**; send the token as `Authorization: Bearer <token>`. An agent can run
nothing until you give it a **role** with grants (a playbook plus the exact hosts it may target) or
commands. Agents can read playbooks but never change a file.

```
GET  /api/v1/playbooks | /hosts | /catalog | /runs | /runs/{id}
GET  /api/v1/playbooks/content?path=
POST /api/v1/runs              {"playbook": "playbooks/x.yml", "limit": ["web1"]}
POST /api/v1/runs/{id}/cancel
POST /api/v1/commands[?wait=20]  {"command": "logs", "host": "gandalf", "params": {"n": 100}}
GET  /api/v1/commands/{id}
GET  /api/v1/approvals/{id}
```

- **Approvals:** mark a grant or command "needs approval" and calls answer `202` until you approve on
  the **Approvals** page (requests expire after 15 minutes).
- **Limits:** 60 calls an hour per agent by default, at most 5 agent runs and 5 commands at once, one run
  per playbook and host. **Agent runs** on the Agents page switches them all off.

**Commands** live in `commands.yml` (edit them on the **Commands** page). Each value is checked and passed
as one argument, never through a shell:

```yaml
commands:
  logs:
    argv: [docker, logs, "--tail={n}", "{container}"]
    params:
      n: {type: int, min: 1, max: 500}
      container: {type: regex, pattern: "[a-z0-9_-]+"}
hosts:
  gandalf:
    address: 10.42.11.10
    user: root
    ssh_key: unraid-key
    commands: [logs]
```

### Change proposals

A **change token** (Agents → Change tokens) can read `commands.yml`, the roles and the workspace files,
and propose changes. Nothing changes until you approve the diff on the **Approvals** page.

```
GET  /api/v1/admin/commands.yml | /roles | /files | /files/content?path=
POST /api/v1/admin/proposals[?dry_run=true]  {"note": "why", "ops": [...]}
GET  /api/v1/admin/proposals[/{id}]
```

Operations: `save_command`, `delete_command`, `host_offer`, `role_allow`, `role_set_approval`,
`save_file` (with the `base` version you read, so a stale edit is refused). Up to 20 per proposal,
applied all or nothing.

## Data

Everything lives in `./data` (database, Ansible files and saved copies, SSH keys, command library, logs).
Back up that folder; the settings backup does not include keys, users, agents or the command library.

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
ULMO_DATA_DIR=./data uvicorn app.main:app --reload
./tests/run_all.sh   # standalone self-checks, Python 3.10+
```
