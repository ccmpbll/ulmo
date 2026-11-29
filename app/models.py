from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    password_hash: str
    created_at: datetime = Field(default_factory=utcnow)


class Settings(SQLModel, table=True):
    key: str = Field(primary_key=True)
    value: str = ""


class RunHistory(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    playbook: str
    status: str = "running"  # running | success | failed | timeout | cancelled
    triggered_by: str = "manual"  # manual | schedule | username
    return_code: Optional[int] = None
    tags: Optional[str] = None  # comma-separated --tags used for this run, if any
    limit: Optional[str] = None  # comma-separated --limit hosts, if any
    extra_vars: Optional[str] = None  # the --extra-vars text typed for this run, if any
    used_password: bool = False  # an SSH password was supplied for this run (the password itself is never stored)
    playbook_rev: Optional[str] = None  # digest of the playbook file as it was when the run started
    workspace_rev: Optional[str] = None  # digest of every file in the workspace at that moment
    schedule_id: Optional[int] = None  # the Schedule that started this run, if one did
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: Optional[datetime] = None


class Agent(SQLModel, table=True):
    """A non-human caller of the /api/v1 API (n8n, a script, an AI agent).
    Only the sha256 of the bearer token is stored; the token itself is shown
    once, when the agent is created."""

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True)
    token_hash: str = Field(unique=True, index=True)
    enabled: bool = True
    role_id: Optional[int] = Field(default=None, index=True)  # None = may read, may not run anything
    expires_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utcnow)
    last_used_at: Optional[datetime] = None
    max_per_hour: Optional[int] = None  # runs, commands and approval requests per hour; None = the default, 0 = no limit


class Role(SQLModel, table=True):
    """A named set of grants that agents can be assigned to."""

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True)


class Grant(SQLModel, table=True):
    """Lets a role run one playbook against a fixed set of hosts. An agent's
    --limit must be a subset of `hosts`; there is no wildcard or group syntax,
    so a request can never widen what the grant names."""

    id: Optional[int] = Field(default=None, primary_key=True)
    role_id: int = Field(index=True)
    playbook: str  # rel_path, as listed by workspace.list_playbooks()
    hosts: str  # comma-separated inventory host names
    requires_approval: bool = False  # a run waits for an admin's approval before it starts


class AgentAudit(SQLModel, table=True):
    """One row per /api/v1 request, allowed or denied."""

    id: Optional[int] = Field(default=None, primary_key=True)
    at: datetime = Field(default_factory=utcnow, index=True)
    agent_name: Optional[str] = None  # None when the token did not identify an agent
    method: str = ""
    path: str = ""
    status_code: int = 0  # HTTP status returned; 401 = rejected before reaching a handler
    detail: str = ""  # why a 401/403/503 happened, or what a run request started


class HostPassword(SQLModel, table=True):
    """The password for a command host that signs in with a password. Kept here, never in
    commands.yml, so it is not in that file's download or its saved copies."""

    host: str = Field(primary_key=True)
    password: str


class RoleCommand(SQLModel, table=True):
    """A command (by name, from the command library) a role may use. Which
    hosts it can run on comes from the hosts that offer it, not from here."""

    id: Optional[int] = Field(default=None, primary_key=True)
    role_id: int = Field(index=True)
    command: str
    requires_approval: bool = False  # a call waits for an admin's approval before it runs


class CommandRun(SQLModel, table=True):
    """One execution of a library command over SSH."""

    id: Optional[int] = Field(default=None, primary_key=True)
    command: str  # name in the command library
    host: str
    params: str = "{}"  # JSON of the validated values
    line: str = ""  # the argument list that ran, shell-quoted, for display
    status: str = "running"  # running | success | failed | timeout | error
    return_code: Optional[int] = None
    output: str = ""  # combined stdout/stderr, capped
    triggered_by: str = ""  # agent:<name>
    agent_id: Optional[int] = Field(default=None, index=True)
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: Optional[datetime] = None


class AgentRun(SQLModel, table=True):
    """Which agent started which run. Cancel ownership is decided here, not by
    parsing RunHistory.triggered_by (a username can look like "agent:x")."""

    run_id: int = Field(primary_key=True)
    agent_id: int = Field(index=True)


class AgentRequest(SQLModel, table=True):
    """One row per request an agent was let through to make (for its hourly limit). Kept for an
    hour, not for a number of rows, so a busy agent cannot push another's rows out."""

    id: Optional[int] = Field(default=None, primary_key=True)
    agent_id: int = Field(index=True)
    at: datetime = Field(default_factory=utcnow, index=True)


class Approval(SQLModel, table=True):
    """An agent's request to run something that needs an admin's say-so. Nothing runs
    until an admin approves it on the Approvals page; the agent can only look."""

    id: Optional[int] = Field(default=None, primary_key=True)
    agent_id: int = Field(index=True)
    agent_name: str = ""
    kind: str  # command | playbook
    target: str  # command name or playbook rel_path
    host: str  # the host for a command; comma-separated --limit hosts for a playbook
    params: str = "{}"  # JSON of the validated command values
    line: str = ""  # what would run, as shown to the admin; checked again when approved
    status: str = "pending"  # pending | approved | denied | expired | failed
    agent_note: str = ""  # what the agent said about the request (untrusted text, shown escaped)
    note: str = ""  # why an approved request could not start
    run_id: Optional[int] = None  # the CommandRun or RunHistory id, once approved and started
    created_at: datetime = Field(default_factory=utcnow, index=True)
    expires_at: datetime = Field(default_factory=utcnow)
    decided_at: Optional[datetime] = None
    decided_by: str = ""

    @property
    def badge(self) -> str:
        return {"approved": "success", "failed": "failed"}.get(self.status, "cancelled")


class AdminToken(SQLModel, table=True):
    """A credential for the proposals API: it can read commands.yml and roles and propose
    changes, nothing else. It is not an agent and cannot run anything or approve anything.
    Only the sha256 of the token is stored."""

    id: Optional[int] = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True)
    token_hash: str = Field(unique=True, index=True)
    enabled: bool = True
    expires_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=utcnow)
    last_used_at: Optional[datetime] = None


class Proposal(SQLModel, table=True):
    """A change to commands or roles that a proposer token asked for. Nothing is applied until
    an admin approves it on its page, after seeing the diff."""

    id: Optional[int] = Field(default=None, primary_key=True)
    token_id: int = Field(index=True)
    token_name: str = ""
    ops: str = "[]"  # JSON list of operations, as sent
    note: str = ""  # the proposer's own words (untrusted text, shown escaped)
    status: str = "pending"  # pending | applied | denied | expired | failed
    result: str = ""  # why an approved proposal could not be applied
    created_at: datetime = Field(default_factory=utcnow, index=True)
    expires_at: datetime = Field(default_factory=utcnow)
    decided_at: Optional[datetime] = None
    decided_by: str = ""

    @property
    def badge(self) -> str:
        return {"applied": "success", "failed": "failed"}.get(self.status, "cancelled")


class AdminAudit(SQLModel, table=True):
    """Changes made on the Agents page (agents, roles, grants, kill switch).
    Kept apart from AgentAudit so an API flood, which prunes that table, can
    never push the record of who widened access out."""

    id: Optional[int] = Field(default=None, primary_key=True)
    at: datetime = Field(default_factory=utcnow)
    admin: str = ""
    action: str = ""
    detail: str = ""


class PlaybookSchedule(SQLModel, table=True):
    """The old one-schedule-per-playbook table. Only read once, by database._move_old_schedules();
    the Schedule table replaced it."""

    rel_path: str = Field(primary_key=True)
    cron: str = ""  # empty = disabled


class Schedule(SQLModel, table=True):
    """A timed run of one playbook. A playbook can have several, each with its own tags and limit."""

    id: Optional[int] = Field(default=None, primary_key=True)
    rel_path: str = Field(index=True)
    name: str = ""
    cron: str
    enabled: bool = True
    tags: str = ""  # comma-separated --tags; empty = the whole playbook
    limit: str = ""  # comma-separated --limit hosts/groups; empty = all of the playbook's hosts
    created_at: datetime = Field(default_factory=utcnow)


class SyncHistory(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    status: str = "running"  # running | success | failed
    triggered_by: str = "manual"  # manual | schedule
    message: str = ""
    started_at: datetime = Field(default_factory=utcnow)
    finished_at: Optional[datetime] = None
