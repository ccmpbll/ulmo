import re

import yaml
from sqlmodel import Session, select

from app.database import engine
from app.models import Settings

DEFAULTS = {
    "playbooks_subdir": "playbooks",
    "extra_args": "",  # extra ansible-playbook CLI args, e.g. --tags foo
    "inventory_path": "inventory.yaml",  # relative to the workspace root; file or directory
    "requirements_path": "",  # relative to the workspace root; empty = auto-discover
    "run_timeout_minutes": "60",  # kill a run after this long; 0 = no timeout
    "notify_on": "",  # "" | "all" | "failure"
    "notify_pushover_token": "",
    "notify_pushover_user": "",
    "notify_ntfy_url": "",
    "public_url": "",  # how you reach ulmo, e.g. https://ulmo.example.com; used for links in notifications
    "command_history_keep": "20",  # saved copies of the command library kept for Restore
    "workspace_history_keep": "20",  # saved copies kept per Ansible file, for Restore
    "schedule_timezone": "",  # IANA zone schedule times are read in, e.g. America/New_York; "" = the container's zone (TZ)
}


def get_all() -> dict:
    with Session(engine) as session:
        rows = session.exec(select(Settings)).all()
        values = {row.key: row.value for row in rows}
    return {**DEFAULTS, **values}


def get(key: str) -> str:
    with Session(engine) as session:
        row = session.get(Settings, key)
        if row is not None:
            return row.value
    return DEFAULTS.get(key, "")


def set_many(values: dict) -> None:
    with Session(engine) as session:
        for key, value in values.items():
            row = session.get(Settings, key)
            if row is None:
                row = Settings(key=key, value=value or "")
            else:
                row.value = value or ""
            session.add(row)
        session.commit()


def export_yaml() -> str:
    """Dump known settings as YAML. Deliberately excludes SSH keys and user
    accounts — those are credentials, not config, and shouldn't end up in a
    casually-shared backup file."""
    data = {key: get(key) for key in DEFAULTS}
    data["schedules"] = _export_schedules()
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False)


NAME_RE = re.compile(r"^[A-Za-z0-9_.\-:]+$")
SCHEDULE_FIELDS = ("rel_path", "name", "cron", "enabled", "tags", "limit")


def _export_schedules() -> list[dict]:
    from app.models import Schedule

    with Session(engine) as session:
        rows = session.exec(select(Schedule).order_by(Schedule.id)).all()
    return [{f: getattr(r, f) for f in SCHEDULE_FIELDS} for r in rows]


def _checked_schedules(items) -> list[dict]:
    """The schedules from a backup, checked like the editor's own fields; ValueError on the first bad one.
    Tags and limit are checked for shape only: the playbook may not be there yet when restoring."""
    from app.services import scheduler

    if not isinstance(items, list):
        raise ValueError("schedules must be a list.")
    out = []
    for n, item in enumerate(items, 1):
        if not isinstance(item, dict) or not isinstance(item.get("rel_path"), str) or not item["rel_path"].strip():
            raise ValueError(f"Schedule {n}: needs a rel_path.")
        try:
            cron = scheduler.check_cron(str(item.get("cron", "")))
        except ValueError as exc:
            raise ValueError(f"Schedule {n}: {exc}") from None
        texts = {}
        for f in ("name", "tags", "limit"):
            v = "" if item.get(f) is None else str(item.get(f))
            if len(v) > 2000 or any(ord(c) < 32 for c in v):
                raise ValueError(f"Schedule {n}: {f} must be one short line.")
            texts[f] = v.strip()
        for f in ("tags", "limit"):  # names only, as the editor allows: no patterns (all:!web) or @file
            if any(not NAME_RE.match(x) for x in texts[f].split(",") if x):
                raise ValueError(f"Schedule {n}: {f} must be a comma-separated list of names.")
        out.append({"rel_path": item["rel_path"].strip(), "cron": cron, "enabled": item.get("enabled") is not False, **texts})
    return out


def import_yaml(text: str) -> tuple[dict, list[str]]:
    """Restore settings from a YAML backup. Returns (applied, ignored_keys).
    Only known setting keys are applied — anything else in the file is
    reported back as ignored rather than silently stored."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML: {exc}") from exc

    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("Expected a YAML mapping of setting names to values.")

    applied = {}
    ignored = []
    schedules = _checked_schedules(data["schedules"]) if "schedules" in data else None
    if "schedule_timezone" in data:
        from app.services import scheduler

        try:
            data["schedule_timezone"] = scheduler.check_zone(str(data["schedule_timezone"] or ""))
        except ValueError as exc:
            raise ValueError(f"schedule_timezone: {exc}") from None
    for key, value in data.items():
        if key == "schedules":
            continue
        if key not in DEFAULTS:
            ignored.append(str(key))
            continue
        applied[key] = "" if value is None else str(value)

    set_many(applied)
    if schedules is not None:  # a backup with a schedules list replaces them all; without one they are left alone
        from app.models import Schedule

        with Session(engine) as session:
            for row in session.exec(select(Schedule)).all():
                session.delete(row)
            for item in schedules:
                session.add(Schedule(**item))
            session.commit()
        applied = {**applied, "schedules": len(schedules)}
    return applied, ignored
