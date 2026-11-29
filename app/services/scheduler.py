import logging
import os
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from sqlmodel import Session, select

from app.services import retention, settings_store, workspace

logger = logging.getLogger("ulmo.scheduler")

scheduler = BackgroundScheduler()
SCHEDULE_JOB_PREFIX = "schedule:"
RETENTION_JOB_ID = "retention"


def zone_names() -> list[str]:
    """Every IANA zone name this system knows (needs tzdata), sorted."""
    return sorted(z for z in available_timezones() if "/" in z or z == "UTC")


def check_zone(name: str) -> str:
    """The zone name if it is one this system knows, "" for the container default; ValueError otherwise."""
    name = (name or "").strip()
    if not name:
        return ""
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError(f"Unknown time zone: {name}") from None
    return name


def container_zone() -> str:
    """The container's own zone, as the Settings page names the default: TZ, else its abbreviation."""
    return os.environ.get("TZ", "").strip() or datetime.now().astimezone().tzname() or "UTC"


def zone():
    """The zone schedule times are read in: the setting, or None for the container's own zone (TZ)."""
    name = settings_store.get("schedule_timezone").strip()
    if name:
        try:
            return ZoneInfo(name)
        except (ZoneInfoNotFoundError, ValueError):
            logger.warning("Unknown schedule time zone %r, using the container's zone", name)
    return None


def zone_label() -> str:
    """A short name for the zone in use, for the UI (e.g. EST, UTC)."""
    tz = zone()
    return (datetime.now(tz) if tz else datetime.now().astimezone()).tzname() or "local"


CRON_DAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]


def _cron_days(field: str) -> str:
    """Standard cron day-of-week (0 or 7 = Sunday) as day names. APScheduler 3's from_crontab reads the
    numbers as 0 = Monday, so "0 3 * * 0" would run on Mondays; names mean the same to both. Ranges and
    steps are written out as lists, since a range that starts on Sunday (0-6) is backwards in its numbering."""
    if field == "*":
        return field
    out: list[str] = []
    for item in field.lower().split(","):
        base, _, step = item.partition("/")
        if step and not step.isdigit():
            raise ValueError(f"bad day-of-week step: {item}")
        if base == "*":
            lo, hi = 0, 6
        elif "-" in base:
            a, _, b = base.partition("-")
            lo, hi = _day_number(a), _day_number(b)
            hi = 7 if hi == 0 and lo > 0 else hi  # 5-0: Friday to Sunday
        else:
            lo = hi = _day_number(base)
            if step:
                hi = 6
        if lo > hi:
            raise ValueError(f"bad day-of-week range: {item}")
        for d in range(lo, hi + 1, int(step) if step else 1):
            name = CRON_DAYS[d % 7]
            if name not in out:
                out.append(name)
    return ",".join(out)


def _day_number(token: str) -> int:
    if token.isdigit() and int(token) <= 7:
        return int(token)
    if token[:3] in CRON_DAYS:
        return CRON_DAYS.index(token[:3])
    raise ValueError(f"bad day of week: {token}")


def trigger(cron: str, tz=None) -> CronTrigger:
    """A CronTrigger for a standard 5-field cron expression; ValueError if it is not one."""
    parts = cron.split()
    if len(parts) != 5:
        raise ValueError(f"Wrong number of fields; got {len(parts)}, expected 5")
    minute, hour, day, month, dow = parts
    return CronTrigger(minute=minute, hour=hour, day=day, month=month, day_of_week=_cron_days(dow), timezone=tz)


def check_cron(cron: str) -> str:
    """The cron expression, trimmed, if APScheduler accepts it; ValueError otherwise."""
    cron = (cron or "").strip()
    if not cron:
        raise ValueError("A schedule needs a time.")
    try:
        trigger(cron)
    except ValueError as exc:
        raise ValueError(f"Invalid cron expression: {exc}") from None
    return cron


def _job_id(schedule_id: int) -> str:
    return f"{SCHEDULE_JOB_PREFIX}{schedule_id}"


def _drop(schedule_id: int) -> None:
    if scheduler.get_job(_job_id(schedule_id)):
        scheduler.remove_job(_job_id(schedule_id))


def apply(schedule) -> None:
    """Make the live job match this Schedule row: replaced, or removed if the row is off."""
    _drop(schedule.id)
    if not schedule.enabled:
        return
    try:
        job_trigger = trigger(schedule.cron, zone())
    except ValueError:
        logger.warning("Invalid cron for schedule %s (%r): %r", schedule.id, schedule.rel_path, schedule.cron)
        return
    scheduler.add_job(_fire, job_trigger, args=[schedule.id], id=_job_id(schedule.id), replace_existing=True)


def remove(schedule_id: int) -> None:
    _drop(schedule_id)


def _fire(schedule_id: int) -> None:
    """Start the run a schedule asks for, reading the row now so an edit since it was set takes effect."""
    from app.database import engine
    from app.models import Schedule
    from app.services import runner

    try:
        with Session(engine) as session:
            row = session.get(Schedule, schedule_id)
        if row is None or not row.enabled:
            _drop(schedule_id)
            return
        runner.start_run(row.rel_path, triggered_by="schedule", tags=row.tags, limit=row.limit, schedule_id=row.id)
    except ValueError:
        # Playbook removed since this was scheduled. reap_orphaned_schedules() clears the row when
        # the file is deleted; until then, skip quietly instead of crashing the job.
        logger.warning("Scheduled run skipped: schedule %s names a playbook that no longer exists", schedule_id)
    except Exception:
        # e.g. a transient DB lock: log it and let the next fire retry, instead of letting the
        # exception kill this APScheduler job thread.
        logger.exception("Scheduled run for schedule %s failed unexpectedly", schedule_id)


def next_run(schedule_id: int):
    """When this schedule fires next, as a UTC datetime, or None if it has no live job."""
    job = scheduler.get_job(_job_id(schedule_id))
    when = getattr(job, "next_run_time", None) if job else None
    return when.astimezone(timezone.utc) if when else None


def upcoming(cron: str, count: int = 3) -> list:
    """The next few fire times of a cron expression in the schedule zone, as UTC datetimes."""
    cron_trigger = trigger(cron, zone())
    out, prev, now = [], None, datetime.now(timezone.utc)
    for _ in range(count):
        nxt = cron_trigger.get_next_fire_time(prev, now)
        if nxt is None:
            break
        out.append(nxt.astimezone(timezone.utc))
        prev, now = nxt, nxt + timedelta(seconds=1)
    return out


def reschedule_all() -> None:
    """Rebuild every job from the table, e.g. at startup or after the time zone changes."""
    from app.database import engine
    from app.models import Schedule

    for job in scheduler.get_jobs():
        if job.id.startswith(SCHEDULE_JOB_PREFIX):
            scheduler.remove_job(job.id)
    with Session(engine) as session:
        rows = session.exec(select(Schedule)).all()
    for row in rows:
        apply(row)


def reap_orphaned_schedules() -> None:
    """Remove schedules (and their jobs) for playbooks no longer in the workspace. Called when a file
    is created or deleted, when the playbook list is authoritative; never at startup, since the
    workspace may not be populated yet and every schedule would look orphaned."""
    from app.database import engine
    from app.models import Schedule

    valid_paths = {p["rel_path"] for p in workspace.list_playbooks()}
    with Session(engine) as session:
        for row in session.exec(select(Schedule)).all():
            if row.rel_path in valid_paths:
                continue
            _drop(row.id)
            session.delete(row)
        session.commit()


def schedule_retention() -> None:
    scheduler.add_job(retention.prune, "interval", hours=6, id=RETENTION_JOB_ID, replace_existing=True)


def start() -> None:
    if not scheduler.running:
        scheduler.start()
    schedule_retention()
    reschedule_all()
    workspace.on_listing_change(reap_orphaned_schedules)
