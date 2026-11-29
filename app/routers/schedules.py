"""The Schedules tab under Ansible: timed runs of a playbook, several per playbook, each with its own
tags and limit. Times are read in the Settings time zone (scheduler.zone())."""
import re
from datetime import datetime
from urllib.parse import quote_plus

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlmodel import Session, select

from app.database import engine
from app.deps import require_login
from app.models import Schedule
from app.services import playbook_tags, scheduler, workspace
from app.templating import templates

router = APIRouter(dependencies=[Depends(require_login)])

DAYS = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]  # cron numbering
TIME_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")
MAX_NAME = 80


def describe(cron: str) -> dict:
    """How the editor shows a cron expression: {"preset", "time", "dow", "text"}. Anything that is not
    a plain hourly, daily or weekly time stays Custom."""
    parts = cron.split()
    out = {"preset": "custom", "time": "03:00", "dow": 0, "text": cron}
    if len(parts) != 5 or not parts[0].isdigit():
        return out
    m, h, dom, mon, dow = parts
    if (h, dom, mon, dow) == ("*", "*", "*", "*") and m == "0":
        return {**out, "preset": "hourly", "text": "Every hour"}
    if not h.isdigit() or (dom, mon) != ("*", "*") or int(h) > 23 or int(m) > 59:
        return out
    time = f"{int(h):02d}:{int(m):02d}"
    if dow == "*":
        return {**out, "preset": "daily", "time": time, "text": f"Daily at {time}"}
    if dow.isdigit() and int(dow) <= 7:
        day = int(dow) % 7
        return {**out, "preset": "weekly", "time": time, "dow": day, "text": f"Weekly, {DAYS[day][:3]} at {time}"}
    return out


def compose(preset: str, time: str, dow: str, cron: str) -> str:
    """The cron expression for the editor's fields; ValueError if they do not make one."""
    if preset == "custom":
        return scheduler.check_cron(cron)
    if preset == "hourly":
        return "0 * * * *"
    match = TIME_RE.match(time.strip())
    if not match:
        raise ValueError("Pick a time.")
    h, m = int(match.group(1)), int(match.group(2))
    if preset == "daily":
        return f"{m} {h} * * *"
    if preset == "weekly":
        if not dow.isdigit() or int(dow) > 6:
            raise ValueError("Pick a day.")
        return f"{m} {h} * * {int(dow)}"
    raise ValueError("Pick how often it runs.")


def playbook_options() -> dict:
    """Per playbook: the tags and Limit choices the editor offers (from the tag/host cache)."""
    cache = playbook_tags.load_cache()
    out = {}
    for pb in workspace.list_playbooks():
        entry = cache.get(pb["rel_path"], playbook_tags.EMPTY_RESULT)
        out[pb["rel_path"]] = {"tags": entry.get("tags", []), **playbook_tags.limit_choices(entry.get("hosts"))}
    return out


def _names(values: list[str], allowed: set[str], what: str) -> str:
    picked = []
    for v in values:
        v = v.strip()
        if not v or v in picked:
            continue
        if v not in allowed:  # names ansible itself listed, so nothing that reads as a pattern
            raise ValueError(f"{v} is not a {what} of this playbook: untick it to save.")
        picked.append(v)
    return ",".join(picked)


def _fmt(when: datetime) -> str:
    tz = scheduler.zone()
    local = when.astimezone(tz) if tz else when.astimezone()
    return f"{local:%a} {local.day} {local:%b}, {local:%H:%M}"


def _listing(playbook: str = "") -> list[dict]:
    with Session(engine) as session:
        query = select(Schedule)
        if playbook:
            query = query.where(Schedule.rel_path == playbook)
        rows = session.exec(query).all()
    out = []
    for row in rows:
        nxt = scheduler.next_run(row.id) if row.enabled else None
        try:
            scheduler.check_cron(row.cron)
            invalid = False
        except ValueError:
            invalid = True  # e.g. migrated from before; apply() could not make a job, so it never runs
        out.append({"row": row, "when": describe(row.cron)["text"], "next": nxt, "invalid": invalid,
                    "tags": [t for t in row.tags.split(",") if t], "limit": [h for h in row.limit.split(",") if h]})
    far = datetime.max.replace(tzinfo=None)
    out.sort(key=lambda s: (not s["row"].enabled, s["next"].replace(tzinfo=None) if s["next"] else far, s["row"].id))
    return out


def summary_by_playbook() -> dict:
    """For the Playbooks tab: {rel_path: {"count", "on", "next"}}."""
    out: dict[str, dict] = {}
    for s in _listing():
        entry = out.setdefault(s["row"].rel_path, {"count": 0, "on": 0, "next": None})
        entry["count"] += 1
        if s["row"].enabled:
            entry["on"] += 1
            if s["next"] and (entry["next"] is None or s["next"] < entry["next"]):
                entry["next"] = s["next"]
    return out


@router.get("/ansible/schedules", response_class=HTMLResponse)
def list_schedules(request: Request, playbook: str = ""):
    rows = _listing(playbook)
    return templates.TemplateResponse(request, "schedules.html", {
        "schedules": rows,
        "playbook": playbook,
        "playbooks": [pb["rel_path"] for pb in workspace.list_playbooks()],
        "on_count": sum(1 for s in rows if s["row"].enabled),
        "zone": scheduler.zone_label(),
    })


def _editor(request: Request, row: Schedule | None, form: dict | None = None, error: str = ""):
    options = playbook_options()
    if form is None:
        if row is None:
            form = {"rel_path": request.query_params.get("playbook", ""), "name": "", "enabled": True,
                    "tags": [], "limit": [], **describe("0 3 * * *"), "cron": "0 3 * * *"}
        else:
            form = {"rel_path": row.rel_path, "name": row.name, "enabled": row.enabled, "cron": row.cron,
                    "tags": [t for t in row.tags.split(",") if t], "limit": [h for h in row.limit.split(",") if h], **describe(row.cron)}
    if form["rel_path"] not in options:
        form["rel_path"] = ""
    opt = options.get(form["rel_path"])
    # Saved values the playbook no longer offers stay on the page, ticked and marked, so a save cannot
    # drop them unseen (that would widen the run to every host or the whole playbook); the save refuses
    # them until they are unticked.
    stale = {"tags": [], "limit": []}
    if opt:
        stale = {"tags": [t for t in form["tags"] if t not in opt["tags"]],
                 "limit": [h for h in form["limit"] if h not in opt["hosts"] and h not in opt["groups"]]}
    return templates.TemplateResponse(request, "schedule_edit.html", {
        "row": row, "form": form, "error": error, "options": options, "days": DAYS, "zone": scheduler.zone_label(),
        "stale": stale,
    }, status_code=400 if error else 200)


@router.get("/ansible/schedules/new", response_class=HTMLResponse)
def new_schedule(request: Request):
    return _editor(request, None)


@router.get("/ansible/schedules/preview")
def preview(preset: str = "daily", time: str = "", dow: str = "0", cron: str = ""):
    """The editor's live readback: the cron it would save and its next three runs, in the schedule zone."""
    try:
        expr = compose(preset, time, dow, cron)
    except ValueError as exc:
        return JSONResponse({"error": str(exc)})
    return {"cron": expr, "next": [_fmt(t) for t in scheduler.upcoming(expr)], "zone": scheduler.zone_label()}


@router.get("/ansible/schedules/{schedule_id}", response_class=HTMLResponse)
def edit_schedule(request: Request, schedule_id: int):
    with Session(engine) as session:
        row = session.get(Schedule, schedule_id)
    if row is None:
        return RedirectResponse("/ansible/schedules?error=" + quote_plus("That schedule no longer exists."), status_code=303)
    return _editor(request, row)


def _save(request: Request, row: Schedule | None, rel_path: str, name: str, preset: str, time: str, dow: str,
          cron: str, enabled: bool, tags: list[str], limit: list[str]):
    form = {"rel_path": rel_path, "name": name, "enabled": enabled, "tags": tags, "limit": limit,
            "preset": preset, "time": time, "dow": int(dow) if dow.isdigit() else 0, "cron": cron, "text": cron}
    options = playbook_options()
    try:
        if rel_path not in options:
            raise ValueError("Pick a playbook.")
        name = name.strip()
        if len(name) > MAX_NAME or any(ord(c) < 32 for c in name):
            raise ValueError(f"The name must be one line of at most {MAX_NAME} characters.")
        expr = compose(preset, time, dow, cron)
        opt = options[rel_path]
        tag_text = _names(tags, set(opt["tags"]), "tag")
        limit_text = _names(limit, set(opt["hosts"]) | set(opt["groups"]), "host")
    except ValueError as exc:
        return _editor(request, row, form, str(exc))
    with Session(engine) as session:
        if row is None:
            row = Schedule(rel_path=rel_path, cron=expr)
        else:
            row = session.get(Schedule, row.id)
            if row is None:  # deleted while this page was open: do not bring it back
                return RedirectResponse("/ansible/schedules?error=" + quote_plus("That schedule was deleted."), status_code=303)
        row.rel_path, row.name, row.cron, row.enabled, row.tags, row.limit = rel_path, name, expr, enabled, tag_text, limit_text
        session.add(row)
        session.commit()
        session.refresh(row)
    scheduler.apply(row)
    return RedirectResponse("/ansible/schedules?ok=" + quote_plus("Schedule saved"), status_code=303)


@router.post("/ansible/schedules")
def create_schedule(request: Request, rel_path: str = Form(""), name: str = Form(""), preset: str = Form("daily"),
                    time: str = Form(""), dow: str = Form("0"), cron: str = Form(""), enabled: str = Form(""),
                    tags: list[str] = Form([]), limit: list[str] = Form([])):
    return _save(request, None, rel_path, name, preset, time, dow, cron, bool(enabled), tags, limit)


@router.post("/ansible/schedules/{schedule_id}")
def update_schedule(request: Request, schedule_id: int, rel_path: str = Form(""), name: str = Form(""),
                    preset: str = Form("daily"), time: str = Form(""), dow: str = Form("0"), cron: str = Form(""),
                    enabled: str = Form(""), tags: list[str] = Form([]), limit: list[str] = Form([])):
    with Session(engine) as session:
        row = session.get(Schedule, schedule_id)
    if row is None:
        return RedirectResponse("/ansible/schedules?error=" + quote_plus("That schedule no longer exists."), status_code=303)
    return _save(request, row, rel_path, name, preset, time, dow, cron, bool(enabled), tags, limit)


@router.post("/ansible/schedules/{schedule_id}/toggle")
def toggle_schedule(schedule_id: int, enabled: str = Form(""), playbook: str = Form("")):
    back = "/ansible/schedules" + (f"?playbook={quote_plus(playbook)}" if playbook else "")
    with Session(engine) as session:
        row = session.get(Schedule, schedule_id)
        if row is None:
            return RedirectResponse(back, status_code=303)
        row.enabled = bool(enabled)
        session.add(row)
        session.commit()
        session.refresh(row)
    scheduler.apply(row)
    return RedirectResponse(back, status_code=303)


@router.post("/ansible/schedules/{schedule_id}/delete")
def delete_schedule(schedule_id: int):
    with Session(engine) as session:
        row = session.get(Schedule, schedule_id)
        if row is not None:
            session.delete(row)
            session.commit()
    scheduler.remove(schedule_id)
    return RedirectResponse("/ansible/schedules?ok=" + quote_plus("Schedule deleted"), status_code=303)
