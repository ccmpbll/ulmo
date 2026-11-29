"""Self-check for schedules (app/routers/schedules.py, app/services/scheduler.py) and the Limit choices.

  1. Old one-per-playbook schedules move to the Schedule table once; a schedule deleted later never comes back.
  2. The editor's fields make cron expressions (every hour, day, week, or custom) and read them back; bad ones
     are refused with the form kept.
  3. A save is refused for an unknown playbook, a tag the playbook does not have, a Limit name it cannot
     reach, or a name that is not one short line. A playbook can have several schedules.
  4. A schedule fires with its own tags and limit and records itself on the run; a paused or deleted one
     does not fire.
  5. The time zone setting: unknown names refused, the jobs follow the zone, the container default is "".
  6. --list-hosts output parses to the playbook's hosts; the Limit choices are those hosts plus groups inside them.
  7. Pages escape what they show.

Run directly: python3 tests/test_schedules.py
"""
import os
import sys
import tempfile
from pathlib import Path

DATA_DIR = tempfile.mkdtemp(prefix="ulmo-test-")
os.environ["ULMO_DATA_DIR"] = DATA_DIR
os.environ.pop("ULMO_DISABLE_AUTH", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402
from sqlmodel import Session, select  # noqa: E402

import app.auth as auth_module  # noqa: E402
from app.database import _move_old_schedules, engine, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import PlaybookSchedule, Schedule  # noqa: E402
from app.routers import schedules as routes  # noqa: E402
from app.routers import settings as settings_routes  # noqa: E402
from app.services import inventory, playbook_tags, runner, scheduler, settings_store, workspace  # noqa: E402

admin = TestClient(app)
client = TestClient(app)

PLAYBOOKS = [{"name": "docker.yml", "rel_path": "playbooks/docker.yml"}, {"name": "solo.yml", "rel_path": "playbooks/solo.yml"},
             {"name": "var.yml", "rel_path": "playbooks/var.yml"}]
CACHE = {
    "playbooks/docker.yml": {"tags": ["pull", "prune"], "error": None, "hosts": ["frodo", "sam", "gandalf"]},
    "playbooks/solo.yml": {"tags": [], "error": None, "hosts": ["gandalf"]},
    "playbooks/var.yml": {"tags": [], "error": None, "hosts": None},  # hosts: "{{ target }}"
}
MEMBERS = {"all": ["bilbo", "frodo", "gandalf", "sam"], "docker": ["frodo", "gandalf", "sam"], "docker_media": ["frodo", "sam"],
           "docker_infra": ["gandalf"], "other": ["bilbo", "frodo"], "ungrouped": []}

started = []


def clear():
    with Session(engine) as session:
        for model in (Schedule, PlaybookSchedule):
            for row in session.exec(select(model)).all():
                session.delete(row)
        session.commit()
    for job in scheduler.scheduler.get_jobs():
        if job.id.startswith(scheduler.SCHEDULE_JOB_PREFIX):
            scheduler.scheduler.remove_job(job.id)
    started.clear()


def rows():
    with Session(engine) as session:
        return session.exec(select(Schedule).order_by(Schedule.id)).all()


def save(data, sid=None):
    url = f"/ansible/schedules/{sid}" if sid else "/ansible/schedules"
    return admin.post(url, data={"enabled": "1", **data}, follow_redirects=False)


def test_old_schedules_move_once():
    clear()
    with Session(engine) as session:
        session.add(PlaybookSchedule(rel_path="playbooks/docker.yml", cron="0 3 * * *"))
        session.add(PlaybookSchedule(rel_path="playbooks/solo.yml", cron=""))  # was switched off: nothing to move
        session.commit()
    _move_old_schedules()
    assert [(r.rel_path, r.cron, r.enabled, r.tags, r.limit) for r in rows()] == [("playbooks/docker.yml", "0 3 * * *", True, "", "")]
    with Session(engine) as session:
        assert session.exec(select(PlaybookSchedule)).all() == [], "old rows go as they move"
        session.delete(session.exec(select(Schedule)).one())
        session.commit()
    _move_old_schedules()
    assert rows() == [], "a schedule deleted later never comes back"


def test_fields_make_cron():
    assert routes.compose("hourly", "", "0", "") == "0 * * * *"
    assert routes.compose("daily", "03:05", "0", "") == "5 3 * * *"
    assert routes.compose("weekly", "23:59", "6", "") == "59 23 * * 6"
    assert routes.compose("custom", "", "0", " */15 * * * 1-5 ") == "*/15 * * * 1-5"
    for args in (("daily", "24:00", "0", ""), ("daily", "3pm", "0", ""), ("weekly", "03:00", "7", ""), ("weekly", "03:00", "x", ""),
                 ("custom", "", "0", "*/15 * * * 9"), ("custom", "", "0", ""), ("yearly", "03:00", "0", "")):
        try:
            routes.compose(*args)
        except ValueError:
            continue
        raise AssertionError(f"accepted {args}")
    for cron, preset in (("0 * * * *", "hourly"), ("5 3 * * *", "daily"), ("59 23 * * 6", "weekly"), ("0 3 * * 7", "weekly"),
                         ("*/15 * * * *", "custom"), ("0 3 1 * *", "custom"), ("0 3 * * 1-5", "custom"), ("30 * * * *", "custom")):
        assert routes.describe(cron)["preset"] == preset, cron
    assert routes.describe("59 23 * * 6")["text"] == "Weekly, Sat at 23:59" and routes.describe("0 3 * * 7")["dow"] == 0

    # Day-of-week is standard cron (0 and 7 = Sunday). APScheduler 3's own from_crontab reads 0 as Monday,
    # which ran "Sunday" schedules a day late.
    from datetime import datetime, timezone
    start = datetime(2026, 11, 29, tzinfo=timezone.utc)  # a Sunday
    for cron, day in (("30 4 * * 0", "Sun"), ("30 4 * * 7", "Sun"), ("30 4 * * 1", "Mon"), ("30 4 * * 6", "Sat"), ("30 4 * * sun", "Sun")):
        assert scheduler.trigger(cron, "UTC").get_next_fire_time(None, start).strftime("%a") == day, cron
    weekdays = scheduler.trigger("0 9 * * 1-5", "UTC")
    fired, prev, now = [], None, start
    for _ in range(6):
        prev = weekdays.get_next_fire_time(prev, now)
        fired.append(prev.strftime("%a"))
        now = prev.replace(hour=10)
    assert fired == ["Mon", "Tue", "Wed", "Thu", "Fri", "Mon"], fired
    assert scheduler._cron_days("0-6") == "sun,mon,tue,wed,thu,fri,sat" and scheduler._cron_days("5-0") == "fri,sat,sun"
    assert scheduler._cron_days("*/2") == "sun,tue,thu,sat" and scheduler._cron_days("*") == "*"
    for bad in ("8", "3-1", "x", "1/a", "1-"):
        try:
            scheduler._cron_days(bad)
        except ValueError:
            continue
        raise AssertionError(bad)


def test_save_checks_and_many_per_playbook():
    clear()
    r = save({"rel_path": "playbooks/docker.yml", "name": "nightly pull", "preset": "daily", "time": "03:00", "tags": ["pull"], "limit": ["docker_media"]})
    assert r.status_code == 303, r.text[:300]
    r = save({"rel_path": "playbooks/docker.yml", "name": "weekly", "preset": "weekly", "time": "05:00", "dow": "0", "limit": ["gandalf"]})
    assert r.status_code == 303
    assert [(x.name, x.cron, x.tags, x.limit) for x in rows()] == [("nightly pull", "0 3 * * *", "pull", "docker_media"), ("weekly", "0 5 * * 0", "", "gandalf")]

    bad = [
        ({"rel_path": "playbooks/nope.yml", "preset": "daily", "time": "03:00"}, "Pick a playbook"),
        ({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00", "tags": ["restart"]}, "restart is not a tag"),
        ({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00", "limit": ["bilbo"]}, "bilbo is not a host"),  # not a docker host
        ({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00", "limit": ["other"]}, "other is not a host"),  # group only partly inside
        ({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00", "limit": ["frodo,bilbo"]}, "is not a host"),  # a list smuggled into one box
        ({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00", "limit": ["!sam"]}, "is not a host"),
        ({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00", "name": "a\nb"}, "one line"),
        ({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00", "name": "x" * 81}, "one line"),
        ({"rel_path": "playbooks/docker.yml", "preset": "custom", "cron": "61 * * * *", "name": "kept-name"}, "Invalid cron"),
    ]
    for data, msg in bad:
        r = save(data)
        assert r.status_code == 400 and msg in r.text, (data, r.status_code, r.text[r.text.find('class="error"'):][:200])
    assert 'value="kept-name"' in save(bad[-1][0]).text, "a refused form keeps what was typed"
    assert len(rows()) == 2, "nothing refused was saved"

    # the single-host playbook takes no limit but its host; the variable-hosts one offers every inventory host
    assert save({"rel_path": "playbooks/var.yml", "preset": "hourly", "limit": ["bilbo"]}).status_code == 303
    assert save({"rel_path": "playbooks/solo.yml", "preset": "hourly", "limit": ["frodo"]}).status_code == 400


def test_firing_uses_the_row():
    clear()
    save({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00", "tags": ["pull", "prune"], "limit": ["frodo", "sam"]})
    row = rows()[0]
    assert scheduler.scheduler.get_job(scheduler.SCHEDULE_JOB_PREFIX + str(row.id)) is not None
    scheduler._fire(row.id)
    assert started == [("playbooks/docker.yml", "schedule", "pull,prune", "frodo,sam", row.id)], started

    started.clear()
    assert admin.post(f"/ansible/schedules/{row.id}/toggle", data={}, follow_redirects=False).status_code == 303
    assert scheduler.next_run(row.id) is None and not rows()[0].enabled
    scheduler._fire(row.id)  # a job that was already queued when it was paused
    assert started == [], "a paused schedule does not run"
    admin.post(f"/ansible/schedules/{row.id}/toggle", data={"enabled": "1"})
    assert scheduler.next_run(row.id) is not None, "switched back on"
    admin.post(f"/ansible/schedules/{row.id}/delete")
    scheduler._fire(row.id)
    assert started == [] and rows() == [] and scheduler.next_run(row.id) is None


def test_time_zone():
    clear()
    for name in ("Mars/Olympus", "../etc/passwd", "America/New_York\n"):
        if name.strip() != "America/New_York":
            try:
                scheduler.check_zone(name)
            except ValueError:
                pass
            else:
                raise AssertionError(name)
    r = admin.post("/settings/schedule-timezone", data={"schedule_timezone": "Mars/Olympus"}, follow_redirects=False)
    assert "error=" in r.headers["location"] and settings_store.get("schedule_timezone") == ""
    admin.post("/settings/schedule-timezone", data={"schedule_timezone": "Asia/Tokyo"})  # not this machine's zone, so the switch shows
    save({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "03:00"})
    sid = rows()[0].id
    assert str(scheduler.scheduler.get_job(scheduler.SCHEDULE_JOB_PREFIX + str(sid)).trigger.timezone) == "Asia/Tokyo"
    r = admin.post("/settings/schedule-timezone", data={"schedule_timezone": "America/New_York"}, follow_redirects=False)
    assert "ok=" in r.headers["location"] and settings_store.get("schedule_timezone") == "America/New_York"
    job = scheduler.scheduler.get_job(scheduler.SCHEDULE_JOB_PREFIX + str(sid))
    assert str(job.trigger.timezone) == "America/New_York", "existing jobs follow the new zone"
    nxt = scheduler.next_run(sid)
    from zoneinfo import ZoneInfo
    local = nxt.astimezone(ZoneInfo("America/New_York"))
    assert (local.hour, local.minute) == (3, 0), "03:00 means 03:00 in the chosen zone"
    page = admin.get("/settings?tab=ansible").text
    assert '<option value="America/New_York" selected>America/New York</option>' in page and "Container default (" in page
    admin.post("/settings/schedule-timezone", data={"schedule_timezone": ""})
    assert settings_store.get("schedule_timezone") == "" and scheduler.zone() is None, "blank = the container's zone"
    p = admin.get("/ansible/schedules/preview?preset=weekly&time=04:30&dow=0").json()
    assert p["cron"] == "30 4 * * 0" and len(p["next"]) == 3 and all(x.startswith("Sun ") and x.endswith("04:30") for x in p["next"]), p
    assert "error" in admin.get("/ansible/schedules/preview?preset=custom&cron=bad").json()


def test_hosts_and_limit_choices():
    out = ("\nplaybook: a.yml\n\n  play #1 (docker): docker\tTAGS: []\n    pattern: ['docker']\n    hosts (3):\n      frodo\n      sam\n"
           "      gandalf\n\n  play #2 (gandalf): gandalf\tTAGS: []\n    pattern: ['gandalf']\n    hosts (1):\n      gandalf\n"
           "      TASK TAGS: [a, b]\n  play #3 (x): x\tTAGS: []\n    pattern: ['x']\n    hosts (0):\n")
    assert playbook_tags.parse_hosts(out) == ["frodo", "sam", "gandalf"]
    assert playbook_tags.parse_hosts("") == []
    c = playbook_tags.limit_choices(["frodo", "sam", "gandalf"])
    assert c == {"hosts": ["frodo", "gandalf", "sam"], "groups": ["docker_infra", "docker_media"], "known": True}, c  # not docker (all of it), not other (partly)
    assert playbook_tags.limit_choices(None) == {"hosts": ["bilbo", "frodo", "gandalf", "sam"], "groups": [], "known": False}

    page = admin.get("/ansible").text
    solo = page.split('class="playbook-row"')[2]
    assert "Runs on <code>gandalf</code> only" in solo and 'name="limit"' not in solo
    docker = page.split('class="playbook-row"')[1]
    assert 'value="docker_media"' in docker and 'value="bilbo"' not in docker and '<summary class="chip-label muted">Tags</summary>' in docker
    var = page.split('class="playbook-row"')[3]
    assert 'value="bilbo"' in var and "work out this playbook" in var


def test_group_members_from_inventory_output():
    # ansible-inventory --list as it really comes out: hosts with no variables are absent from hostvars.
    data = {"_meta": {"hostvars": {"loner": {"ansible_host": "10.0.0.9"}}},
            "all": {"children": ["ungrouped", "docker", "other"]}, "ungrouped": {"hosts": ["loner"]},
            "docker": {"children": ["docker_media", "docker_infra"]}, "docker_infra": {"hosts": ["gandalf", "pippin"]},
            "docker_media": {"hosts": ["frodo", "samwise"]}, "other": {"hosts": ["bilbo", "frodo"]},
            "loop": {"children": ["loop"]}}  # a cycle must not hang
    m = inventory._members(data)
    assert m["docker"] == ["frodo", "gandalf", "pippin", "samwise"] and m["other"] == ["bilbo", "frodo"] and m["loop"] == []
    assert m["all"] == ["bilbo", "frodo", "gandalf", "loner", "pippin", "samwise"], "every host, with or without variables"


def test_tags_listed_when_hosts_is_a_variable():
    import subprocess
    from types import SimpleNamespace
    calls = []

    def fake(errors):
        def run(cmd, **kw):
            calls.append(cmd)
            err = errors.pop(0) if errors else None
            if err:
                return SimpleNamespace(returncode=4, stdout="", stderr=err)
            return SimpleNamespace(returncode=0, stdout="  play #1 (all): all\tTAGS: []\n      TASK TAGS: [setup, web]\n", stderr="")
        return run

    real = subprocess.run
    try:
        subprocess.run = fake(["[ERROR]: Error processing keyword 'name': 'target' is undefined",
                               "[ERROR]: 'env_name' is undefined"])
        assert playbook_tags.list_tags("p.yml") == {"tags": ["setup", "web"], "error": None}
        assert calls[0][-1] == "--list-tags" and calls[1][-2:] == ["-e", '{"target": "all"}'] and calls[2][-1] == '{"target": "all", "env_name": "all"}'

        calls.clear()  # the same name again: setting it did not help, so stop
        subprocess.run = fake(["'target' is undefined"] * 10)
        r = playbook_tags.list_tags("p.yml")
        assert r["tags"] == [] and "undefined" in r["error"] and len(calls) == 2

        calls.clear()  # a chain of new names stops at the cap
        subprocess.run = fake([f"'v{i}' is undefined" for i in range(20)])
        assert playbook_tags.list_tags("p.yml")["error"] and len(calls) == playbook_tags.MAX_FILLED + 1

        calls.clear()  # any other failure is reported at once, not retried
        subprocess.run = fake(["[ERROR]: 'bad_key' is not a valid attribute for a Play"])
        assert "bad_key" in playbook_tags.list_tags("p.yml")["error"] and len(calls) == 1

        calls.clear()  # only plain variable names are filled in
        subprocess.run = fake(["'a; rm -rf' is undefined"])
        assert playbook_tags.list_tags("p.yml")["error"] and len(calls) == 1
    finally:
        subprocess.run = real


def test_old_cache_is_refreshed():
    entries = [{"rel_path": "playbooks/a.yml"}]
    real = playbook_tags.load_cache
    try:
        playbook_tags.load_cache = lambda: {"playbooks/a.yml": {"tags": [], "error": None}}  # written before hosts existed
        assert not playbook_tags.cache_is_current(entries)
        playbook_tags.load_cache = lambda: {}
        assert not playbook_tags.cache_is_current(entries), "a playbook missing from the cache"
        playbook_tags.load_cache = lambda: {"playbooks/a.yml": {"tags": [], "error": None, "hosts": None}}
        assert playbook_tags.cache_is_current(entries)
    finally:
        playbook_tags.load_cache = real


def test_review_fixes():
    clear()
    # stale saved values stay visible, ticked, and block the save until unticked (never a silent widening)
    with Session(engine) as session:
        row = Schedule(rel_path="playbooks/docker.yml", cron="0 3 * * *", tags="pull,gone_tag", limit="frodo,bilbo")
        session.add(row)
        session.commit()
        sid = row.id
    edit = admin.get(f"/ansible/schedules/{sid}").text
    assert 'value="gone_tag" checked' in edit and 'value="bilbo" checked' in edit and edit.count('class="tag-chip stale"') == 2
    r = save({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "04:00", "tags": ["pull", "gone_tag"], "limit": ["frodo", "bilbo"]}, sid)
    assert r.status_code == 400 and "is not a tag" in r.text and rows()[0].cron == "0 3 * * *"
    r = save({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "04:00", "tags": ["pull"], "limit": ["frodo"]}, sid)
    assert r.status_code == 303 and (rows()[0].tags, rows()[0].limit) == ("pull", "frodo")

    # saving a schedule deleted meanwhile does not bring it back: both before the save starts and during it
    stale_row = rows()[0]
    admin.post(f"/ansible/schedules/{sid}/delete")
    r = save({"rel_path": "playbooks/docker.yml", "preset": "daily", "time": "04:00"}, sid)
    assert r.status_code == 303 and "no%20longer%20exists" in r.headers["location"].replace("+", "%20") and rows() == []
    from starlette.requests import Request
    req = Request({"type": "http", "method": "POST", "path": "/", "headers": [], "query_string": b""})
    r = routes._save(req, stale_row, "playbooks/docker.yml", "", "daily", "04:00", "0", "", True, [], [])
    assert r.status_code == 303 and "deleted" in r.headers["location"] and rows() == [], "the row loaded before the delete is not re-added"

    # a cron that cannot be read is shown as never running
    with Session(engine) as session:
        session.add(Schedule(rel_path="playbooks/docker.yml", cron="0 3 * * xyz"))
        session.commit()
    assert "never runs" in admin.get("/ansible/schedules").text
    clear()

    # variable hosts: warned in the editor, not for a playbook whose hosts are known
    var = admin.get("/ansible/schedules/new?playbook=playbooks/var.yml").text
    assert '<div id="sched-var-warn">' in var
    assert '<div id="sched-var-warn" hidden>' in admin.get("/ansible/schedules/new?playbook=playbooks/docker.yml").text

    # the switch keeps the playbook filter
    save({"rel_path": "playbooks/docker.yml", "preset": "hourly"})
    sid = rows()[0].id
    r = admin.post(f"/ansible/schedules/{sid}/toggle", data={"playbook": "playbooks/docker.yml"}, follow_redirects=False)
    assert r.headers["location"] == "/ansible/schedules?playbook=playbooks%2Fdocker.yml"

    # an unknown settings tab still gets the zone list (else Save would reset the zone)
    assert '<option value="Europe/London"' in admin.get("/settings?tab=bogus").text


def test_backup_carries_schedules_and_zone():
    clear()
    admin.post("/settings/schedule-timezone", data={"schedule_timezone": "Asia/Tokyo"})
    save({"rel_path": "playbooks/docker.yml", "name": "nightly", "preset": "daily", "time": "03:00", "tags": ["pull"], "limit": ["frodo"]})
    exported = settings_store.export_yaml()
    assert "schedules:" in exported and "nightly" in exported
    clear()
    admin.post("/settings/schedule-timezone", data={"schedule_timezone": ""})
    r = admin.post("/settings/restore", files={"backup_file": ("b.yaml", exported)}, follow_redirects=False)
    assert "ok=" in r.headers["location"] and "1%20schedule" in r.headers["location"], r.headers["location"]
    (row,) = rows()
    assert (row.name, row.cron, row.tags, row.limit, row.enabled) == ("nightly", "0 3 * * *", "pull", "frodo", True)
    job = scheduler.scheduler.get_job(scheduler.SCHEDULE_JOB_PREFIX + str(row.id))
    assert job is not None and str(job.trigger.timezone) == "Asia/Tokyo", "restored zone and schedules are live at once"
    for bad in ("schedule_timezone: Mars/Olympus\n", "schedules:\n- {rel_path: p.yml, cron: nope}\n", "schedules:\n- {cron: 0 3 * * *}\n",
                "schedules: {a: 1}\n", "schedules:\n",
                "schedules:\n- {rel_path: p.yml, cron: 0 3 * * *, limit: \"@/etc/hosts\"}\n",
                "schedules:\n- {rel_path: p.yml, cron: 0 3 * * *, limit: \"all:!web\"}\n",
                "schedules:\n- {rel_path: p.yml, cron: 0 3 * * *, tags: \"a b\"}\n", "schedules:\n- {rel_path: p.yml, cron: 0 3 * * *, name: \"a\\nb\"}\n"):
        r = admin.post("/settings/restore", files={"backup_file": ("b.yaml", bad)}, follow_redirects=False)
        assert "error=" in r.headers["location"], bad
    assert len(rows()) == 1 and settings_store.get("schedule_timezone") == "Asia/Tokyo", "a refused backup changes nothing"
    r = admin.post("/settings/restore", files={"backup_file": ("b.yaml", "notify_on: all\n")}, follow_redirects=False)
    assert "ok=" in r.headers["location"] and len(rows()) == 1, "a backup without a schedules list leaves them alone"
    admin.post("/settings/schedule-timezone", data={"schedule_timezone": ""})


def test_tag_listing_has_one_time_budget():
    import subprocess
    from types import SimpleNamespace
    timeouts = []
    clock = [1000.0]

    def run(cmd, timeout=None, **kw):
        timeouts.append(timeout)
        clock[0] += 25  # each attempt takes 25 s
        return SimpleNamespace(returncode=4, stdout="", stderr=f"'v{len(timeouts)}' is undefined")

    real_run, real_mono = subprocess.run, playbook_tags.time.monotonic
    try:
        subprocess.run, playbook_tags.time.monotonic = run, lambda: clock[0]
        r = playbook_tags.list_tags("p.yml")
    finally:
        subprocess.run, playbook_tags.time.monotonic = real_run, real_mono
    assert "too long" in r["error"] and timeouts == [60, 35, 10], timeouts


def test_restore_refused_without_login():
    real = settings_routes.AUTH_DISABLED
    try:
        settings_routes.AUTH_DISABLED = True
        r = admin.post("/settings/restore", files={"backup_file": ("b.yaml", "extra_args: --foo\n")}, follow_redirects=False)
        assert "error=" in r.headers["location"] and settings_store.get("extra_args") == ""
    finally:
        settings_routes.AUTH_DISABLED = real


def test_pages_escape():
    clear()
    with Session(engine) as session:
        session.add(Schedule(rel_path="playbooks/docker.yml", cron="0 3 * * *", name="<script>x</script>"))
        session.commit()
    page = admin.get("/ansible/schedules").text
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page
    sid = rows()[0].id
    edit = admin.get(f"/ansible/schedules/{sid}").text
    assert "<script>x</script>" not in edit and 'value="pull"' in edit and "Edit schedule" in edit
    assert client.get("/ansible/schedules", follow_redirects=False).status_code in (303, 401), "login required"
    assert client.post(f"/ansible/schedules/{sid}/delete", follow_redirects=False).status_code in (303, 401) and rows()


def main():
    init_db()
    auth_module.create_user("admin", "pw-for-tests")
    r = admin.post("/login", data={"username": "admin", "password": "pw-for-tests"}, follow_redirects=False)
    assert r.status_code == 303, "test login failed"
    real = (workspace.list_playbooks, workspace.has_files, playbook_tags.load_cache, inventory.group_members, inventory.list_hosts, runner.start_run)
    workspace.list_playbooks = lambda: [dict(p) for p in PLAYBOOKS]
    workspace.has_files = lambda: True
    playbook_tags.load_cache = lambda: CACHE
    inventory.group_members = lambda: MEMBERS
    inventory.list_hosts = lambda: MEMBERS["all"]
    runner.start_run = lambda rel, triggered_by="manual", tags="", limit="", schedule_id=None, **kw: started.append((rel, triggered_by, tags, limit, schedule_id))
    scheduler.scheduler.start()
    try:
        tests = [test_old_schedules_move_once, test_fields_make_cron, test_save_checks_and_many_per_playbook, test_firing_uses_the_row,
                 test_time_zone, test_hosts_and_limit_choices, test_group_members_from_inventory_output, test_tags_listed_when_hosts_is_a_variable,
                 test_old_cache_is_refreshed, test_review_fixes,
                 test_backup_carries_schedules_and_zone, test_tag_listing_has_one_time_budget, test_restore_refused_without_login, test_pages_escape]
        for t in tests:
            t()
    finally:
        scheduler.scheduler.shutdown(wait=False)
        workspace.list_playbooks, workspace.has_files, playbook_tags.load_cache, inventory.group_members, inventory.list_hosts, runner.start_run = real
    print(f"OK: schedules, time zone and Limit choices — {len(tests)} checks.")


if __name__ == "__main__":
    main()
