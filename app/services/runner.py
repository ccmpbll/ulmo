import json
import shlex
import threading
from pathlib import Path

import ansible_runner
from sqlmodel import Session, select

from app.config import COLLECTIONS_DIR, RUNNER_DATA_DIR, WORKSPACE_DIR
from app.database import engine
from app.models import RunHistory, utcnow
from app.services import host_secrets, playbook_tags, settings_store, workspace

_cancel_events: dict[int, threading.Event] = {}
_progress: dict[int, dict] = {}
_lock = threading.Lock()

# Once a host hits one of these, later "good" events on that host (e.g. a
# rescue/always block continuing after a failure) don't overwrite it — the
# point of the live status is to flag trouble, not get optimistic about it.
_STICKY_STATUSES = {"failed", "unreachable"}


def log_path(run_id: int) -> Path:
    return RUNNER_DATA_DIR / "artifacts" / str(run_id) / "stdout"


def get_progress(run_id: int) -> dict | None:
    """Live in-memory state for a currently-running playbook: current task
    and a per-host status. Only populated while a run is active — gone once
    it finishes, by design (see get_recap() for the durable equivalent)."""
    with _lock:
        prog = _progress.get(run_id)
        if prog is None:
            return None
        return {
            "phase": prog["phase"],
            "current_task": prog["current_task"],
            "hosts": dict(prog["hosts"]),
        }


def get_recap(run_id: int) -> dict | None:
    """Final per-host PLAY RECAP stats (ok/changed/failed/unreachable/skipped
    counts), read from ansible-runner's persisted job_events for this run.
    Works for both a just-finished live run and an old run reloaded after a
    container restart — nothing in-memory to lose. Returns None if the run
    never reached a playbook_on_stats event (e.g. cancelled before any task
    ran, or hasn't gotten there yet for a still-running playbook)."""
    job_events_dir = RUNNER_DATA_DIR / "artifacts" / str(run_id) / "job_events"
    if not job_events_dir.exists():
        return None
    for path in job_events_dir.glob("*.json"):
        try:
            data = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if data.get("event") == "playbook_on_stats":
            return data.get("event_data")
    return None


def _set_host_status(prog: dict, host: str, status: str) -> None:
    if prog["hosts"].get(host) in _STICKY_STATUSES:
        return
    prog["hosts"][host] = status


def reconcile_orphaned_runs() -> None:
    """Mark any RunHistory row stuck at status='running' as failed. A row can
    only be in that state if the process managing it (this one) died before
    finishing — call once at startup before the scheduler starts firing new
    runs."""
    with Session(engine) as session:
        orphaned = session.exec(select(RunHistory).where(RunHistory.status == "running")).all()
        for record in orphaned:
            record.status = "failed"
            record.return_code = -1
            record.finished_at = utcnow()
            session.add(record)
        session.commit()


MAX_EXTRA_VARS = 2000
# ansible-playbook asks for the SSH password with this prompt when it is given --ask-pass
_SSH_PROMPT = r"^SSH password:\s*?$"


# Files in <private_data_dir>/env that ansible-runner wrote for us. We pass these as arguments now, but a
# file left by an older release is still read when the matching argument is empty, which would replay an
# old run's --extra-vars / --ask-pass into this one. Only these two: extravars, settings and ssh_key are
# never written by ulmo, so a copy there was put by the operator and is left alone.
_STALE_ENV_FILES = ("cmdline", "passwords")


def _clear_stale_env_files() -> None:
    for name in _STALE_ENV_FILES:
        (RUNNER_DATA_DIR / "env" / name).unlink(missing_ok=True)


def check_run_options(extra_vars: str, ssh_password: str) -> str:
    """Validate the per-run extras and return the trimmed extra vars; raises ValueError with a
    message that is safe to show the user."""
    extra_vars = extra_vars.strip()
    if len(extra_vars) > MAX_EXTRA_VARS or "\0" in extra_vars or "\n" in extra_vars or "\r" in extra_vars:
        raise ValueError(f"Extra vars must be one line of at most {MAX_EXTRA_VARS} characters.")
    if extra_vars.startswith("@"):  # --extra-vars @file would read a file from the ulmo container
        raise ValueError("Extra vars cannot load a file.")
    if ssh_password:
        host_secrets.check(ssh_password)
    return extra_vars


def start_run(
    playbook_rel_path: str,
    triggered_by: str = "manual",
    tags: str = "",
    limit: str = "",
    extra_vars: str = "",
    ssh_password: str = "",
    schedule_id: int | None = None,
) -> RunHistory:
    tags = tags.strip()
    limit = limit.strip()
    extra_vars = check_run_options(extra_vars, ssh_password)

    # One step under the workspace lock: the playbook exists, the row is written and the run is
    # registered, so no save can land between the check and the run starting (and the workspace
    # stays read-only until _execute() releases it).
    with workspace.LOCK:
        valid_paths = {p["rel_path"] for p in workspace.list_playbooks()}
        if playbook_rel_path not in valid_paths:
            raise ValueError(f"Unknown playbook: {playbook_rel_path}")

        with Session(engine) as session:
            record = RunHistory(
                playbook=playbook_rel_path,
                triggered_by=triggered_by,
                tags=tags or None,
                limit=limit or None,
                extra_vars=extra_vars or None,
                used_password=bool(ssh_password),
                schedule_id=schedule_id,
                playbook_rev=workspace.file_version(playbook_rel_path),  # what is about to run:
                workspace_rev=workspace.revision(),  # the files cannot change until the run ends (the workspace lock)
            )
            session.add(record)
            session.commit()
            session.refresh(record)
            run_id = record.id
        workspace.begin_run(run_id, playbook_rel_path)

    # The password goes to the thread and nowhere else: it is not in the database row or the log.
    thread = threading.Thread(
        target=_execute, args=(run_id, playbook_rel_path, tags, limit, extra_vars, ssh_password), daemon=True
    )
    try:
        thread.start()
    except BaseException:
        workspace.end_run(run_id)
        raise

    with Session(engine) as session:
        return session.get(RunHistory, run_id)


def cancel_run(run_id: int) -> bool:
    with _lock:
        event = _cancel_events.get(run_id)
    if event is None:
        return False
    event.set()
    return True


def _execute(
    run_id: int,
    playbook_rel_path: str,
    tags: str = "",
    limit: str = "",
    extra_vars: str = "",
    ssh_password: str = "",
) -> None:
    from app.services import notifier

    cancel_event = threading.Event()
    with _lock:
        _cancel_events[run_id] = cancel_event
        _progress[run_id] = {"phase": "starting", "current_task": None, "hosts": {}}

    def event_handler(event_data: dict) -> bool:
        event = event_data.get("event", "")
        ed = event_data.get("event_data", {})
        host = ed.get("host")
        with _lock:
            prog = _progress.get(run_id)
            if prog is None:
                return True
            if event == "runner_on_start":
                prog["current_task"] = ed.get("task")
                if host:
                    _set_host_status(prog, host, "running")
            elif event == "runner_on_ok" and host:
                changed = ed.get("res", {}).get("changed", False)
                _set_host_status(prog, host, "changed" if changed else "ok")
            elif event == "runner_on_failed" and host:
                _set_host_status(prog, host, "failed")
            elif event == "runner_on_unreachable" and host:
                _set_host_status(prog, host, "unreachable")
            elif event == "runner_on_skipped" and host:
                _set_host_status(prog, host, "skipped")
        # Returning falsy here stops ansible-runner from persisting the event
        # to job_events/ at all — get_recap() depends on those files existing,
        # so this must always return True.
        return True

    def status_handler(status_data: dict, runner_config=None) -> None:
        with _lock:
            prog = _progress.get(run_id)
            if prog is not None:
                prog["phase"] = status_data.get("status", prog["phase"])

    # Everything from here down — including reading settings — is inside the
    # try. A row is created as status="running" in start_run() before this
    # thread ever runs; if anything here raises uncaught, the thread dies
    # silently and the row is stuck at "running" forever (only the final
    # `with Session` block below would clear it, but it'd never be reached).
    return_code = -1
    run_status = None
    try:
        settings = settings_store.get_all()
        extra_args = settings.get("extra_args", "").strip()
        if extra_vars:
            extra_args += " " + shlex.join(["--extra-vars=" + extra_vars])  # one argument: a value starting with "-" is not read as an option
        if ssh_password:
            extra_args += " --ask-pass"
        extra_args = extra_args.strip() or None
        try:
            timeout_minutes = int(settings.get("run_timeout_minutes", "60") or "0")
        except ValueError:
            timeout_minutes = 60
        timeout_seconds = timeout_minutes * 60 if timeout_minutes > 0 else None

        envvars = {
            "ANSIBLE_FORCE_COLOR": "true",
            "ANSIBLE_COLLECTIONS_PATH": str(COLLECTIONS_DIR),
        }

        run_kwargs = dict(
            private_data_dir=str(RUNNER_DATA_DIR),
            project_dir=str(WORKSPACE_DIR),
            playbook=playbook_rel_path,
            tags=tags or None,
            limit=limit or None,
            envvars=envvars,
            cmdline=extra_args,
            ident=str(run_id),
            quiet=True,
            cancel_callback=cancel_event.is_set,
            event_handler=event_handler,
            status_handler=status_handler,
            suppress_env_files=True,  # keep the SSH password (and old runs' arguments) out of <runner>/env
        )
        _clear_stale_env_files()
        if timeout_seconds:
            run_kwargs["timeout"] = timeout_seconds
        if ssh_password:
            run_kwargs["passwords"] = {_SSH_PROMPT: ssh_password}

        ar_thread, run_result = ansible_runner.run_async(**run_kwargs)
        ar_thread.join()
        return_code = run_result.rc if run_result.rc is not None else -1
        run_status = run_result.status
    except Exception as exc:  # noqa: BLE001
        log_path(run_id).parent.mkdir(parents=True, exist_ok=True)
        log_path(run_id).write_text(f"ulmo: failed to start run: {exc}\n")
        status = "failed"
    else:
        if cancel_event.is_set():
            status = "cancelled"
        elif run_status == "timeout":
            status = "timeout"
        elif run_status == "successful":
            status = "success"
        else:
            status = "failed"
    finally:
        with _lock:
            _cancel_events.pop(run_id, None)
            _progress.pop(run_id, None)
        workspace.end_run(run_id)  # the files can be edited again

    with Session(engine) as session:
        record = session.get(RunHistory, run_id)
        record.status = status
        record.return_code = return_code
        record.finished_at = utcnow()
        session.add(record)
        session.commit()
        session.refresh(record)

    notifier.notify_run_complete(record)


def read_log(run_id: int) -> tuple[str, int]:
    """The run's log as text, plus the byte offset in the file that text
    represents — i.e. the point the run-detail page should hand the stream to
    resume from.

    The offset is measured on disk rather than derived in the browser, because
    this decode uses errors="replace": a multi-byte character split by an
    in-flight write becomes U+FFFD, and re-encoding that in JS produces three
    bytes where the file holds one or two. A client computing the offset itself
    would resume past the real end of file and silently drop a character at
    the seam.
    """
    path = log_path(run_id)
    if not path.exists():
        return "", 0
    raw = path.read_bytes()
    return raw.decode("utf-8", errors="replace"), len(raw)


def tag_summary(run: RunHistory, log: str) -> dict | None:
    """For a finished run that was limited with --tags: which of the playbook's named tasks ran and
    which were left out because no tag matched. Read from the playbook as it was when the run started
    and from the run's log (a task that is filtered out by tags never appears in the log, one skipped
    by a `when` does). None when there is nothing to say."""
    if not run.tags or run.status == "running":
        return None
    text = workspace.text_of_version(run.playbook, run.playbook_rev)
    outline = playbook_tags.task_outline(text) if text else []
    if not outline:
        return None
    ran = playbook_tags.ran_task_names(log)
    skipped = [t for t in outline if t["name"] not in ran]
    return {"tags": [t.strip() for t in run.tags.split(",") if t.strip()], "total": len(outline), "ran": len(outline) - len(skipped), "skipped": skipped}
