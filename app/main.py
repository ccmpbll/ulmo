from contextlib import asynccontextmanager
from datetime import timedelta

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.config import SECRET_KEY, SECURE_COOKIES
from app.database import init_db
from app.routers import activity, admin_api, agents, api, approvals, auth, command_admin, files, inventory, logs, playbooks, proposals, runs, schedules, settings
from app.services import agents as agent_service
from app.services import commands, git_import, playbook_tags, retention, runner, scheduler, ssh_keys, workspace


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    # Any row still "running" here means the process died mid-run/mid-import
    # last time (crash, container restart) — settle those before anything
    # else touches them.
    runner.reconcile_orphaned_runs()
    commands.settle_stale(timedelta(0), "ulmo restarted while this was running")
    git_import.reconcile_orphaned_imports()
    workspace.clean_leftovers()
    if not workspace.migrate_legacy_repo():  # a migration schedules the collections install and the caches itself
        if not playbook_tags.cache_is_current(workspace.list_playbooks()):
            workspace.schedule_refresh()  # e.g. first start after an upgrade that added the playbook hosts
    retention.prune()
    ssh_keys.ensure_symlinks()
    ssh_keys.ensure_public_keys()
    scheduler.start()
    yield
    scheduler.scheduler.shutdown(wait=False)


app = FastAPI(title="ulmo", lifespan=lifespan)


@app.middleware("http")
async def audit_api(request: Request, call_next):
    """One audit row per /api/v1 request, written after the handler so it
    carries the real status code (a 404 or 500 is not logged as a success)."""
    if not request.url.path.startswith("/api/v1"):
        return await call_next(request)
    status = 500  # if the handler raises, call_next re-raises and this stands
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        name, detail = getattr(request.state, "audit", (None, ""))
        await run_in_threadpool(agent_service.audit, name, request.method, request.url.path, status, detail)


app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, https_only=SECURE_COOKIES)
app.mount("/static", StaticFiles(directory="app/static"), name="static")

app.include_router(activity.router)
app.include_router(admin_api.router)
app.include_router(agents.router)
app.include_router(api.router)
app.include_router(approvals.router)
app.include_router(auth.router)
app.include_router(command_admin.router)
app.include_router(files.router)
app.include_router(inventory.router)
app.include_router(logs.router)
app.include_router(playbooks.router)
app.include_router(proposals.router)
app.include_router(runs.router)
app.include_router(schedules.router)
app.include_router(settings.router)
