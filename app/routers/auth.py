from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlmodel import Session, select

from app.auth import (
    PASSWORD_TOO_LONG,
    any_user_exists,
    create_user,
    current_user,
    get_user_by_username,
    hash_password,
    password_too_long,
    verify_password,
)
from app.config import AUTH_DISABLED
from app.database import engine
from app.models import User
from app.templating import templates

router = APIRouter()


def _safe_next(value: str) -> str:
    """Where to go after signing in: a path on this site, never another site."""
    return value if value.startswith("/") and not value.startswith(("//", "/\\")) and value.isprintable() else "/"


@router.get("/setup", response_class=HTMLResponse)
def setup_form(request: Request):
    if AUTH_DISABLED:
        return RedirectResponse("/", status_code=303)
    if any_user_exists():
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(request, "setup.html", {"error": None})


@router.post("/setup", response_class=HTMLResponse)
def setup_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    password_confirm: str = Form(...),
):
    if AUTH_DISABLED:
        return RedirectResponse("/", status_code=303)
    if any_user_exists():
        return RedirectResponse("/login", status_code=303)
    if not username.strip() or not password:
        return templates.TemplateResponse(
            request, "setup.html", {"error": "Username and password are required."}
        )
    if password != password_confirm:
        return templates.TemplateResponse(
            request, "setup.html", {"error": "Passwords do not match."}
        )
    if password_too_long(password):
        return templates.TemplateResponse(request, "setup.html", {"error": PASSWORD_TOO_LONG})
    user = create_user(username.strip(), password)
    request.session["user_id"] = user.id
    return RedirectResponse("/", status_code=303)


@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = ""):
    if AUTH_DISABLED:
        return RedirectResponse("/", status_code=303)
    if not any_user_exists():
        return RedirectResponse("/setup", status_code=303)
    if current_user(request):
        return RedirectResponse(_safe_next(next), status_code=303)
    return templates.TemplateResponse(request, "login.html", {"error": None, "next": _safe_next(next)})


@router.post("/login", response_class=HTMLResponse)
def login_submit(request: Request, username: str = Form(...), password: str = Form(...), next: str = Form("")):
    if AUTH_DISABLED:
        return RedirectResponse("/", status_code=303)
    user = get_user_by_username(username.strip())
    if user is None or not verify_password(password, user.password_hash):
        return templates.TemplateResponse(
            request, "login.html", {"error": "Invalid username or password.", "next": _safe_next(next)}
        )
    request.session["user_id"] = user.id
    return RedirectResponse(_safe_next(next), status_code=303)


@router.post("/logout")
def logout(request: Request):
    if AUTH_DISABLED:
        return RedirectResponse("/", status_code=303)
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


@router.post("/settings/users/password")
def change_password(
    request: Request,
    current_password: str = Form(...),
    new_password: str = Form(...),
    new_password_confirm: str = Form(...),
):
    if AUTH_DISABLED:
        return RedirectResponse("/settings?tab=account&error=Auth+is+disabled", status_code=303)
    user = current_user(request)
    if user is None:
        return RedirectResponse("/login", status_code=303)
    if not verify_password(current_password, user.password_hash):
        return RedirectResponse("/settings?tab=account&error=Current+password+is+incorrect", status_code=303)
    if new_password != new_password_confirm:
        return RedirectResponse("/settings?tab=account&error=New+passwords+do+not+match", status_code=303)
    if password_too_long(new_password):
        return RedirectResponse(f"/settings?tab=account&error={quote(PASSWORD_TOO_LONG)}", status_code=303)
    with Session(engine) as session:
        db_user = session.get(User, user.id)
        if db_user is None:
            return RedirectResponse("/settings?tab=account&error=User+account+no+longer+exists", status_code=303)
        db_user.password_hash = hash_password(new_password)
        session.add(db_user)
        session.commit()
    return RedirectResponse("/settings?tab=account&ok=Password+updated", status_code=303)


@router.post("/settings/users/add")
def add_user(request: Request, username: str = Form(...), password: str = Form(...)):
    if AUTH_DISABLED:
        return RedirectResponse("/settings?tab=account&error=Auth+is+disabled", status_code=303)
    if current_user(request) is None:
        return RedirectResponse("/login", status_code=303)
    if get_user_by_username(username.strip()):
        return RedirectResponse("/settings?tab=account&error=Username+already+exists", status_code=303)
    if password_too_long(password):
        return RedirectResponse(f"/settings?tab=account&error={quote(PASSWORD_TOO_LONG)}", status_code=303)
    create_user(username.strip(), password)
    return RedirectResponse("/settings?tab=account&ok=User+added", status_code=303)


@router.post("/settings/users/{user_id}/delete")
def delete_user(request: Request, user_id: int):
    if AUTH_DISABLED:
        return RedirectResponse("/settings?tab=account&error=Auth+is+disabled", status_code=303)
    requester = current_user(request)
    if requester is None:
        return RedirectResponse("/login", status_code=303)
    with Session(engine) as session:
        total = len(session.exec(select(User)).all())
        if total <= 1:
            return RedirectResponse("/settings?tab=account&error=Cannot+delete+the+only+user", status_code=303)
        target = session.get(User, user_id)
        if target:
            session.delete(target)
            session.commit()
    if requester.id == user_id:
        request.session.clear()
        return RedirectResponse("/login", status_code=303)
    return RedirectResponse("/settings?tab=account&ok=User+deleted", status_code=303)
