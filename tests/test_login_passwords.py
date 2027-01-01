"""Self-check for login passwords longer than bcrypt's 72 bytes.

  1. Setup, adding a user and changing a password refuse one with a clear message, not a 500.
  2. A longer password set before bcrypt 5 (which was cut to 72 bytes) still signs in.
  3. Exactly 72 bytes is allowed; the limit counts bytes, not characters.

Run directly: python3 tests/test_login_passwords.py
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path

DATA_DIR = tempfile.mkdtemp(prefix="ulmo-test-")
os.environ["ULMO_DATA_DIR"] = DATA_DIR
os.environ.pop("ULMO_DISABLE_AUTH", None)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import bcrypt  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlmodel import Session  # noqa: E402

from app import auth  # noqa: E402
from app.database import engine, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import User  # noqa: E402

FITS = "a" * 72
LONG = "é" * 37  # 37 characters, 74 bytes


def _login(username, password):
    return TestClient(app).post("/login", data={"username": username, "password": password}, follow_redirects=False)


def test_setup():
    client = TestClient(app)
    r = client.post("/setup", data={"username": "admin", "password": LONG, "password_confirm": LONG}, follow_redirects=False)
    assert r.status_code == 200 and "too long" in r.text and not auth.any_user_exists(), r.status_code
    r = client.post("/setup", data={"username": "admin", "password": FITS, "password_confirm": FITS}, follow_redirects=False)
    assert r.status_code == 303 and auth.any_user_exists(), r.status_code
    return client


def test_add_and_change(admin):
    r = admin.post("/settings/users/add", data={"username": "second", "password": LONG}, follow_redirects=False)
    assert r.status_code == 303 and "too%20long" in r.headers["location"] and auth.get_user_by_username("second") is None
    r = admin.post(
        "/settings/users/password",
        data={"current_password": FITS, "new_password": LONG, "new_password_confirm": LONG},
        follow_redirects=False,
    )
    assert r.status_code == 303 and "too%20long" in r.headers["location"], r.headers["location"]
    assert _login("admin", FITS).status_code == 303, "the old password still works"


def test_existing_long_password():
    with Session(engine) as session:  # what bcrypt before 5.0 stored for LONG
        session.add(User(username="old", password_hash=bcrypt.hashpw(LONG.encode()[:72], bcrypt.gensalt(4)).decode()))
        session.commit()
    assert _login("old", LONG).status_code == 303
    wrong = _login("old", "x" + LONG)
    assert wrong.status_code == 200 and "Invalid username or password" in wrong.text, wrong.status_code


if __name__ == "__main__":
    try:
        init_db()
        test_add_and_change(test_setup())
        test_existing_long_password()
        print("OK: over-long login passwords are refused when set and still work when they already exist.")
    finally:
        shutil.rmtree(DATA_DIR, ignore_errors=True)
