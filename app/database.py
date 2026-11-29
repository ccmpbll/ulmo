from sqlmodel import SQLModel, create_engine

from app.config import DATABASE_URL

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})

# Columns added to existing tables after their initial release. SQLModel's
# create_all only creates missing tables, not missing columns on tables that
# already exist — this project doesn't use Alembic, so patch them by hand.
_ADDED_COLUMNS = {
    "runhistory": [("tags", "TEXT"), ("limit", "TEXT"), ("playbook_rev", "TEXT"), ("workspace_rev", "TEXT"), ("extra_vars", "TEXT"), ("used_password", "BOOLEAN DEFAULT 0"), ("schedule_id", "INTEGER")],
    "agent": [("role_id", "INTEGER"), ("max_per_hour", "INTEGER")],
    "approval": [("agent_note", "TEXT DEFAULT ''")],
    "grant": [("requires_approval", "BOOLEAN DEFAULT 0")],
    "rolecommand": [("requires_approval", "BOOLEAN DEFAULT 0")],
}


def init_db() -> None:
    SQLModel.metadata.create_all(engine)
    _apply_column_migrations()
    _move_old_schedules()


def _apply_column_migrations() -> None:
    with engine.connect() as conn:
        for table, columns in _ADDED_COLUMNS.items():
            existing = {
                row[1] for row in conn.exec_driver_sql(f'PRAGMA table_info("{table}")')
            }
            for name, sql_type in columns:
                if name not in existing:
                    # Quote the column name — "limit" (used by RunHistory.limit) is a
                    # reserved SQL keyword and breaks unquoted ALTER TABLE syntax.
                    conn.exec_driver_sql(f'ALTER TABLE "{table}" ADD COLUMN "{name}" {sql_type}')
        conn.commit()


def _move_old_schedules() -> None:
    """Move each old one-per-playbook schedule into the Schedule table. The old rows are deleted as
    they move, so this runs once in effect, and a schedule deleted later never comes back."""
    from sqlmodel import Session, select

    from app.models import PlaybookSchedule, Schedule

    with Session(engine) as session:
        for old in session.exec(select(PlaybookSchedule)).all():
            if old.cron.strip():
                session.add(Schedule(rel_path=old.rel_path, cron=old.cron.strip()))
            session.delete(old)
        session.commit()
