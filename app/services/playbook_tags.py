import json
import os
import re
import subprocess
import time

import yaml

from app.config import COLLECTIONS_DIR, DATA_DIR, WORKSPACE_DIR

TAG_LINE_RE = re.compile(r"TASK TAGS:\s*\[(.*?)\]")
HOSTS_HEAD_RE = re.compile(r"^\s*hosts \(\d+\):\s*$")
CACHE_PATH = DATA_DIR / "playbook_tags.json"
EMPTY_RESULT = {"tags": [], "error": None, "hosts": None}


UNDEFINED_RE = re.compile(r"'([A-Za-z_][A-Za-z0-9_]*)' is undefined")
MAX_FILLED = 5  # stand-in variables tried before giving up
LIST_BUDGET_SECONDS = 60  # one playbook's tag listing, retries included


def list_tags(rel_path: str) -> dict:
    """Discover tags in a playbook via `ansible-playbook --list-tags`.

    This doesn't connect to any hosts — it just parses the playbook (and any
    roles/includes it pulls in) locally, so it's safe to call speculatively.

    Listing still templates each play's `hosts:`, so `hosts: "{{ target }}"` fails with "'target' is
    undefined" when no value is passed. Then it is run again with that variable set to "all" (one stand-in
    per undefined name, up to MAX_FILLED): nothing connects, so the value only lets the listing finish.
    """
    env = os.environ.copy()
    env["ANSIBLE_COLLECTIONS_PATH"] = str(COLLECTIONS_DIR)
    filled: dict[str, str] = {}
    deadline = time.monotonic() + LIST_BUDGET_SECONDS

    while True:
        left = deadline - time.monotonic()
        if left <= 1:
            return {"tags": [], "error": "ansible-playbook --list-tags took too long"}
        cmd = ["ansible-playbook", rel_path, "--list-tags"]
        if filled:
            cmd += ["-e", json.dumps(filled)]
        try:
            result = subprocess.run(cmd, cwd=WORKSPACE_DIR, env=env, capture_output=True, text=True, timeout=left)
        except (subprocess.TimeoutExpired, OSError) as exc:
            return {"tags": [], "error": str(exc)}
        output = result.stdout + result.stderr
        if result.returncode == 0:
            break
        missing = UNDEFINED_RE.search(output)
        if not missing or missing.group(1) in filled or len(filled) >= MAX_FILLED:
            return {"tags": [], "error": output.strip()[-1000:] or "ansible-playbook --list-tags failed"}
        filled[missing.group(1)] = "all"

    tags = set()
    for match in TAG_LINE_RE.finditer(output):
        for tag in match.group(1).split(","):
            tag = tag.strip()
            if tag:
                tags.add(tag)
    return {"tags": sorted(tags), "error": None}


def list_hosts(rel_path: str) -> list[str] | None:
    """The hosts a playbook's plays target, from `ansible-playbook --list-hosts` (reads the inventory,
    connects to nothing). None when ansible cannot work it out, e.g. `hosts: "{{ target }}"`."""
    from app.services import inventory

    env = os.environ.copy()
    env["ANSIBLE_COLLECTIONS_PATH"] = str(COLLECTIONS_DIR)
    cmd = ["ansible-playbook", rel_path, "--list-hosts"]
    root = inventory._inventory_root()
    if root is not None and root.exists():
        cmd += ["-i", str(root)]
    try:
        result = subprocess.run(cmd, cwd=WORKSPACE_DIR, env=env, capture_output=True, text=True, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode != 0:
        return None
    return parse_hosts(result.stdout)


def parse_hosts(output: str) -> list[str]:
    """Every host listed under a play's "hosts (N):" line, in first-seen order. A list ends at a
    blank line or at any line that is not a single name (the next play, TASK TAGS, ...)."""
    hosts: list[str] = []
    in_list = False
    for line in output.splitlines():
        if HOSTS_HEAD_RE.match(line):
            in_list = True
            continue
        name = line.strip()
        if not name or " " in name or name.endswith(":") or "\t" in name:
            in_list = False
            continue
        if in_list and name not in hosts:
            hosts.append(name)
    return hosts


def limit_choices(targets: list[str] | None) -> dict:
    """What the Limit picker offers for a playbook: {"hosts", "groups", "known"}. Groups are the ones
    whose hosts all sit inside the playbook's targets. Unknown targets (None) offer the whole inventory."""
    from app.services import inventory

    if targets is None:
        return {"hosts": inventory.list_hosts(), "groups": [], "known": False}
    wanted = set(targets)
    groups = [
        g for g, members in sorted(inventory.group_members().items())
        if g not in ("all", "ungrouped") and members and set(members) <= wanted and set(members) != wanted
    ]
    return {"hosts": sorted(wanted), "groups": groups, "known": True}


def refresh_cache(playbooks: list[dict]) -> str | None:
    """Recompute and persist tags for every playbook. Called after the workspace changes —
    keeps dashboard loads fast (no per-request subprocess calls).

    Best-effort: a failure writing the cache file doesn't mean the save
    failed (the files were saved) — return a warning string instead of raising.
    """
    cache = {pb["rel_path"]: {**list_tags(pb["rel_path"]), "hosts": list_hosts(pb["rel_path"])} for pb in playbooks}
    try:
        CACHE_PATH.write_text(json.dumps(cache))
    except OSError as exc:
        return f"WARNING: could not write playbook tag cache: {exc}"
    return None


def cache_is_current(playbooks: list[dict]) -> bool:
    """False when the saved cache misses a playbook or predates the hosts field, so a refresh is due."""
    cache = load_cache()
    return all(pb["rel_path"] in cache and "hosts" in cache[pb["rel_path"]] for pb in playbooks)


def load_cache() -> dict:
    if not CACHE_PATH.exists():
        return {}
    try:
        return json.loads(CACHE_PATH.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


def _tag_list(value) -> list[str]:
    if isinstance(value, str):
        return [t.strip() for t in value.split(",") if t.strip()]
    if isinstance(value, list):
        return [str(t).strip() for t in value if str(t).strip()]
    return []


def task_outline(text: str) -> list[dict]:
    """The named tasks of a playbook, read from its text (no ansible, nothing connects): [{name, tags}] in
    order, with the tags a play and its blocks pass down. Handlers are left out (they run only when
    notified), as are tasks without a name, with a templated name, or inside roles and includes."""
    try:
        plays = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    out: list[dict] = []

    def walk(tasks, inherited):
        for task in tasks if isinstance(tasks, list) else []:
            if not isinstance(task, dict):
                continue
            tags = inherited + [t for t in _tag_list(task.get("tags")) if t not in inherited]
            for key in ("block", "rescue", "always"):
                if key in task:
                    walk(task[key], tags)
            name = task.get("name")
            if "block" not in task and isinstance(name, str) and name.strip() and "{{" not in name:
                out.append({"name": name.strip(), "tags": tags})

    for play in plays if isinstance(plays, list) else []:
        if isinstance(play, dict):
            for key in ("pre_tasks", "tasks", "post_tasks"):
                walk(play.get(key), _tag_list(play.get("tags")))
    return out


TASK_RE = re.compile(r"^TASK \[(.*?)\]", re.M)
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def ran_task_names(log: str) -> set[str]:
    """Names of the tasks a run started, from its log."""
    return {m.group(1).strip() for m in TASK_RE.finditer(ANSI_RE.sub("", log))}
