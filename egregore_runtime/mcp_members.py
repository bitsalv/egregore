"""Members a hosted MCP server may act for.

One Egregore instance can serve several teammates when an authenticating
gateway (for example an OAuth proxy) tells the server who is calling. Each
member gets their own identity state, kept beside the instance and never
committed:

    .egregore/mcp/members/<github-login>/.egregore-state.json
    .egregore/mcp/members/<github-login>/egregore.json -> ../../../../egregore.json

The member directory is resolved with the ordinary ``LocalIdentityResolver``,
so ids are minted, migrated and persisted exactly as for a local install, and
the org's own admin and removal rules (``egregore.json``) apply to the member's
GitHub alias. Copying the ids from a member's own ``.egregore-state.json`` keeps
their authorship identical across their local install and the server.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .identity import LocalIdentityResolver

_LOGIN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,38})$")
_STATE_KEYS = ("account_id", "actor_id", "membership_id", "person_id", "email", "role")


class MemberError(ValueError):
    """A member login or directory entry is invalid or unknown."""


def normalize_login(login: str) -> str:
    value = (login or "").strip().lower()
    if not _LOGIN.match(value):
        raise MemberError(f"not a GitHub login: {login!r}")
    return value


def members_root(root: Path) -> Path:
    return Path(root) / ".egregore" / "mcp" / "members"


def member_dir(root: Path, login: str) -> Path:
    return members_root(root) / normalize_login(login)


def resolver_for(root: Path, login: str) -> LocalIdentityResolver:
    """Identity resolver for a registered member; unknown logins are refused."""
    directory = member_dir(root, login)
    if not (directory / ".egregore-state.json").is_file():
        raise MemberError(f"{normalize_login(login)} is not a registered MCP member")
    return LocalIdentityResolver(directory)


def add_member(root: Path, login: str, *, display_name: str | None = None, **ids: str | None) -> dict[str, Any]:
    """Register (or update) a member. Missing ids are minted on first use."""
    root = Path(root)
    if not (root / "egregore.json").is_file():
        raise MemberError(f"no egregore.json in {root}")
    name = normalize_login(login)
    directory = members_root(root) / name
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    link = directory / "egregore.json"
    if not link.exists():
        link.symlink_to(os.path.relpath(root / "egregore.json", directory))
    state_path = directory / ".egregore-state.json"
    state: dict[str, Any] = {}
    if state_path.is_file():
        state = json.loads(state_path.read_text(encoding="utf-8"))
    state.update({
        "github_username": name,
        "display_name": display_name or state.get("display_name") or name,
        "membership_status": "active",
        "onboarding_complete": True,
    })
    for key in _STATE_KEYS:
        if ids.get(key):
            state[key] = ids[key]
    tmp = state_path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(state_path)
    return {"login": name, "display_name": state["display_name"], "path": str(state_path)}


def remove_member(root: Path, login: str) -> bool:
    directory = member_dir(root, login)
    if not directory.is_dir():
        return False
    for child in directory.iterdir():
        child.unlink()
    directory.rmdir()
    return True


def list_members(root: Path) -> list[dict[str, Any]]:
    base = members_root(root)
    rows = []
    for directory in sorted(base.iterdir()) if base.is_dir() else ():
        state_path = directory / ".egregore-state.json"
        if not state_path.is_file():
            continue
        state = json.loads(state_path.read_text(encoding="utf-8"))
        rows.append({
            "login": directory.name,
            "display_name": state.get("display_name"),
            "actor_id": state.get("actor_id"),
        })
    return rows
