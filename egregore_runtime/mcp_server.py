"""Model Context Protocol server over the Egregore Runtime.

Exposes shared memory (search, sources, handoffs, questions, quests, todos) and
its capture workflows (reflect, handoff, ask, answer, contribute, todos) as MCP
tools, so any MCP client can work from the same memory as the terminal agents.

Two transports, standard library only:

* ``stdio``: newline-delimited JSON-RPC for local clients (Claude Desktop,
  Cursor, ...). Acts as this installation's own member, or ``--member``.
* ``http``: stateless Streamable HTTP on ``POST /mcp`` for a hosted instance.
  It never authenticates people itself: an authenticating gateway in front of
  it (an OAuth proxy) forwards each request with the shared gateway token and
  the caller's GitHub login in ``X-Egregore-Member``. The login must be a
  registered member (see ``mcp_members``). Bind it to localhost and expose it
  only through the gateway.

Every call builds a Runtime for the calling member, so authorization, held
material, writeback receipts and git trailers are exactly those of the
corresponding CLI surfaces.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import re
import sys
import threading
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from . import held
from .artifacts import parse_canonical_markdown
from .contracts import Permission
from .mcp_members import MemberError, add_member, list_members, remove_member, resolver_for
from .policy import action_for, allows, check
from .runtime import EgregoreRuntime, local_runtime, runtime_root

PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
SERVER_INFO = {"name": "egregore", "title": "Egregore shared memory", "version": "1.0.0"}
MAX_BODY_BYTES = 1_000_000
HARNESS = "mcp"

INSTRUCTIONS = """Egregore is this organization's shared memory: decisions, findings, patterns,
handoffs between teammates, open questions, quests (long-running explorations) and todos,
written by people and their agents and kept in a Git repository the organization owns.

- To answer a question from memory: call search, then open the most relevant paths and cite them
  (memory/... paths). Prefer what the sources say over guessing.
- At the start of a session, check handoffs (to_me) and pending_questions for work waiting on the user.
- Capture with reflect (a decision, finding or pattern worth keeping), handoff (pass work or context
  to a teammate), ask (leave a question for a teammate), quest_contribute and todo_add.
- Writes are shared with the whole organization and committed to its memory: unless the user
  explicitly asked to save, show them what you are about to write first. Never store credentials,
  payment data or personal contact details."""


class ToolError(Exception):
    """A failure whose message is safe and useful to show to the agent."""


@dataclass(frozen=True)
class Tool:
    name: str
    title: str
    description: str
    schema: dict[str, Any]
    handler: Callable[["Call", dict[str, Any]], Any]
    writes: bool = False
    destructive: bool = False

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.schema,
            "annotations": {
                "title": self.title,
                "readOnlyHint": not self.writes,
                "destructiveHint": self.destructive,
                "idempotentHint": not self.writes,
                "openWorldHint": False,
            },
        }


@dataclass
class Call:
    """One tool invocation, bound to the calling member's Runtime."""

    root: Path
    runtime: EgregoreRuntime
    actor: Any
    member: str | None

    @property
    def memory(self) -> Path:
        return self.runtime.canonical_root

    def read_decision(self):
        return self.runtime.authorize(self.actor, Permission.READ)

    def visible(self, value: Any, *, paths: tuple[str, ...] = (), each: tuple[str, str] | None = None) -> Any:
        shown = held.shown(self.read_decision(), value, root=self.memory, paths=paths, each=each)
        if shown is None:
            raise ToolError("This result names material held from you, so it is not shown.")
        return shown

    def require(self, permission: Permission, resource: str, canonical_path: str | None = None):
        decision = self.runtime.authorize(self.actor, permission, (resource,))
        if not decision.allowed:
            raise ToolError("; ".join(decision.reasons) or f"{permission.value} denied")
        if canonical_path is None:
            return decision, None
        verdict = check(decision, canonical_path, action_for(decision.permission), root=self.memory)
        if not verdict.allowed:
            raise ToolError("that path is outside your authorized scope")
        return decision, verdict.resolved

    def episode(self, token: str | None) -> tuple[str, str]:
        """(episode id, token): investigation state is scoped to the member and the token."""
        token = token if token and re.fullmatch(r"[A-Za-z0-9_-]{8,64}", token) else uuid.uuid4().hex
        return f"mcp:{self.member or 'local'}:{token}", token


# ---------------------------------------------------------------------------
# Schema helpers

def _obj(properties: dict[str, Any], required: tuple[str, ...] = ()) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties, "additionalProperties": False}
    if required:
        schema["required"] = list(required)
    return schema


def _str(description: str, **extra: Any) -> dict[str, Any]:
    return {"type": "string", "description": description, **extra}


_DATE = {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}$", "description": "YYYY-MM-DD"}
_EPISODE = _str("Continuation token returned by an earlier search/open; reuse it to continue a cursor.")


def _receipt(receipt) -> dict[str, Any]:
    return {
        "status": receipt.status.value,
        "artifact_id": receipt.artifact.artifact_id,
        "canonical_path": "memory/" + receipt.artifact.canonical_path.removeprefix("memory/"),
        "git_revision": receipt.git_revision,
        "warnings": list(receipt.warnings),
    }


def _text(value: Any, field: str, limit: int) -> str:
    text = value if isinstance(value, str) else ""
    if not text.strip():
        raise ToolError(f"{field} must not be empty")
    if len(text) > limit:
        raise ToolError(f"{field} is longer than {limit} characters")
    return text


def _one_line(value: Any, field: str, limit: int = 200) -> str:
    return " ".join(_text(value, field, limit).split())


def _slugify(text: str, limit: int = 50) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:limit].strip("-") or "untitled"


# ---------------------------------------------------------------------------
# Read tools

def _investigate(call: Call, request: dict[str, Any], token: str | None) -> dict[str, Any]:
    episode_id, token = call.episode(token)
    response = call.runtime.investigate(call.actor, request, episode_id=episode_id, origin="mcp")
    if not response.get("ok"):
        raise ToolError(f"{response.get('error_code', 'error')}: {response.get('error', 'request failed')}")
    return {"episode": token, **response["result"]}


def _search(call: Call, args: dict[str, Any]) -> Any:
    if args.get("cursor"):
        request: dict[str, Any] = {"operation": "discover", "cursor": args["cursor"]}
        return _investigate(call, request, args.get("episode"))
    request = {"operation": "discover", "query": args.get("query", "")}
    for key in ("kind", "after", "before", "recent_days", "prefix", "artifact_type", "limit"):
        if args.get(key) is not None:
            request[key] = args[key]
    try:
        return _investigate(call, request, args.get("episode"))
    except ToolError as error:
        # Ranked search needs the local index; literal matching reads memory directly.
        if "kind" in args or "backend_error" not in str(error) or not request["query"].strip():
            raise
        result = _investigate(call, {**request, "kind": "literal"}, args.get("episode"))
        result.setdefault("warnings", []).append("ranked search unavailable; fell back to literal matching")
        return result


def _open(call: Call, args: dict[str, Any]) -> Any:
    paths = args.get("paths") or ([args["path"]] if args.get("path") else [])
    if not paths:
        raise ToolError("give path or paths")
    request: dict[str, Any] = (
        {"operation": "open", "path": paths[0]} if len(paths) == 1
        else {"operation": "open_many", "paths": paths}
    )
    if args.get("offset") is not None:
        request["offset"] = args["offset"]
    return _investigate(call, request, args.get("episode"))


def _handoffs(call: Call, args: dict[str, Any]) -> Any:
    from .handoff_lookup import HandoffLookupService

    service = HandoffLookupService(call.runtime, call.root)
    records = service.query(
        call.actor,
        addressed_to="me" if args.get("to_me") else args.get("addressed_to"),
        sent_by="me" if args.get("from_me") else args.get("sent_by"),
        status_filter=args.get("status", "any"),
        order=args.get("order", "newest"),
        limit=args.get("limit", 10),
    )
    decision = call.read_decision()
    rows = [asdict(record) for record in records
            if allows(decision, "memory/" + record.canonical_path.removeprefix("memory/"), root=call.memory)]
    return call.visible({"handoffs": rows}, each=("handoffs", "canonical_path"))


def _pending_questions(call: Call, args: dict[str, Any]) -> Any:
    from .questions import CanonicalQuestionService

    rows = CanonicalQuestionService(call.runtime, call.memory).pending(call.actor, limit=args.get("limit", 20))
    return call.visible({"questions": [row.to_dict() for row in rows]}, each=("questions", "canonical_path"))


def _quest_service(call: Call):
    from .quests import CanonicalQuestService

    return CanonicalQuestService(memory_root=call.memory, write_document=call.runtime.write_document)


def _quest_row(snapshot, *, detail: bool = False) -> dict[str, Any]:
    row = {
        "slug": snapshot.slug,
        "title": snapshot.title,
        "status": snapshot.status,
        "projects": list(snapshot.projects),
        "started": snapshot.started,
        "started_by": snapshot.started_by,
        "priority": snapshot.priority,
        "completed": snapshot.completed,
        "canonical_path": f"memory/quests/{snapshot.slug}.md",
    }
    if detail:
        row["body"] = snapshot.body
    return row


def _quests(call: Call, args: dict[str, Any]) -> Any:
    service = _quest_service(call)
    if args.get("slug"):
        decision, source = call.require(
            Permission.READ, f"quest:{args['slug']}", service.canonical_path(args["slug"]))
        row = _quest_row(service.read(call.actor, args["slug"], source=source), detail=True)
        return call.visible({"quest": row}, paths=(row["canonical_path"],))
    decision, _ = call.require(Permission.READ, "quests")
    rows = [_quest_row(snapshot) for snapshot in
            service.list(call.actor, include_completed=bool(args.get("include_completed")), decision=decision)]
    return call.visible({"quests": rows}, each=("quests", "canonical_path"))


def _todo_service(call: Call):
    from .todos import CanonicalTodoService

    person = call.actor.actor.display_name.casefold().replace(" ", "-")
    return CanonicalTodoService(memory_root=call.memory, write_document=call.runtime.write_document), person


def _todos(call: Call, args: dict[str, Any]) -> Any:
    service, me = _todo_service(call)
    person = args.get("person") or me
    _, source = call.require(Permission.READ, f"todos:{person}", service.canonical_path(person))
    snapshot = service.read(person, source=source)
    rows = list(snapshot.todos)
    if not args.get("include_done"):
        rows = [row for row in rows if row.get("status") in {"open", "blocked", "deferred"}]
    rows.sort(key=lambda row: (int(row.get("priority") or 0), str(row.get("created") or "")), reverse=True)
    return call.visible({"person": snapshot.person, "todos": rows}, paths=(service.canonical_path(person),))


# ---------------------------------------------------------------------------
# Write tools

def _reflect(call: Call, args: dict[str, Any]) -> Any:
    from .knowledge import CanonicalKnowledgeService

    receipt = CanonicalKnowledgeService(call.runtime, call.memory).create(
        call.actor,
        artifact_type=args.get("type", ""),
        title=_one_line(args.get("title"), "title"),
        body=_text(args.get("body"), "body", 50_000),
        topics=tuple(args.get("topics") or ()),
        workstream=args.get("workstream"),
    )
    return call.visible(_receipt(receipt))


def _handoff(call: Call, args: dict[str, Any]) -> Any:
    recipient = _one_line(args.get("to"), "to", 100)
    topic = _one_line(args.get("topic"), "topic")
    body = _text(args.get("body"), "body", 50_000).strip()
    intent = args.get("intent", "action")
    if intent not in {"action", "feedback", "fyi"}:
        raise ToolError("intent must be action, feedback or fyi")
    author = _slugify(call.member or call.actor.actor.aliases.get("github.username")
                      or call.actor.actor.display_name, 40)
    now = datetime.now(UTC)
    stem = f"handoffs/{now:%Y-%m}/{now:%d}-{author}-{_slugify(topic)}"
    relative = f"{stem}.md"
    for n in range(2, 100):
        if not (call.memory / relative).exists():
            break
        relative = f"{stem}-{n}.md"
    else:
        raise ToolError("too many handoffs with this topic today")
    _, _ = call.require(Permission.WRITE, "handoffs", "memory/" + relative)
    # The same frontmatter contract bin/handoff-run.sh gives every persisted handoff.
    markdown = "\n".join([
        "---",
        "capture_schema: egregore-capture/v1",
        "capture_mode: addressed",
        "kind: addressed",
        f"from: {author}",
        f"addressed_to: {recipient}",
        f"date: {now:%Y-%m-%d}",
        f"topic: {topic}",
        f"intent: {intent}",
        "content_mode: supplied",
        "---",
        body,
        "",
    ])
    document = parse_canonical_markdown(markdown, canonical_path=relative, default_org_id=call.actor.profile.org_id)
    return call.visible(_receipt(call.runtime.write_document(call.actor, document)))


def _ask(call: Call, args: dict[str, Any]) -> Any:
    from .questions import CanonicalQuestionService

    receipt = CanonicalQuestionService(call.runtime, call.memory).create(
        call.actor,
        sender_alias=call.member or call.actor.actor.display_name,
        recipient_alias=_one_line(args.get("to"), "to", 100),
        recipient_actor_id=None,
        topic=_one_line(args.get("topic"), "topic"),
        question=_text(args.get("question"), "question", 10_000),
    )
    return call.visible(_receipt(receipt))


def _answer(call: Call, args: dict[str, Any]) -> Any:
    from .questions import CanonicalQuestionService

    receipt = CanonicalQuestionService(call.runtime, call.memory).answer(
        call.actor,
        canonical_path=_one_line(args.get("path"), "path", 500),
        answer=_text(args.get("answer"), "answer", 20_000),
        responder_alias=call.member or call.actor.actor.display_name,
    )
    return call.visible(_receipt(receipt))


def _quest_contribute(call: Call, args: dict[str, Any]) -> Any:
    service = _quest_service(call)
    slug = _one_line(args.get("slug"), "slug", 100)
    call.require(Permission.WRITE, f"quest:{slug}", service.canonical_path(slug))
    snapshot, receipt = service.contribute(call.actor, slug=slug, text=_text(args.get("text"), "text", 20_000))
    return call.visible({"quest": _quest_row(snapshot), "writeback": _receipt(receipt)})


def _todo_add(call: Call, args: dict[str, Any]) -> Any:
    service, person = _todo_service(call)
    call.require(Permission.WRITE, f"todos:{person}", service.canonical_path(person))
    row, receipt = service.add(
        call.actor, person=person, text=_one_line(args.get("text"), "text", 500),
        priority=int(args.get("priority") or 0), quest=args.get("quest"))
    return call.visible({"todo": row, "writeback": _receipt(receipt)})


def _todo_close(call: Call, args: dict[str, Any]) -> Any:
    service, person = _todo_service(call)
    call.require(Permission.WRITE, f"todos:{person}", service.canonical_path(person))
    row, receipt = service.transition(
        call.actor, person=person, todo_id=_one_line(args.get("id"), "id", 100),
        status=args.get("status", "done"))
    return call.visible({"todo": row, "writeback": _receipt(receipt)})


TOOLS: tuple[Tool, ...] = (
    Tool("search", "Search memory",
         "Search the organization's shared memory. Returns sources (memory/... paths) with short excerpts; "
         "open them for full text. kind: keyword (default), semantic, hybrid, literal (exact text), filename, "
         "dates. Pass cursor (and the returned episode) to get more results.",
         _obj({
             "query": _str("What to look for"),
             "kind": {"type": "string", "enum": ["keyword", "semantic", "hybrid", "literal", "filename", "dates"]},
             "after": _DATE, "before": _DATE,
             "recent_days": {"type": "integer", "minimum": 1, "maximum": 36500},
             "prefix": _str("Restrict to a memory folder, e.g. memory/knowledge/decisions"),
             "artifact_type": _str("Restrict to an artifact type, e.g. decision, handoff, quest"),
             "limit": {"type": "integer", "minimum": 1, "maximum": 20},
             "cursor": _str("next_cursor from a previous search"),
             "episode": _EPISODE,
         }), _search),
    Tool("open", "Open sources",
         "Read the full text of one or more memory sources found by search (up to 10 paths). "
         "Long sources continue from next_offset.",
         _obj({
             "path": _str("A memory/... path"),
             "paths": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 10},
             "offset": {"type": "integer", "minimum": 0},
             "episode": _EPISODE,
         }), _open),
    Tool("handoffs", "List handoffs",
         "Handoffs between teammates: work, decisions and open threads passed from one person to another. "
         "to_me lists what is waiting for the caller.",
         _obj({
             "to_me": {"type": "boolean"}, "from_me": {"type": "boolean"},
             "addressed_to": _str("Recipient name or GitHub login"),
             "sent_by": _str("Sender name or GitHub login"),
             "status": {"type": "string", "enum": ["any", "open", "unresolved"]},
             "order": {"type": "string", "enum": ["newest", "oldest"]},
             "limit": {"type": "integer", "minimum": 1, "maximum": 50},
         }), _handoffs),
    Tool("pending_questions", "Questions waiting for me",
         "Questions teammates left for the caller that are not answered yet.",
         _obj({"limit": {"type": "integer", "minimum": 1, "maximum": 50}}), _pending_questions),
    Tool("quests", "Quests",
         "Long-running open explorations. Without slug: list active quests. With slug: one quest in full.",
         _obj({"slug": _str("Quest slug"), "include_completed": {"type": "boolean"}}), _quests),
    Tool("todos", "Todos", "A person's todo list (the caller's by default).",
         _obj({"person": _str("Person slug, e.g. anna-rossi"), "include_done": {"type": "boolean"}}), _todos),
    Tool("reflect", "Record a decision, finding or pattern",
         "Preserve knowledge for the organization: a decision (what was decided and why), a finding (something "
         "learned, with evidence) or a pattern (a recurring situation and how to handle it).",
         _obj({
             "type": {"type": "string", "enum": ["decision", "finding", "pattern"]},
             "title": _str("One-line title", maxLength=200),
             "body": _str("Markdown body: context, the point itself, reasoning, sources"),
             "topics": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
             "workstream": _str("Optional workstream name"),
         }, ("type", "title", "body")), _reflect, writes=True),
    Tool("handoff", "Hand off to a teammate",
         "Pass work, decisions and open threads to a teammate (or a future self), so they can continue from "
         "the reasoning. Write it for someone with no context: what, why, state, next steps.",
         _obj({
             "to": _str("Recipient name or GitHub login"),
             "topic": _str("Short topic", maxLength=200),
             "body": _str("Markdown body"),
             "intent": {"type": "string", "enum": ["action", "feedback", "fyi"], "description": "Default action"},
         }, ("to", "topic", "body")), _handoff, writes=True),
    Tool("ask", "Ask a teammate",
         "Leave a question for a teammate; it shows up in their pending questions.",
         _obj({
             "to": _str("Recipient name or GitHub login"),
             "topic": _str("Short topic", maxLength=200),
             "question": _str("The question, with enough context to answer it"),
         }, ("to", "topic", "question")), _ask, writes=True),
    Tool("answer", "Answer a question",
         "Answer a pending question addressed to the caller.",
         _obj({"path": _str("canonical_path of the question"), "answer": _str("The answer")},
              ("path", "answer")), _answer, writes=True),
    Tool("quest_contribute", "Contribute to a quest",
         "Add a contribution (finding, idea, progress) to an active quest.",
         _obj({"slug": _str("Quest slug"), "text": _str("The contribution")}, ("slug", "text")),
         _quest_contribute, writes=True),
    Tool("todo_add", "Add a todo", "Add a todo to the caller's own list.",
         _obj({
             "text": _str("The todo", maxLength=500),
             "priority": {"type": "integer", "minimum": 0, "maximum": 3},
             "quest": _str("Related quest slug"),
         }, ("text",)), _todo_add, writes=True),
    Tool("todo_close", "Close a todo", "Mark one of the caller's todos done or cancelled.",
         _obj({"id": _str("Todo id"), "status": {"type": "string", "enum": ["done", "cancelled"]}}, ("id",)),
         _todo_close, writes=True),
)


# ---------------------------------------------------------------------------
# Protocol

class EgregoreMcp:
    """JSON-RPC handling for MCP; transport-independent."""

    def __init__(self, root: Path, *, push_remote: bool = True) -> None:
        self.root = runtime_root(root)
        self.push_remote = push_remote
        self.tools = {tool.name: tool for tool in TOOLS}
        # Writes commit to one memory repository; serialize them.
        self._write_lock = threading.Lock()

    def call_for(self, member: str | None) -> Call:
        if member is None:
            runtime = local_runtime(self.root, push_remote=self.push_remote)
        else:
            # Member calls never borrow the host installation's identity, so the
            # observers that resolve Local identity during composition stay off.
            runtime = local_runtime(self.root, push_remote=self.push_remote,
                                    identity=resolver_for(self.root, member), observers=())
        actor = runtime.resolve_actor(session_id=f"mcp_{uuid.uuid4().hex}", harness=HARNESS)
        return Call(self.root, runtime, actor, member)

    def handle(self, message: Any, *, member: str | None) -> Any:
        if isinstance(message, list):
            replies = [reply for item in message if (reply := self.handle(item, member=member)) is not None]
            return replies or None
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or "method" not in message:
            return _error(message.get("id") if isinstance(message, dict) else None, -32600, "Invalid Request")
        method, params, request_id = message["method"], message.get("params") or {}, message.get("id")
        if "id" not in message:
            return None  # notification (initialized, cancelled, ...): nothing to answer
        try:
            if method == "initialize":
                requested = params.get("protocolVersion")
                version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
                return _result(request_id, {
                    "protocolVersion": version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": SERVER_INFO,
                    "instructions": INSTRUCTIONS,
                })
            if method == "ping":
                return _result(request_id, {})
            if method == "tools/list":
                return _result(request_id, {"tools": [tool.describe() for tool in TOOLS]})
            if method == "tools/call":
                return _result(request_id, self.call_tool(params.get("name"), params.get("arguments") or {}, member))
            return _error(request_id, -32601, f"Method not found: {method}")
        except MemberError as error:
            return _error(request_id, -32001, str(error))

    def call_tool(self, name: Any, arguments: Any, member: str | None) -> dict[str, Any]:
        tool = self.tools.get(name) if isinstance(name, str) else None
        if tool is None:
            return _tool_error(f"Unknown tool: {name}")
        if not isinstance(arguments, dict):
            return _tool_error("arguments must be an object")
        unknown = set(arguments) - set(tool.schema["properties"])
        if unknown:
            return _tool_error(f"Unknown argument(s): {', '.join(sorted(unknown))}")
        missing = [key for key in tool.schema.get("required", ()) if key not in arguments]
        if missing:
            return _tool_error(f"Missing argument(s): {', '.join(missing)}")
        call = self.call_for(member)
        try:
            if tool.writes:
                with self._write_lock, _provenance(call.actor.session_id):
                    value = tool.handler(call, arguments)
            else:
                value = tool.handler(call, arguments)
        except MemberError:
            raise
        except (ToolError, ValueError, PermissionError) as error:
            return _tool_error(str(error) or type(error).__name__)
        except Exception as error:  # noqa: BLE001 - report, never leak a traceback to the client
            from .errors import EgregoreRuntimeError
            if isinstance(error, EgregoreRuntimeError):
                return _tool_error(str(error))
            print(f"egregore mcp: {name} failed: {type(error).__name__}: {error}", file=sys.stderr)
            return _tool_error("Internal error; the operation did not complete.")
        text = json.dumps(value, ensure_ascii=False, indent=2, default=str)
        result: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": False}
        if isinstance(value, dict):
            result["structuredContent"] = json.loads(text)
        return result


@contextmanager
def _provenance(session_id: str):
    """Commit trailers (Egregore-Session, Egregore-Harness) are read from the environment; give each
    capture its own. Only used under the write lock, so no other write sees these values."""
    saved = {key: os.environ.get(key) for key in ("EGREGORE_SESSION_ID", "EGREGORE_RUNTIME")}
    os.environ["EGREGORE_SESSION_ID"], os.environ["EGREGORE_RUNTIME"] = session_id, HARNESS
    try:
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _tool_error(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


# ---------------------------------------------------------------------------
# Transports

def serve_stdio(server: EgregoreMcp, *, member: str | None, stdin=None, stdout=None) -> None:
    stdin, stdout = stdin or sys.stdin, stdout or sys.stdout
    for line in stdin:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            reply: Any = _error(None, -32700, "Parse error")
        else:
            reply = server.handle(message, member=member)
        if reply is not None:
            stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
            stdout.flush()


def make_http_server(server: EgregoreMcp, *, host: str, port: int, gateway_token: str) -> ThreadingHTTPServer:
    if len(gateway_token) < 32:
        raise ValueError("the gateway token must be at least 32 characters")
    expected = f"Bearer {gateway_token}".encode()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "egregore-mcp"

        def log_message(self, fmt: str, *args: Any) -> None:  # requests carry no secrets in the line
            sys.stderr.write("egregore mcp: " + (fmt % args) + "\n")

        def _send(self, status: int, payload: Any = None, headers: dict[str, str] | None = None) -> None:
            body = b"" if payload is None else json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(status)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _refuse_method(self) -> None:
            self._send(405, _error(None, -32000, "Method not allowed"), {"Allow": "POST"})

        do_GET = do_DELETE = do_PUT = _refuse_method

        def do_POST(self) -> None:
            if self.path.split("?", 1)[0] != "/mcp":
                return self._send(404, _error(None, -32000, "Not found"))
            # Browsers send Origin; the gateway does not. Refuse browser-originated calls outright.
            if self.headers.get("Origin"):
                return self._send(403, _error(None, -32000, "Origin not allowed"))
            supplied = (self.headers.get("Authorization") or "").encode()
            if not hmac.compare_digest(supplied, expected):
                return self._send(401, _error(None, -32000, "Unauthorized"))
            member = self.headers.get("X-Egregore-Member") or ""
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY_BYTES:
                return self._send(413 if length > MAX_BODY_BYTES else 400, _error(None, -32600, "Bad body size"))
            try:
                message = json.loads(self.rfile.read(length))
            except json.JSONDecodeError:
                return self._send(400, _error(None, -32700, "Parse error"))
            try:
                resolver_for(server.root, member)  # refuse unknown members before doing any work
            except MemberError as error:
                return self._send(403, _error(None, -32001, str(error)))
            reply = server.handle(message, member=member)
            if reply is None:
                return self._send(202)
            self._send(200, reply)

    return ThreadingHTTPServer((host, port), Handler)


# ---------------------------------------------------------------------------
# CLI

def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="egregore-mcp", description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)

    stdio = commands.add_parser("stdio", help="serve MCP over stdin/stdout")
    stdio.add_argument("--member", help="act as this registered member instead of the local installation")
    stdio.add_argument("--no-push", action="store_true", help="commit captures locally without pushing")

    http = commands.add_parser("http", help="serve stateless Streamable HTTP behind an authenticating gateway")
    http.add_argument("--host", default="127.0.0.1")
    http.add_argument("--port", type=int, default=8765)
    http.add_argument("--no-push", action="store_true")

    members = commands.add_parser("members", help="manage the members a hosted server may act for")
    member_commands = members.add_subparsers(dest="members_command", required=True)
    add = member_commands.add_parser("add")
    add.add_argument("login", help="GitHub login")
    add.add_argument("--display-name")
    for key in ("account-id", "actor-id", "membership-id", "person-id"):
        add.add_argument(f"--{key}", help="copy from the member's own .egregore-state.json to keep authorship")
    remove = member_commands.add_parser("remove")
    remove.add_argument("login")
    member_commands.add_parser("list")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    root = runtime_root()
    try:
        if args.command == "members":
            if args.members_command == "add":
                ids = {key: getattr(args, key) for key in ("account_id", "actor_id", "membership_id", "person_id")}
                print(json.dumps(add_member(root, args.login, display_name=args.display_name, **ids)))
            elif args.members_command == "remove":
                if not remove_member(root, args.login):
                    print(f"egregore mcp: {args.login} is not a member", file=sys.stderr)
                    return 1
            else:
                print(json.dumps({"members": list_members(root)}, indent=2))
            return 0
        server = EgregoreMcp(root, push_remote=not args.no_push)
        if args.command == "stdio":
            if args.member:
                resolver_for(root, args.member)
            serve_stdio(server, member=args.member)
            return 0
        token = os.environ.get("EGREGORE_MCP_GATEWAY_TOKEN", "")
        httpd = make_http_server(server, host=args.host, port=args.port, gateway_token=token)
        print(f"egregore mcp: serving http://{args.host}:{httpd.server_address[1]}/mcp", file=sys.stderr)
        httpd.serve_forever()
        return 0
    except (MemberError, ValueError) as error:
        print(f"egregore mcp: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
