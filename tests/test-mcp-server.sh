#!/usr/bin/env bash
# MCP server contract: tools act through the real Runtime as the calling member,
# captures are committed and pushed with member authorship, and the HTTP
# transport refuses anything that does not come through the gateway.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
FIXTURE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/mcp-server-XXXXXX")"
FIXTURE_DIR="$(cd "$FIXTURE_DIR" && pwd -P)"
trap 'rm -rf "$FIXTURE_DIR"' EXIT
INSTANCE_DIR="$FIXTURE_DIR/instance"
MEMORY_DIR="$INSTANCE_DIR/memory"
ORIGIN_DIR="$FIXTURE_DIR/memory-origin.git"
mkdir -p "$INSTANCE_DIR/bin" "$MEMORY_DIR" "$FIXTURE_DIR/fake-bin"
cp "$ROOT_DIR/bin/mcp.sh" "$ROOT_DIR/bin/quest.sh" "$ROOT_DIR/bin/session-id.sh" "$INSTANCE_DIR/bin/"
cp -R "$ROOT_DIR/egregore_runtime" "$INSTANCE_DIR/egregore_runtime"
export PYTHONPATH=""

# Same fixture adapter as tests/test-artifact-writeback.sh: the disposable
# memory repository may push to a local bare origin.
python3 - "$INSTANCE_DIR" "$MEMORY_DIR" <<'PY'
import sys
from pathlib import Path

root, memory = map(Path, sys.argv[1:])
(root / "sitecustomize.py").write_text(f'''from pathlib import Path
from egregore_runtime.sync import LocalGitSyncTransport

_fixture_memory = Path({str(memory.resolve())!r})
_production_init = LocalGitSyncTransport.__init__

def _fixture_init(self, repository, *, push_remote=True, allow_local_transport=False):
    if Path(repository).resolve() != _fixture_memory:
        raise ValueError("fixture transport selected a non-fixture repository")
    _production_init(self, repository, push_remote=push_remote, allow_local_transport=True)

LocalGitSyncTransport.__init__ = _fixture_init
''')
PY

export PYTHONDONTWRITEBYTECODE=1
export EGREGORE_ROOT="$INSTANCE_DIR"
export EGREGORE_NO_TELEMETRY=1
export EGREGORE_TELEMETRY_DIR="$FIXTURE_DIR/telemetry"
export EGREGORE_QMD_RUNTIME_DIR="$FIXTURE_DIR/qmd"
export EGREGORE_RUNTIME_ROOT="$FIXTURE_DIR/runtime"
export EGREGORE_QMD_PERSISTENT=0
export EGREGORE_SEARCH_NO_WARM=1
export EGREGORE_QMD_BIN="$FIXTURE_DIR/fake-bin/qmd"
export EGREGORE_SESSION_ID="session-mcp-fixture"
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL="/dev/null"
export GIT_ALLOW_PROTOCOL="file"
export GIT_TERMINAL_PROMPT=0
export HOME="$FIXTURE_DIR/home"
mkdir -p "$HOME"
unset CODEX_THREAD_ID EGREGORE_EPISODE_ID EGREGORE_NATIVE_SESSION_ID 2>/dev/null || true
cat > "$EGREGORE_QMD_BIN" <<'SH'
#!/usr/bin/env bash
echo 'fixture: retrieval unavailable offline' >&2
exit 1
SH
chmod +x "$EGREGORE_QMD_BIN"
cat > "$INSTANCE_DIR/egregore.json" <<'JSON'
{"mode":"local","org_id":"org-mcp-fixture","org_name":"MCP fixture","slug":"mcp-fixture"}
JSON
cat > "$INSTANCE_DIR/.egregore-state.json" <<'JSON'
{"account_id":"account-host","actor_id":"actor-host","membership_id":"membership-host","display_name":"Host owner","github_username":"host-owner","membership_status":"active","onboarding_complete":true}
JSON
printf 'session-mcp-fixture\n' > "$INSTANCE_DIR/.egregore-session-id"

git init --quiet "$MEMORY_DIR"
git -C "$MEMORY_DIR" config user.name 'Fixture host'
git -C "$MEMORY_DIR" config user.email 'host@example.test'
mkdir -p "$MEMORY_DIR/knowledge/decisions" "$MEMORY_DIR/people"
cat > "$MEMORY_DIR/knowledge/decisions/2026-01-10-pricing-tiers.md" <<'MD'
---
title: Pricing tiers
date: 2026-01-10
author: host-owner
---
# Pricing tiers

We keep three tiers. Enterprise includes single sign-on and audit logs.
MD
printf '# Anna Rossi\n\nGitHub: anna\n' > "$MEMORY_DIR/people/anna.md"
printf '# Marco Bianchi\n\nGitHub: marco\n' > "$MEMORY_DIR/people/marco.md"
git -C "$MEMORY_DIR" add -A
git -C "$MEMORY_DIR" commit --quiet -m 'Seed fixture'
git -C "$MEMORY_DIR" branch -M main
git init --bare --quiet "$ORIGIN_DIR"
git -C "$MEMORY_DIR" remote add origin "$ORIGIN_DIR"
git -C "$MEMORY_DIR" push --quiet -u origin main

# Members: anna keeps the ids of her own install; marco gets minted ones.
bash "$INSTANCE_DIR/bin/mcp.sh" members add anna --display-name 'Anna Rossi' \
  --account-id account-anna --actor-id actor-anna --membership-id membership-anna >/dev/null
bash "$INSTANCE_DIR/bin/mcp.sh" members add marco --display-name 'Marco Bianchi' >/dev/null
bash "$INSTANCE_DIR/bin/mcp.sh" members list | jq -e '[.members[].login] == ["anna","marco"]' >/dev/null
[ "$(stat -f %Lp "$INSTANCE_DIR/.egregore/mcp/members/anna/.egregore-state.json" 2>/dev/null \
  || stat -c %a "$INSTANCE_DIR/.egregore/mcp/members/anna/.egregore-state.json")" = 600 ]
if bash "$INSTANCE_DIR/bin/mcp.sh" members add 'not a login' 2>/dev/null; then
  echo 'FAIL: invalid login accepted' >&2; exit 1
fi

# A quest to contribute to, created by the host through the existing CLI.
EGREGORE_NO_PUSH=1 bash "$INSTANCE_DIR/bin/quest.sh" new --title 'Onboarding redesign' \
  --question 'How do we halve time to first value?' --slug onboarding-redesign >/dev/null

cd "$INSTANCE_DIR"
PYTHONPATH="$INSTANCE_DIR" python3 - "$INSTANCE_DIR" "$ORIGIN_DIR" <<'PY'
import io
import json
import os
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

from egregore_runtime.mcp_server import EgregoreMcp, make_http_server, serve_stdio

root, origin = Path(sys.argv[1]), Path(sys.argv[2])
memory = root / "memory"
server = EgregoreMcp(root, push_remote=True)
ids = iter(range(1, 10_000))


def rpc(method, params=None, *, member="anna"):
    return server.handle({"jsonrpc": "2.0", "id": next(ids), "method": method, "params": params or {}}, member=member)


def tool(name, arguments=None, *, member="anna", ok=True):
    reply = rpc("tools/call", {"name": name, "arguments": arguments or {}}, member=member)
    assert "result" in reply, reply
    result = reply["result"]
    assert result["isError"] is (not ok), (name, result)
    return result.get("structuredContent") if ok else result["content"][0]["text"]


def frontmatter(relative):
    text = (memory / relative.removeprefix("memory/")).read_text()
    return text.split("---", 2)[1]


def last_commit():
    return subprocess.run(["git", "-C", str(memory), "log", "-1", "--format=%B"],
                          capture_output=True, text=True, check=True).stdout


def assert_pushed():
    local = subprocess.run(["git", "-C", str(memory), "rev-parse", "HEAD"], capture_output=True, text=True).stdout
    remote = subprocess.run(["git", "--git-dir", str(origin), "rev-parse", "main"], capture_output=True, text=True).stdout
    assert local == remote, "capture was not pushed"


# Protocol basics.
init = rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t"}})
assert init["result"]["protocolVersion"] == "2025-06-18"
assert "Egregore" in init["result"]["instructions"]
assert rpc("initialize", {"protocolVersion": "1999-01-01"})["result"]["protocolVersion"] == "2025-11-25"
assert server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}, member="anna") is None
assert rpc("nope")["error"]["code"] == -32601
names = {t["name"] for t in rpc("tools/list")["result"]["tools"]}
assert names == {"search", "open", "handoffs", "pending_questions", "quests", "todos", "reflect", "handoff",
                 "ask", "answer", "quest_contribute", "todo_add", "todo_close"}, names
tools = {t["name"]: t for t in rpc("tools/list")["result"]["tools"]}
assert tools["search"]["annotations"]["readOnlyHint"] is True
assert tools["reflect"]["annotations"]["readOnlyHint"] is False
assert "Unknown argument" in tool("search", {"query": "x", "bogus": 1}, ok=False)
assert "Missing argument" in tool("reflect", {"type": "decision"}, ok=False)
assert rpc("tools/list", member="stranger")["result"]  # listing tools touches no identity
assert rpc("tools/call", {"name": "search", "arguments": {"query": "x"}}, member="stranger")["error"]["code"] == -32001

# Search falls back to literal matching when the ranked index is unavailable, then open.
found = tool("search", {"query": "single sign-on"})
paths = [row["path"] for row in found["results"]]
assert "memory/knowledge/decisions/2026-01-10-pricing-tiers.md" in paths, found
assert any("literal" in warning for warning in found["warnings"]), found
opened = tool("open", {"path": paths[0], "episode": found["episode"]})
assert "Enterprise includes single sign-on" in opened["content"], opened

# reflect: committed with the member's authorship, MCP harness trailer, pushed.
receipt = tool("reflect", {"type": "decision", "title": "SSO only in Enterprise",
                           "body": "Single sign-on stays an Enterprise feature.\n\nWhy: support cost.",
                           "topics": ["pricing"]})
assert receipt["status"] in {"accepted", "partial"}, receipt
assert receipt["canonical_path"].startswith("memory/knowledge/decisions/"), receipt
assert '"actor-anna"' in frontmatter(receipt["canonical_path"]), frontmatter(receipt["canonical_path"])
assert "Egregore-Harness: mcp" in last_commit(), last_commit()
assert "Egregore-Session: mcp_" in last_commit(), last_commit()
assert os.environ.get("EGREGORE_SESSION_ID") == "session-mcp-fixture"  # restored after the write
assert_pushed()

# handoff anna -> marco: listed for both sides with the right roles.
handoff = tool("handoff", {"to": "marco", "topic": "Renewal at ACME",
                           "body": "ACME renewal needs SSO pricing answer by Friday.", "intent": "action"})
assert handoff["canonical_path"].startswith("memory/handoffs/"), handoff
assert "-anna-renewal-at-acme" in handoff["canonical_path"], handoff
assert_pushed()
sent = tool("handoffs", {"from_me": True})["handoffs"]
assert [h["topic"] for h in sent] == ["Renewal at ACME"], sent
inbox = tool("handoffs", {"to_me": True}, member="marco")["handoffs"]
assert [h["topic"] for h in inbox] == ["Renewal at ACME"], inbox
assert tool("handoffs", {"to_me": True})["handoffs"] == []

# ask / pending / answer.
asked = tool("ask", {"to": "marco", "topic": "SSO price", "question": "What price did we quote ACME for SSO?"})
pending = tool("pending_questions", member="marco")["questions"]
assert [q["canonical_path"] for q in pending] == [asked["canonical_path"]], (pending, asked)
assert tool("pending_questions")["questions"] == []
answered = tool("answer", {"path": asked["canonical_path"], "answer": "20% uplift."}, member="marco")
assert answered["status"] in {"accepted", "partial"}, answered
assert tool("pending_questions", member="marco")["questions"] == []

# todos are per member.
added = tool("todo_add", {"text": "Send SSO pricing to ACME", "priority": 2})
mine = tool("todos")["todos"]
assert [t["text"] for t in mine] == ["Send SSO pricing to ACME"], mine
assert tool("todos", member="marco")["todos"] == []
tool("todo_close", {"id": added["todo"]["id"]})
assert tool("todos")["todos"] == []

# quests.
assert [q["slug"] for q in tool("quests")["quests"]] == ["onboarding-redesign"]
tool("quest_contribute", {"slug": "onboarding-redesign", "text": "Customers stall at the SSO setup step."})
assert "SSO setup step" in tool("quests", {"slug": "onboarding-redesign"})["quest"]["body"]
assert "not" in tool("quest_contribute", {"slug": "does-not-exist", "text": "x"}, ok=False).lower()

# HTTP transport: only the gateway, only members, only POST /mcp.
TOKEN = "t" * 40
httpd = make_http_server(server, host="127.0.0.1", port=0, gateway_token=TOKEN)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
url = f"http://127.0.0.1:{httpd.server_address[1]}/mcp"


def post(body, *, token=TOKEN, member="anna", origin=None, method="POST"):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if member:
        headers["X-Egregore-Member"] = member
    if origin:
        headers["Origin"] = origin
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request) as response:
            raw = response.read()
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as error:
        return error.code, None


listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
assert post(listing)[0] == 200
assert post(listing, token="wrong" * 10)[0] == 401
assert post(listing, token=None)[0] == 401
assert post(listing, member="stranger")[0] == 403
assert post(listing, member=None)[0] == 403
assert post(listing, origin="https://evil.example")[0] == 403
assert post(None, method="GET")[0] == 405
assert post({"jsonrpc": "2.0", "method": "notifications/initialized"})[0] == 202
status, reply = post({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                      "params": {"name": "todos", "arguments": {}}}, member="marco")
assert status == 200 and reply["result"]["isError"] is False, reply
httpd.shutdown()
try:
    make_http_server(server, host="127.0.0.1", port=0, gateway_token="short")
    raise AssertionError("short gateway token accepted")
except ValueError:
    pass

# stdio transport.
out = io.StringIO()
serve_stdio(server, member="anna", stdin=io.StringIO(
    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n\nnot json\n"), stdout=out)
lines = [json.loads(line) for line in out.getvalue().splitlines()]
assert lines[0]["result"] == {} and lines[1]["error"]["code"] == -32700, lines
print("ok")
PY

# The launcher serves stdio end to end as the host installation.
reply="$(printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}' \
  | bash "$INSTANCE_DIR/bin/mcp.sh" stdio --no-push)"
echo "$reply" | jq -e '.result.serverInfo.name == "egregore"' >/dev/null
if bash "$INSTANCE_DIR/bin/mcp.sh" stdio --member stranger </dev/null 2>/dev/null; then
  echo 'FAIL: unknown member accepted on stdio' >&2; exit 1
fi

echo 'PASS: mcp server'
