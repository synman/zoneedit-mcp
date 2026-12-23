"""The gated server over real HTTP, on both protocol paths.

uvicorn serves ``build_http_app`` on 127.0.0.1 at an OS-picked port in a thread; ``mcp.client``
speaks streamable HTTP to it. ``mode="auto"`` must negotiate 2026-07-28 and ``mode="legacy"`` a
2025 version. No test reaches ZoneEdit or the vault: the tool bodies are replaced where they would.
"""
import asyncio
import hashlib
import json
import logging
import threading
import time
from contextlib import contextmanager

import httpx2
import pytest
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.shared.exceptions import MCPError

import zoneedit_gate
import zoneedit_server as srv
import zoneedit_tools

TOKEN = "made-up-test-token-not-a-secret"
WRONG = "made-up-wrong-token"
REFUSAL = zoneedit_gate._REFUSAL
# The nine tools that existed before the served skill; the tenth is named apart so the hash keeps them.
NINE = {
    "zoneedit_records", "zoneedit_domains", "zoneedit_schema", "zoneedit_selftest",
    "zoneedit_2fa_status", "zoneedit_2fa_latch_clear", "zoneedit_record_add",
    "zoneedit_record_update", "zoneedit_record_delete",
}
SKILL_TOOL = "zoneedit_get_skill"
# Digest of the tool list a client receives, built by the recipe in test_tool_list_hash_is_pinned.
PINNED_TOOL_LIST_HASH = "daf46d6175f3"
JSON_HEADERS = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
INIT_2025 = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "host-test", "version": "0"}}}
METHOD_NOT_FOUND = -32601
PROBE_ANNOTATIONS = {"title": "Probe", "readOnlyHint": True, "destructiveHint": False,
                     "idempotentHint": True, "openWorldHint": False}


def _arm(monkeypatch):
    monkeypatch.setenv(zoneedit_gate.HASH_ENV, hashlib.sha256(TOKEN.encode()).hexdigest())
    monkeypatch.setenv(zoneedit_gate.TRANSPORT_ENV, "http")


@contextmanager
def _serving(app):
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not server.started:
        assert thread.is_alive() and time.monotonic() < deadline, "uvicorn did not start"
        time.sleep(0.02)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}/mcp"
    finally:
        server.should_exit = True
        thread.join(15)
        assert not thread.is_alive(), "uvicorn did not shut down"


@pytest.fixture
def mount(monkeypatch):
    _arm(monkeypatch)
    with _serving(srv.build_http_app(srv.mcp)) as url:
        yield url


def _run_client(url, mode, token, body):
    async def go():
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        async with httpx2.AsyncClient(headers=headers, timeout=15) as http:
            transport = streamable_http_client(url, http_client=http)
            async with Client(transport, mode=mode) as client:
                return await body(client)

    return asyncio.run(go())


def _text(result):
    return " ".join(block.text for block in result.content if hasattr(block, "text"))


def _reply(response):
    """The JSON-RPC message of a response, from a plain JSON body or an SSE ``data:`` line."""
    text = response.text
    data = next((line[6:] for line in text.splitlines() if line.startswith("data: ")), text)
    return json.loads(data)


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_tool_list_needs_no_bearer(mount, mode):
    async def body(client):
        return {tool.name for tool in (await client.list_tools()).tools}

    assert _run_client(mount, mode, None, body) == NINE | {SKILL_TOOL}


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_negotiated_protocol_version(mount, mode):
    async def body(client):
        return client.protocol_version

    version = _run_client(mount, mode, TOKEN, body)
    if mode == "auto":
        assert version == "2026-07-28"
    else:
        assert version.startswith("2025-"), version


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_tokenless_call_is_refused_and_the_body_does_not_run(mount, monkeypatch, mode):
    ran = []
    monkeypatch.setattr(zoneedit_tools, "twofa_status", lambda: ran.append(1) or {})

    async def body(client):
        return await client.call_tool("zoneedit_2fa_status", {})

    result = _run_client(mount, mode, None, body)
    assert result.is_error is True
    assert REFUSAL in _text(result)
    assert ran == []


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_right_bearer_runs_the_tool_and_wrong_bearer_is_refused(mount, monkeypatch, mode):
    monkeypatch.setattr(zoneedit_tools, "twofa_status",
                        lambda: {"seed": "absent", "last_second_factor": None})

    async def body(client):
        return await client.call_tool("zoneedit_2fa_status", {})

    right = _run_client(mount, mode, TOKEN, body)
    assert right.is_error is not True
    assert json.loads(_text(right)) == {"seed": "absent", "last_second_factor": None}
    wrong = _run_client(mount, mode, WRONG, body)
    assert wrong.is_error is True
    assert REFUSAL in _text(wrong)


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_tool_failure_reaches_the_client_as_text(mount, monkeypatch, mode):
    def boom(*args, **kwargs):
        raise TimeoutError("panel did not answer")

    monkeypatch.setattr(zoneedit_tools, "records", boom)

    async def body(client):
        return await client.call_tool("zoneedit_records", {})

    result = _run_client(mount, mode, TOKEN, body)
    assert result.is_error is True
    text = _text(result)
    assert "zoneedit_records failed:" in text
    assert "TimeoutError" in text


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_tokenless_prompt_get_is_refused_with_the_refusal_text(mount, mode):
    async def body(client):
        with pytest.raises(MCPError) as caught:
            await client.get_prompt("anything")
        return caught.value

    error = _run_client(mount, mode, None, body)
    assert REFUSAL in error.error.message


def test_request_context_reaches_a_tool_over_http(monkeypatch):
    """A tool that reads the request context needs the context the dispatcher built."""
    _arm(monkeypatch)
    probe = srv.build_server()

    @probe.tool(name="probe_request", annotations=PROBE_ANNOTATIONS)
    def probe_request(ctx: Context) -> str:
        return f"request {ctx.request_id}"

    with _serving(srv.build_http_app(probe)) as url:
        result = _run_client(url, "auto", TOKEN, lambda client: client.call_tool("probe_request", {}))
    assert result.is_error is not True, _text(result)
    assert _text(result).startswith("request ")


def test_sdk_log_never_quotes_a_tool_error(monkeypatch, caplog):
    """The SDK logs a failed call's error text at INFO; the call log config must silence it."""
    _arm(monkeypatch)
    probe = srv.build_server()

    @probe.tool(name="probe_fail", annotations=PROBE_ANNOTATIONS)
    def probe_fail() -> str:
        raise ToolError("probe-marker-7731 failed")

    sdk = logging.getLogger("mcp.server.mcpserver.server")
    original = sdk.level
    sdk.setLevel(logging.INFO)
    try:
        zoneedit_gate.configure_call_log()
        caplog.set_level(logging.DEBUG)
        with _serving(srv.build_http_app(probe)) as url:
            result = _run_client(url, "auto", TOKEN, lambda client: client.call_tool("probe_fail", {}))
    finally:
        sdk.setLevel(original)
    assert result.is_error is True
    assert "probe-marker-7731" in _text(result)
    assert "probe-marker-7731" not in caplog.text


def test_legacy_initialize_hands_out_no_session_and_allowed_hosts_are_ours(monkeypatch):
    """The extra host is accepted, a foreign one is refused 421, and no session id is issued."""
    _arm(monkeypatch)
    with _serving(srv.build_http_app(srv.mcp, "zoneedit.test")) as url, httpx2.Client() as http:
        allowed = http.post(url, headers={**JSON_HEADERS, "Host": "zoneedit.test"}, json=INIT_2025)
        foreign = http.post(url, headers={**JSON_HEADERS, "Host": "evil.example"}, json=INIT_2025)
    assert allowed.status_code == 200
    assert "mcp-session-id" not in allowed.headers
    assert foreign.status_code == 421


def test_subscriptions_listen_is_unknown_without_a_bearer(mount):
    """A 2026-07-28 subscriptions/listen with no bearer is refused as an unknown method. Enabled, it
    opens a long-lived stream instead, so the timeout fails the test."""
    meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": {"name": "sub-test", "version": "0"},
            "io.modelcontextprotocol/clientCapabilities": {}}
    request = {"jsonrpc": "2.0", "id": 9, "method": "subscriptions/listen",
               "params": {"_meta": meta, "notifications": {"toolsListChanged": True}}}
    headers = {**JSON_HEADERS, "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "subscriptions/listen"}
    with httpx2.Client(timeout=10) as http:
        response = http.post(mount, headers=headers, json=request)
    assert _reply(response)["error"]["code"] == METHOD_NOT_FOUND


def test_tool_list_hash_is_pinned(monkeypatch, tmp_path):
    for name in ("ZONEEDIT_BEARER_SHA256", "ZONEEDIT_BIND_HOST", "ZONEEDIT_PORT",
                 "ZONEEDIT_ALLOWED_HOSTS", "ZONEEDIT_SECRETS_CLI"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))

    def drop_generated_titles(node):
        if isinstance(node, dict):
            return {k: drop_generated_titles(v) for k, v in node.items()
                    if not (k == "title" and isinstance(v, str))}
        return [drop_generated_titles(v) for v in node] if isinstance(node, list) else node

    # The pin covers the nine tools that existed before the skill tool; any other tool changes it.
    tools = sorted((tool for tool in asyncio.run(srv.mcp.list_tools()) if tool.name != SKILL_TOOL),
                   key=lambda tool: tool.name)
    rows = [{
        "name": tool.name,
        "description": tool.description,
        "input_schema": drop_generated_titles(tool.input_schema),
        "title": tool.annotations.title,
        "read_only": tool.annotations.read_only_hint,
        "destructive": tool.annotations.destructive_hint,
        "idempotent": tool.annotations.idempotent_hint,
        "open_world": tool.annotations.open_world_hint,
    } for tool in tools]
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert digest[:12] == PINNED_TOOL_LIST_HASH
