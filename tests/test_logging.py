"""The log: the switch on a running server, one line per tool call, vault read, login step, browser run and dig
query, and what no line may hold. Every secret and record value here is a planted fake, and the checks read the
log at DEBUG."""
import asyncio
import hashlib
import json
import logging
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_writes as tw
from test_totp import (  # noqa: F401  (pytest fixtures: the fake browser, its clock and a clean latch)
    HOME, LOGIN_ERR, SEED, TFA, _reset_latch, clock, harness)

import zoneedit_gate
import zoneedit_session as s
import zoneedit_skills
import zoneedit_tools as t
import zoneedit_vault as v
import zoneedit_writes as w
from zoneedit_totp import totp

ROOT = Path(__file__).resolve().parent.parent
USER, HIDDEN = "planted-user-4471", "planted-secret-9035"
HOST, CONTENT = "planted-host-6620", "192.0.2.213"


@pytest.fixture
def debug(caplog, monkeypatch):
    monkeypatch.setenv(zoneedit_gate.TRANSPORT_ENV, "stdio")
    caplog.set_level(logging.DEBUG)
    return caplog


def _ours(caplog) -> str:
    """This server's own lines, formatted, so that a traceback would show too."""
    return "\n".join(logging.Formatter("%(levelname)s %(name)s %(message)s").format(r)
                     for r in caplog.records if r.name.startswith("zoneedit_mcp"))


def _server(fn):
    server = zoneedit_gate.GatedMCPServer("t")
    server.tool(name="probe")(fn)
    return server


def _flip(path: Path, text: str | None) -> None:
    path.unlink(missing_ok=True) if text is None else path.write_text(text)
    zoneedit_gate._switch._next = 0            # a second has passed since the last look


# --- the switch ------------------------------------------------------------------------------------

@pytest.fixture
def switch(tmp_path, monkeypatch):
    path = tmp_path / "switch"
    monkeypatch.setenv("ZONEEDIT_LOG_SWITCH", str(path))
    monkeypatch.setenv(zoneedit_gate.TRANSPORT_ENV, "stdio")
    return path


def test_a_running_server_goes_to_debug_and_back_on_its_next_call(switch, caplog):
    zoneedit_gate.start_logging()
    server = _server(lambda: "ok")
    asyncio.run(server.call_tool("probe", {}))
    assert "outcome=started" not in caplog.text
    _flip(switch, "DEBUG\n")
    asyncio.run(server.call_tool("probe", {}))
    assert "tool=probe principal=stdio outcome=started" in caplog.text
    caplog.clear()
    _flip(switch, None)
    asyncio.run(server.call_tool("probe", {}))
    assert "outcome=started" not in caplog.text and "outcome=ok" in caplog.text


def _get(path="/", method="GET", status=204):
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": status, "headers": []})

    async def sent(message):
        pass

    scope = {"type": "http", "path": path, "method": method, "headers": []}
    asyncio.run(zoneedit_gate.BearerContextMiddleware(app)(scope, None, sent))


def test_an_http_request_follows_the_switch_too(switch):
    zoneedit_gate.start_logging()
    _flip(switch, "DEBUG\n")
    _get()
    assert logging.getLogger("zoneedit_mcp").level == logging.DEBUG


def test_the_level_moves_this_server_and_no_library(switch):
    zoneedit_gate.start_logging()
    _flip(switch, "DEBUG\nDEBUG httpcore\n")
    zoneedit_gate.check_log_switch()
    assert logging.getLogger("zoneedit_mcp.session").isEnabledFor(logging.DEBUG)
    assert not logging.getLogger("httpcore").isEnabledFor(logging.INFO)
    assert not logging.getLogger("mcp.server.mcpserver.server").isEnabledFor(logging.INFO)


def test_the_start_level_comes_from_the_environment(switch, monkeypatch):
    monkeypatch.setenv("ZONEEDIT_LOG_LEVEL", "WARNING")
    zoneedit_gate.start_logging()
    assert not logging.getLogger("zoneedit_mcp.calls").isEnabledFor(logging.INFO)


LINE = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ [A-Z]+ zoneedit_mcp\S* pid=\d+ \S")


def test_a_real_stdio_server_logs_to_stderr_once_and_leaves_stdout_to_the_protocol():
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
    call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "zoneedit_get_skill", "arguments": {}}}
    child = subprocess.Popen([sys.executable, str(ROOT / "zoneedit_server.py"), "--transport", "stdio"], cwd=ROOT,
                             text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        for line in (init, {"jsonrpc": "2.0", "method": "notifications/initialized"}, call):
            child.stdin.write(json.dumps(line) + "\n")
        child.stdin.flush()
        answers = [json.loads(child.stdout.readline()) for _ in range(2)]
        out, err = child.communicate(timeout=60)
    finally:
        child.kill()
    assert [a["id"] for a in answers] == [1, 2] and out == ""
    assert err.count("tool=zoneedit_get_skill principal=stdio outcome=ok") == 1, err
    assert all(LINE.match(line) for line in err.splitlines()), err


def test_a_real_http_server_flips_with_no_restart_and_writes_no_path_and_nothing_to_stdout(tmp_path, monkeypatch):
    switch = tmp_path / "switch"
    monkeypatch.setenv("ZONEEDIT_LOG_SWITCH", str(switch))
    monkeypatch.setenv(zoneedit_gate.HASH_ENV, hashlib.sha256(b"made up").hexdigest())
    with socket.socket() as free:
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
    monkeypatch.setenv("ZONEEDIT_PORT", str(port))
    child = subprocess.Popen([sys.executable, str(ROOT / "zoneedit_server.py")], cwd=ROOT, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    def ask(path):
        for _ in range(600):
            try:
                return urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=10).status
            except urllib.error.HTTPError as ex:
                return ex.code
            except OSError:
                assert child.poll() is None, "the server ended early"
                time.sleep(0.05)
        raise AssertionError("the server never answered")

    try:
        assert ask(f"/{HIDDEN}?q={HIDDEN}") == 404
        assert ask("/mcp") >= 400              # DEBUG only: not in the log yet
        switch.write_text("DEBUG\n")
        time.sleep(1.1)                        # the server looks at most once a second
        assert ask("/mcp") >= 400
    finally:
        child.terminate()
        out, err = child.communicate(timeout=60)
    assert out == ""
    assert err.count("http method=GET route=other status=404") == 1, err
    assert err.count("http method=GET route=mcp") == 1, err
    assert "why=file was=default now=zoneedit_mcp:DEBUG" in err
    assert HIDDEN not in err


def test_a_mount_with_no_bearer_hash_says_why_it_does_not_start(monkeypatch):
    monkeypatch.delenv(zoneedit_gate.HASH_ENV, raising=False)
    done = subprocess.run([sys.executable, str(ROOT / "zoneedit_server.py")], cwd=ROOT, text=True, capture_output=True, timeout=60)
    assert done.returncode == 2 and done.stdout == ""
    assert f"refusing to start the HTTP mount: {zoneedit_gate.HASH_ENV} is unset" in done.stderr


# --- one line per request, tool call and resource read -------------------------------------------------

@pytest.mark.parametrize("path, status, line", [
    ("/mcp", 200, "DEBUG zoneedit_mcp.gate http method=GET route=mcp status=200"),
    ("/mcp", 500, "WARNING zoneedit_mcp.gate http method=GET route=mcp status=500"),
    (f"/{HIDDEN}", 404, "INFO zoneedit_mcp.gate http method=GET route=other status=404"),
])
def test_a_request_is_logged_by_route_name_only(debug, path, status, line):
    _get(path, status=status)
    assert line in _ours(debug) and HIDDEN not in _ours(debug)


def test_a_method_a_client_made_up_is_not_written(debug):
    _get(method="GET\nforged line")
    assert "method=<invalid>" in _ours(debug) and "forged" not in _ours(debug)


def test_a_failed_call_names_the_error_type_and_never_its_text(debug):
    def probe(text: str) -> str:
        raise ValueError(f"cannot use {text}")

    with pytest.raises(Exception):
        asyncio.run(_server(probe).call_tool("probe", {"text": HIDDEN}))
    assert re.search(r"WARNING zoneedit_mcp\.calls tool=probe principal=stdio outcome=failed ms=\d+ error=ValueError", _ours(debug))
    assert HIDDEN not in _ours(debug)


def test_a_refused_call_a_made_up_name_and_a_cancelled_call_are_logged(debug, monkeypatch):
    monkeypatch.setenv(zoneedit_gate.TRANSPORT_ENV, "http")
    for name in ("probe", "probe\nforged line"):
        with pytest.raises(Exception):
            asyncio.run(_server(lambda: "ok").call_tool(name, {}))
    assert "tool=probe principal=none outcome=refused" in _ours(debug)
    assert "tool=<invalid-name> principal=none outcome=refused" in _ours(debug) and "forged" not in _ours(debug)
    monkeypatch.setenv(zoneedit_gate.TRANSPORT_ENV, "stdio")

    async def probe() -> str:
        await asyncio.sleep(30)

    async def cancel():
        task = asyncio.ensure_future(_server(probe).call_tool("probe", {}))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(cancel())
    assert re.search(r"tool=probe principal=stdio outcome=cancelled ms=\d+", _ours(debug))


@pytest.mark.parametrize("read, word", [("read_resource", "resource"), ("get_prompt", "prompt")])
def test_a_resource_or_prompt_read_is_logged_and_a_refused_one_too(debug, monkeypatch, read, word):
    server = zoneedit_gate.GatedMCPServer("t")
    for transport in ("http", "stdio"):
        monkeypatch.setenv(zoneedit_gate.TRANSPORT_ENV, transport)
        with pytest.raises(Exception):         # neither exists on this server
            asyncio.run(getattr(server, read)("skill://" + HIDDEN))
    assert f"WARNING zoneedit_mcp.gate {word} read refused" in _ours(debug)
    assert f"INFO zoneedit_mcp.gate {word} read principal=stdio" in _ours(debug)
    assert HIDDEN not in _ours(debug)


def test_an_unknown_skill_name_is_not_written(debug):
    zoneedit_skills.get_skill(HIDDEN)
    assert "skill refused reason=unknown_skill" in _ours(debug) and HIDDEN not in _ours(debug)


# --- the vault -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("body, outcome", [
    (f"print('{HIDDEN}')", "ok"),
    (f"import sys; print('{HIDDEN}', file=sys.stderr); sys.exit(1)", "vault_miss"),
    ("print()", "vault_empty"),
    (f"import time; print('{HIDDEN}', flush=True); time.sleep(30)", "vault_unavailable"),
])
def test_a_vault_read_logs_the_entry_and_the_outcome_and_never_the_value(debug, monkeypatch, tmp_path, body, outcome):
    cli = tmp_path / "cli.py"
    cli.write_text(body + "\n")
    monkeypatch.setenv(v.CLI_ENV, str(cli))
    monkeypatch.setattr(v, "TIMEOUT_SECONDS", 0.5 if outcome == "vault_unavailable" else 15)
    if outcome == "ok":
        assert v.get_secret(v.PASSWORD_KEY) == HIDDEN
    else:
        with pytest.raises(v.VaultError):
            v.get_secret(v.PASSWORD_KEY)
    level = "INFO" if outcome == "ok" else "WARNING"
    assert re.search(rf"{level} zoneedit_mcp\.vault vault get key={v.PASSWORD_KEY} outcome={outcome} ms=\d+", _ours(debug))
    assert HIDDEN not in _ours(debug)


def test_a_bad_entry_is_named_and_its_text_is_not(debug, monkeypatch):
    for raw in ("NOT!VALID" + HIDDEN, json.dumps({"other": HIDDEN})):
        monkeypatch.setattr(v, "get_secret", lambda key, raw=raw: raw)
        with pytest.raises(v.VaultError):
            v.get_totp_seed()
    with pytest.raises(v.VaultError):
        v.get_credentials()
    assert "vault seed is not valid base32" in _ours(debug) and "no usable field" in _ours(debug)
    assert HIDDEN not in _ours(debug)


# --- the login, the second factor and the browser run ------------------------------------------------------

@pytest.fixture
def panel(harness, monkeypatch):  # noqa: F811
    monkeypatch.setattr(s, "get_credentials", lambda: (USER, HIDDEN))
    return harness


def _no_login_text(text, now=1_000_000_010.0):
    assert [x for x in (USER, HIDDEN, SEED, totp(SEED, now), "https://") if x in text] == []


def test_a_run_logs_the_login_the_code_page_and_its_end_and_no_credential(debug, panel):
    panel.next_urls = [TFA, HOME]
    s.run(lambda page: "done")
    text = _ours(debug)
    order = ["browser started", "login submitted", "login outcome=second_factor_asked", "second factor submitted",
             "second factor outcome=ok", "browser closed", "run outcome=ok"]
    places = [text.find(step) for step in order]
    assert -1 not in places and places == sorted(places), text
    _no_login_text(text)


@pytest.mark.parametrize("urls, line", [([LOGIN_ERR], "login outcome=failed"), ([TFA, TFA], "second factor outcome=rejected")])
def test_a_failed_login_logs_the_latch_and_the_run_it_then_refuses(debug, panel, urls, line):
    panel.next_urls = urls
    for _ in range(2):
        with pytest.raises(Exception):
            s.run(lambda page: "done")
    text = _ours(debug)
    assert line in text and f"login latch set seconds={s.LATCH_S}" in text
    assert "run refused reason=login_latched" in text and "run outcome=failed error=LoginLatched" in text
    s.clear_latch()
    assert "login latch cleared seconds_left=" in _ours(debug)
    _no_login_text(_ours(debug))


def test_a_browser_failure_names_its_type_and_page_and_never_its_text(debug, panel):
    panel.next_urls = [HOME]

    def read(page):
        page.url = f"{s.DNS_HOME_URL}index.php?LOGIN={HOST}.example"
        raise RuntimeError(f"locator.fill({HIDDEN})")

    with pytest.raises(s.SessionError):
        s.run(read)
    text = _ours(debug)
    assert "browser step failed error=RuntimeError page=editor" in text
    assert HOST not in text
    _no_login_text(text)


@pytest.mark.parametrize("url, name", [
    ("", "none"), (s.LOGIN_URL, "login"), (TFA, "second_factor"), (s.DOMAINS_LIST_URL.split("?")[0], "domain_list"),
    ("https://cp.zoneedit.com" + s.PASSWORD_RESET_PATH, "password_reset"), ("https://cp.zoneedit.com/" + HIDDEN, "other")])
def test_a_page_is_named_from_a_fixed_list(url, name):
    assert s._page_name(url) == name


def test_a_run_past_its_deadline_and_a_busy_one_are_logged(debug, monkeypatch):
    for name in ("RUN_DEADLINE_S", "KILL_GRACE_S", "LOCK_WAIT_S"):
        monkeypatch.setattr(s, name, 0.05)
    monkeypatch.setattr(s, "_run_body", lambda read: time.sleep(0.5))
    monkeypatch.setattr(s, "_kill_descendants", lambda: 0)
    with pytest.raises(s.RunDeadlineExceeded):
        s.run(None)
    assert "ERROR zoneedit_mcp.session run passed its deadline" in _ours(debug)
    assert "ERROR zoneedit_mcp.session a worker is still alive after the kill" in _ours(debug)
    with s._LOCK, pytest.raises(s.RunBusy):
        s.run(None)
    assert "run refused reason=busy" in _ours(debug)


# --- reads and writes: the outcome, and never a host, a domain or a record ------------------------------------

def _no_record_text(text):
    planted = (HOST, CONTENT, tw.DOMAIN, "target.example.net", "ns19.zoneedit.com", tw.MEET_HASH)
    assert [x for x in planted if x in text] == []


def test_a_read_logs_its_counts(debug):
    out = t.records(runner=lambda read: (tw.DOMAIN, tw.pages_of(tw.BASE)))
    assert out["complete"] is True
    assert "INFO zoneedit_mcp.tools records read=6 total=6 pages=1 of=1 complete=True matched=6" in _ours(debug)
    t.records(runner=lambda read: (tw.DOMAIN, [tw._page(tw.BASE, total=9)]))
    assert "WARNING zoneedit_mcp.tools records read=6 total=9" in _ours(debug)
    _no_record_text(_ours(debug))


@pytest.mark.parametrize("text,word", [("Web Forward", "Web Forward"), ("A" * 16, "A" * 16), ("A" * 17, "other"), ("", "other"),
                                       ("A\nERROR zoneedit_mcp.writes forged", "other"), ("A\n", "other"), ("A\r", "other"),
                                       ("A=1", "other")])
def test_a_type_name_from_the_page_is_written_only_when_it_is_short_and_plain(debug, monkeypatch, text, word):
    selected = []
    page = SimpleNamespace(locator=lambda _: SimpleNamespace(select_option=lambda **kw: selected.append(kw["value"])))
    monkeypatch.setattr(s, "settled_fields", lambda _page, name: ([name], True))
    assert s._type_fields(page, {"value": "v1", "text": text}) == ([text], True)
    assert selected == ["v1"]
    lines = [r.getMessage() for r in debug.records if r.name.startswith("zoneedit_mcp")]
    assert lines == [f"type selected type={word}"]


def test_a_verified_add_logs_each_step_and_no_record_value(debug, monkeypatch):
    after = tw.pages_of(tw.BASE + [tw._row("A", HOST, CONTENT, "h9")])
    tw.reads(monkeypatch, tw.pages_of(tw.BASE), after)
    tw.fake_dig(monkeypatch, stdout=CONTENT + "\n")
    out = t.record_add("A", HOST, CONTENT, confirmed=True, runner=tw.runner_for(tw.add_page()))
    assert out["ok"] is True
    text = _ours(debug)
    order = ["write planned action=add confirmed=True", "step editor_open", "step add_button clicked", "step fields_filled count=1",
             "final click done", "write outcome=verified action=add differences=0", "dig readback server=1 of=2", "server=2 of=2"]
    places = [text.find(step) for step in order]
    assert -1 not in places and places == sorted(places), text
    _no_record_text(text)


def test_an_update_and_a_delete_log_no_record_value(debug, monkeypatch):
    tw.reads(monkeypatch, tw.pages_of(tw.BASE), tw.pages_of(tw.BASE))
    t.record_update("CNAME", "home", "target.example.net.", HOST + ".example.", confirmed=True, runner=tw.runner_for(tw.FakePage()))
    tw.reads(monkeypatch, tw.pages_of(tw.BASE), tw.pages_of(tw.BASE_NO_MEET))
    tw.fake_dig(monkeypatch)
    t.record_delete("CNAME", "meet", "target.example.net.", confirmed=True, runner=tw.runner_for(tw.FakePage()))
    text = _ours(debug)
    assert "WARNING zoneedit_mcp.writes write outcome=not_verified action=update" in text
    assert "INFO zoneedit_mcp.writes write outcome=verified action=delete" in text
    _no_record_text(text)


def test_refusals_carry_their_code_and_no_argument(debug, monkeypatch):
    tw.reads(monkeypatch, tw.pages_of(tw.BASE))
    t.record_delete("CNAME", HOST, CONTENT, runner=tw.runner_for(tw.FakePage()))
    t.record_add("A", HOST, CONTENT, domain="BAD " + HOST, runner=None)
    t.records(domain="BAD " + HOST, runner=None)
    tw.reads(monkeypatch, tw.pages_of(tw.BASE))
    t.record_add(HOST, "www", CONTENT, runner=tw.runner_for(tw.add_page()))
    tw.reads(monkeypatch, tw.pages_of(tw.BASE))
    t.record_add("A", "www", CONTENT, confirmed=True, runner=tw.runner_for(tw.add_page(extra={f"{tw.ADD_FORM} select[name=type]": 0})))
    text = _ours(debug)
    for line in ("action=delete reason=not_found", "action=add reason=bad_domain", "tool answer refused reason=bad_domain",
                 "action=add reason=bad_type", "action=add reason=step_failed step=add_type"):
        assert line in text, line
    _no_record_text(text)


def test_a_write_that_may_be_live_is_an_error_line(debug, monkeypatch):
    tw.reads(monkeypatch, tw.pages_of(tw.BASE))

    def reread(page, domain=""):
        raise RuntimeError(CONTENT)

    monkeypatch.setattr(w, "read_pages", reread)
    out = t.record_add("A", HOST, CONTENT, confirmed=True, runner=tw.runner_for(tw.add_page()))

    def late(do):
        raise s.RunDeadlineExceeded()

    t.record_add("A", HOST, CONTENT, confirmed=True, runner=late)
    assert out["outcome"] == "unknown"
    text = _ours(debug)
    assert "ERROR zoneedit_mcp.writes write outcome=unknown action=add error=RuntimeError" in text
    assert "ERROR zoneedit_mcp.writes write outcome=unknown action=add error=RunDeadlineExceeded" in text
    _no_record_text(text)


def test_a_missing_or_slow_dig_is_logged(debug, monkeypatch):
    for error, line in ((FileNotFoundError("dig"), "error=dig_unavailable"), (subprocess.TimeoutExpired("dig", 1), "server=1 of=1 outcome=timeout")):
        def fail(args, error=error, **kw):
            raise error
        monkeypatch.setattr(w.subprocess, "run", fail)
        w.dns_readback("add", "A", HOST, CONTENT, tw.DOMAIN, ["ns19.zoneedit.com"])
        assert w._dig_nameservers(tw.DOMAIN) == []
        assert line in _ours(debug)
    _no_record_text(_ours(debug))
