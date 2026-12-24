"""The logging this server owes, proven on its real code. Fitted from a shared testing kit, beside whole copies of
its `log_reader.py`, `log_checks.py` and `log_bounds.py`.

The static block reads the whole repository. The content and switch blocks run the server: a real MCP client, the
real dispatch and the real tools, with only the browser run and `dig` faked. `test_logging.py` holds the lines each
step owes. This file holds what every line must obey.

A red here is fixed in the product. An exemption names its reason on the same line, and
`test_every_allowance_is_still_true` turns red when the exemption stops being true.
"""


from __future__ import annotations

import ast
import asyncio
import inspect
import json
import logging
import os
import subprocess
import sys
import time
from contextlib import suppress
from pathlib import Path

import log_bounds
import log_checks
import log_reader
import pytest
import test_writes as tw
from mcp import Client

import zoneedit_gate
import zoneedit_server as srv
import zoneedit_session as s

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "zoneedit_mcp"  # the package's own logger, such as "example_app", never the root
LEVEL_SETTING = "ZONEEDIT_LOG_LEVEL"
SWITCH_SETTING = "ZONEEDIT_LOG_SWITCH"
# The decorators that mark an entry point, such as "tool".
ENTRY_DECORATORS: frozenset[str] = frozenset()
# The one decorator that logs every call, so a wrapped function owes no line of its own.
LOGGED_DECORATORS: frozenset[str] = frozenset()
# Libraries a switch line may move, as the product's own Switch(..., libraries=...) lists them.
LISTED_LIBRARIES: tuple[str, ...] = ()
# The calls that register an entry, such as "add_tool".
REGISTRARS: frozenset[str] = frozenset()
# The call that installs the logging wrapper, such as "add_middleware", and a name among its arguments.
# The argument, or the installing function, is one of LOGGING_WRAPPERS or the install covers nothing.
INSTALL = ""
INSTALL_ARGUMENT = ""
# The functions or classes that write the line of each call they wrap.
LOGGING_WRAPPERS = frozenset({"call_tool", "read_resource", "get_prompt"})
# The project's own helpers that write a line for their caller, such as "log_event".
LINE_WRITERS: frozenset[str] = frozenset()
# The project's own helpers, functions or classes, that cap a log file, such as "BoundedFile".
BOUNDING_HELPERS: frozenset[str] = frozenset()
# "helper target" for a helper that is not handed its file, such as "bound LOG_PATH": the target as
# the code writes it, a module name, `self.x` or a call of the module's own.
CAPPED_BY_CALL: frozenset[str] = frozenset()

# Each allowance table is keyed "path:line name" or "path name", where name is the function, so that
# a key outlives a moved line. A finding with no name is keyed "path:line" or "path function".
# A bare "path" covers a whole file in NO_LOGGER_NEEDED, PRINTS_TO_STDOUT and SETUPS only.
# Files that may hold no logger. path: reason.
NO_LOGGER_NEEDED: dict[str, str] = {
    "deploy/verify_endpoint.py": "a tool run by hand: what it prints is its output",
    "deploy/zoneedit_admin.py": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py": "a git hook: what it prints is its answer to git",
    "zoneedit_totp.py": "it handles only the seed and the code: its callers log each outcome",
}
# Writes to stdout. path, or "path function": reason. A CLI's own output and a stdio transport's
# protocol write are the usual ones.
PRINTS_TO_STDOUT: dict[str, str] = {
    "deploy/verify_endpoint.py": "a tool run by hand: what it prints is its output",
    "deploy/zoneedit_admin.py": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py": "a git hook: what it prints is its answer to git",
}
# Loggers cut off from the process's handlers, such as one with its own handler.
PROPAGATE_OFF: dict[str, str] = {}
# Entry points with no line. " #2" after the name for the second of that name in a file.
UNLOGGED_ENTRIES: dict[str, str] = {
    "deploy/verify_endpoint.py __main__": "a tool run by hand: what it prints is its output",
    "deploy/zoneedit_admin.py __main__": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py __main__": "a git hook: what it prints is its answer to git",
}
# Handlers that swallow an error with no line. " #2" for the second in one function.
SILENT_BY_DESIGN: dict[str, str] = {
    "deploy/verify_endpoint.py request": "a tool run by hand: what it prints is its output",
    "deploy/verify_endpoint.py main": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py gate": "it prints the refusal",
    "hooks/version_bump_gate.py _is_ours": "a hook it cannot read is not its own",
    "hooks/version_bump_gate.py install": "it prints the refusal",
}
# Functions that leave the process with no line. " #2" for the second of that name.
QUIET_OUTSIDE_CALLS: dict[str, str] = {
    "deploy/verify_endpoint.py request": "a tool run by hand: what it prints is its output",
    "hooks/version_bump_gate.py _git": "a git hook: what it prints is its answer to git",
}
# The places that set logging up, when the project has more than one program: the program each sets up.
SETUPS: dict[str, str] = {}
# Files appended to with no helper, keyed "path target", the target as the code writes it. The reason
# says what bounds the file, such as the shipped rotation config, or that the file is not a log. An
# entry also takes an append out of the "no log file" block, never a handler or a logging setup.
APPENDS_ALLOWED: dict[str, str] = {}
# A file the rotation of a shared log leaves beside it on purpose and never writes to, such as a lock
# file. exact name: reason. The shared-file check fails when one holds a byte or is never made.
BESIDE_THE_LOG: dict[str, str] = {}

FILES = log_reader.python_files(ROOT)
# The switch's own handler, wherever the product keeps its copy.
SILENT_BY_DESIGN.update(
    {f"{f} handleError": "its line could not be written, so its report is all there is"
     for f in FILES if f.endswith("log_switch.py")}
)


def _tree(name: str) -> ast.Module:
    return log_reader._tree(ROOT, name)


def _keys(item: str) -> tuple[str, str, str]:
    """The finding, its place and its "path name": the spellings an allowance may use, the whole file left out."""
    where, _, function = item.partition(" ")
    path, _, line = where.rpartition(":")
    if not line.isdigit():  # a whole file, such as a module with no logger: keyed by its path
        return item, where, where
    if not function:
        holders = [f for f in log_reader._functions(_tree(path)) if f.lineno <= int(line) <= f.end_lineno]
        function = max(holders, key=lambda f: f.lineno).name if holders else "<module>"
    return item, where, f"{path} {function}"


def _spellings(found: list[str], counted: bool) -> list[tuple[str, set[str]]]:
    """Each finding with its keys. With `counted`, the second finding of one name in a file is
    "path name #2", so one allowance never covers both."""
    out, seen = [], {}
    for item in found:
        item_, where, name = _keys(item)
        seen[name] = seen.get(name, 0) + 1
        if counted and seen[name] > 1:
            name = f"{name} #{seen[name]}"
        out.append((item, {item_, where, name}))
    return out


def _beyond(found: list[str], allowed: dict[str, str], counted: bool = False, whole_file: bool = False) -> list[str]:
    """The findings no key of `allowed` names. Only with `whole_file` does a bare path cover its file."""
    return [
        item
        for item, keys in _spellings(found, counted)
        if not (keys | ({item.split(":")[0]} if whole_file else set())) & set(allowed)
    ]


def _stale(allowed: dict[str, str], *found: list[str], whole_file: bool = False, counted: bool = False) -> list[str]:
    """The keys of `allowed` that name none of the findings. Each list is counted on its own."""
    keys = {key for one in found for _, spelled in _spellings(one, counted) for key in spelled}
    if whole_file:
        keys |= {item.split(":")[0] for one in found for item in one}
    return sorted(set(allowed) - keys)


def _install_is_named() -> bool:
    return log_reader.install_names_wrapper(ROOT, FILES, INSTALL, INSTALL_ARGUMENT, LOGGING_WRAPPERS)


def _covered() -> list[str]:
    """The entries the wrapper installed by a call logs for."""
    if not INSTALL or not _install_is_named():
        return []
    return log_reader.covered_by_install(ROOT, FILES, ENTRY_DECORATORS, INSTALL, INSTALL_ARGUMENT)


def _unlogged_decorated() -> list[str]:
    found = log_reader.unlogged_entries(ROOT, FILES, ENTRY_DECORATORS, LOGGED_DECORATORS, line_writers=LINE_WRITERS)
    return [item for item in found if item not in _covered()]


def _unlogged_registered() -> list[str]:
    return log_reader.unlogged_registered(ROOT, FILES, REGISTRARS, LOGGING_WRAPPERS, line_writers=LINE_WRITERS)


def _unlogged_entries() -> list[list[str]]:
    """Every entry with no line, one list for each form, as its own test reads it."""
    return [
        _unlogged_decorated(),
        log_reader.unlogged_mains(ROOT, FILES, line_writers=LINE_WRITERS),
        _unlogged_registered(),
        log_reader.unlogged_http_handlers(ROOT, FILES, LOGGED_DECORATORS, line_writers=LINE_WRITERS),
    ]


def _outside_calls() -> list[str]:
    return log_reader.unlogged_outside_calls(ROOT, FILES, LOGGED_DECORATORS, line_writers=LINE_WRITERS)


def _quiet_named() -> list[str]:
    """The named line writers, wrappers and logged decorators that write no line, or are not in the project.

    A line writer writes on every call that succeeds. A wrapper or a logged decorator writes on every
    call of what it wraps, not only while it wraps. Every definition of a name must do so.
    """
    return log_reader.quiet_named(ROOT, FILES, LINE_WRITERS, LOGGING_WRAPPERS | LOGGED_DECORATORS)


def _sinks(allowed: frozenset[str]) -> list[str]:
    return log_reader.unbounded_sinks(ROOT, FILES, bounded_by=BOUNDING_HELPERS, allowed=allowed,
                                      capped_by_call=CAPPED_BY_CALL)  # fmt: skip


# >>> static
# --- static: read from disk ---------------------------------------------------------------------


def test_the_reader_saw_the_project():
    """A scan that read nothing passes everything."""
    assert FILES, "no product file was read"
    assert any(log_reader._functions(_tree(f)) for f in FILES), "no function was read in any product file"


def test_the_product_logs_at_all():
    assert any(log_reader.log_calls(_tree(f), LINE_WRITERS) for f in FILES), "no log call in the project"


def test_every_module_has_a_logger():
    found = log_reader.modules_without_logger(ROOT, FILES, line_writers=LINE_WRITERS)
    assert _beyond(found, NO_LOGGER_NEEDED, whole_file=True) == []


def test_no_log_call_builds_its_message_early():
    """An f-string, `%`, `+` or `.format` in a log call is paid even when the level is off."""
    assert log_reader.eager_log_calls(ROOT, FILES) == []


def test_nothing_prints_to_stdout():
    assert _beyond(log_reader.prints(ROOT, FILES), PRINTS_TO_STDOUT, whole_file=True) == []


def test_nothing_turns_logging_off():
    assert log_reader.disable_calls(ROOT, FILES) == []
    assert _beyond(log_reader.propagate_off(ROOT, FILES), PROPAGATE_OFF) == []


# No decorator marks an entry: `register_tools` registers each tool by a call.


# >>> entry: programs
# A program entry: an `if __name__ == "__main__":` guard.
def test_every_program_writes_a_line():
    assert log_reader.main_programs(ROOT, FILES), "no __main__ guard was found"
    found = log_reader.unlogged_mains(ROOT, FILES, line_writers=LINE_WRITERS)
    assert _beyond(found, UNLOGGED_ENTRIES, counted=True) == []


# <<< entry: programs


# `server.tool(...)(fn)` hands the function to a second call, which the reader cannot follow. The next test covers the tools.


def test_every_dispatch_goes_through_the_method_that_writes_its_line():
    """The gated server's three methods are the wrappers. `_quiet_named` holds each to a line on every call."""
    for name in sorted(LOGGING_WRAPPERS):
        assert getattr(type(srv.mcp), name) is getattr(zoneedit_gate.GatedMCPServer, name)
    assert asyncio.run(srv.mcp.list_tools()), "the server holds no tool"


# No `do_GET` class: `BearerContextMiddleware` logs each request, and `test_logging.py` proves it.


def test_each_named_line_writer_and_wrapper_writes_a_line():
    assert _quiet_named() == []


def test_no_error_is_swallowed_without_a_line():
    found = log_reader.unlogged_handlers(ROOT, FILES, line_writers=LINE_WRITERS)
    assert _beyond(found, SILENT_BY_DESIGN, counted=True) == []


def test_every_call_out_of_the_process_writes_a_line():
    assert _beyond(_outside_calls(), QUIET_OUTSIDE_CALLS, counted=True) == []


def test_logging_is_set_up_once_in_each_program():
    """One setup needs no allowance. With more, SETUPS names the program of each, one setup apiece."""
    found = log_reader.program_setups(ROOT, FILES)
    assert len(set(SETUPS.values())) == len(SETUPS), "SETUPS names one setup per program: two name the same one"
    if len(found) > 1:
        assert _beyond(found, SETUPS, whole_file=True) == [], "name in SETUPS the program each setup belongs to"
    for key in SETUPS:
        assert len([item for item in found if key in (*_keys(item), item.split(":")[0])]) <= 1, (key, found)


def test_no_log_file_grows_without_a_bound():
    assert _sinks(frozenset(APPENDS_ALLOWED)) == []


# >>> settings
def test_the_level_and_switch_settings_are_named_in_code():
    named = log_reader.level_settings(ROOT, FILES)
    missing = [s for s in (LEVEL_SETTING, SWITCH_SETTING) if not log_reader.names_setting(named, s)]
    assert missing == [], named


def test_the_level_and_switch_settings_are_named_in_the_readme():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert LEVEL_SETTING in readme and SWITCH_SETTING in readme, "the README must say how to flip the level"


# <<< settings


def test_every_allowance_is_still_true():
    modules = log_reader.modules_without_logger(ROOT, FILES, line_writers=LINE_WRITERS)
    handlers = log_reader.unlogged_handlers(ROOT, FILES, line_writers=LINE_WRITERS)
    assert _stale(NO_LOGGER_NEEDED, modules, whole_file=True) == []
    assert _stale(PRINTS_TO_STDOUT, log_reader.prints(ROOT, FILES), whole_file=True) == []
    assert _stale(PROPAGATE_OFF, log_reader.propagate_off(ROOT, FILES)) == []
    assert _stale(UNLOGGED_ENTRIES, *_unlogged_entries(), counted=True) == []
    assert _stale(SILENT_BY_DESIGN, handlers, counted=True) == []
    assert _stale(QUIET_OUTSIDE_CALLS, _outside_calls(), counted=True) == []
    assert _stale(SETUPS, log_reader.program_setups(ROOT, FILES), whole_file=True) == []
    allowed = frozenset(APPENDS_ALLOWED)
    assert [key for key in sorted(allowed) if _sinks(allowed - {key}) == _sinks(allowed)] == []
    reasons = [*NO_LOGGER_NEEDED.values(), *PRINTS_TO_STDOUT.values(), *PROPAGATE_OFF.values()]
    reasons += [*UNLOGGED_ENTRIES.values(), *SILENT_BY_DESIGN.values(), *QUIET_OUTSIDE_CALLS.values()]
    reasons += [*SETUPS.values(), *APPENDS_ALLOWED.values(), *BESIDE_THE_LOG.values()]
    assert all(reasons), "each allowance names its reason"


# <<< static


# >>> content
# --- content: one real operation, no switch -------------------------------------------------------


# Each tool that takes free text, with a working value for each argument that needs one.
PLANTED_IN: dict[str, dict] = {
    "zoneedit_record_add": {"type": "A", "host": "www", "content": "192.0.2.7", "ttl": "", "prio": "",
                            "confirmed": True, "domain": tw.DOMAIN, "fields": None},
    "zoneedit_record_update": {"type": "CNAME", "host": "home", "expect_content": "target.example.net.",
                               "new_content": "new.example.", "new_ttl": "", "new_prio": "", "confirmed": True,
                               "domain": tw.DOMAIN, "expect_hash": "", "fields": None},
    "zoneedit_record_delete": {"type": "CNAME", "host": "meet", "expect_content": "target.example.net.",
                               "confirmed": True, "domain": tw.DOMAIN, "expect_hash": ""},
    "zoneedit_records": {"host": "", "domain": tw.DOMAIN},
    "zoneedit_schema": {"domain": tw.DOMAIN, "record_type": "A"},
    "zoneedit_get_skill": {"name": ""},
}
# The arguments whose planted value a tool takes. It refuses every other one, which must raise.
ACCEPTED: dict[str, set[str]] = {
    "zoneedit_record_add": {"host", "content"},
    "zoneedit_record_update": {"new_content"},
    "zoneedit_record_delete": set(),
    "zoneedit_records": {"host"},
    "zoneedit_schema": set(),
    "zoneedit_get_skill": set(),
}


@pytest.fixture
def logging_set_up(tmp_path, monkeypatch):
    """The project's own setup on a fresh root logger, so lines are read as its handlers render them."""
    monkeypatch.setenv(SWITCH_SETTING, str(tmp_path / "switch"))  # no test reads a live switch
    with log_checks.fresh_root():
        _set_up_logging()
        yield


def test_no_secret_or_message_text_reaches_a_line_at_debug(logging_set_up):
    log_checks.no_canary(_operation, PACKAGE)


@pytest.mark.parametrize("tool", sorted(PLANTED_IN))
def test_no_single_argument_reaches_a_line_at_debug(logging_set_up, tool):
    run, names, others = _arguments(tool)
    log_checks.no_argument_reaches_a_line(run, names, PACKAGE, others=others, refused=set(names) - ACCEPTED[tool])


def test_a_domain_and_a_host_the_panel_accepts_reach_no_line(logging_set_up, caplog):
    """The real read of a page that lists the domain. A name the panel knows is still the caller's."""
    domain, host = "zq-planted-zone.example", "zq-planted-host"
    with caplog.at_level(logging.DEBUG, logger=PACKAGE):
        answer = _call("zoneedit_records", {"domain": domain, "host": host}, page=tw.ListPage([domain, "other.example"]))
    assert answer["domain"] == domain
    assert "editor open" in caplog.text and "zq-planted" not in caplog.text


def test_no_secret_reaches_stderr_when_a_line_cannot_be_written(logging_set_up):
    log_checks.no_canary_on_sink_failure(_operation, logger_name=PACKAGE)


def test_an_input_cannot_forge_a_log_line(logging_set_up):
    log_checks.one_record_per_input(lambda text: _operation((text,) * 4), PACKAGE)


def test_a_full_disk_does_not_fail_the_operation(logging_set_up):
    log_checks.survives_broken_sink(_quiet_operation, PACKAGE)


def _quiet_operation():
    _operation(("a", "b", "c", "d"))


# >>> content: stdio
# A stdio server only.
def test_stdout_holds_only_protocol_messages_at_debug(tmp_path):
    argv, stdin, env = _stdio(tmp_path / "switch")
    log_checks.stdout_is_protocol_only(argv, stdin, env, canaries=log_checks.CANARIES)


# <<< content: stdio


# The server runs on the 2.x SDK. The stdio test above still reads the real stderr.
# <<< content


# >>> switch
# --- switch: the level flip on the real switch ----------------------------------------------------


@pytest.fixture
def switch(tmp_path, monkeypatch):
    """The project's own switch, pointed at a file in tmp_path. Returns (re-read call, file, advance, clock)."""
    path = tmp_path / "switch"
    monkeypatch.setenv(SWITCH_SETTING, str(path))
    with log_checks.fresh_root():
        check, advance, clock = _fit_switch(path)
        yield check, path, advance, clock


# >>> switch: running process
# The level flip, form one. A program that lives under a second leaves this out.
def test_debug_flips_on_and_off_with_no_restart(switch):
    check, path, _advance, _clock = switch
    log_checks.flips_without_restart(check, path, PACKAGE, poke=_flip_operation)


def _flip_operation():
    _operation(("a", "b", "c", "d"))


def test_a_running_process_flips_from_outside(tmp_path):
    path = tmp_path / "switch"
    start, poke = _child(path)
    log_checks.flips_in_a_child(start, poke, path)


# <<< switch: running process


# No program here that logs lives for one event.


def test_no_switch_value_silences_a_warning_or_an_error(switch):
    check, path, _advance, _clock = switch
    log_checks.never_silences_errors(check, path, PACKAGE)


def test_a_bare_switch_line_stays_in_the_package(switch):
    check, path, _advance, _clock = switch
    log_checks.bare_debug_stays_in_the_package(check, path, PACKAGE)


def test_a_switch_line_cannot_move_a_library_the_product_did_not_list(switch):
    check, path, _advance, _clock = switch
    log_checks.refuses_an_unlisted_logger(check, path, PACKAGE, LISTED_LIBRARIES)


def test_a_raised_level_reverts_by_itself(switch):
    check, path, advance, clock = switch
    log_checks.reverts_by_itself(check, path, advance, PACKAGE, clock=clock)


# <<< switch


# >>> bounded
# --- bounded: no log grows for ever ---------------------------------------------------------------
# One inner block for each way a log is bounded. Delete the ones this product does not have, their
# constants and fit functions included.
#
# A product with no log file of its own, such as a library or a stdio server whose client holds its
# stderr, deletes the other inner blocks and KEEPS "bounded: no log file". Its README then holds
# this sentence: This program writes no log file of its own.
# A product that has a log file deletes the "bounded: no log file" block.


# >>> bounded: no log file
def test_the_product_opens_no_log_file():
    found = log_reader.log_files(ROOT, FILES, frozenset(APPENDS_ALLOWED))
    assert found == [], (
        "allow a file that is not a log in APPENDS_ALLOWED with its reason, else delete this block and keep "
        f"the bounded blocks for {found}"
    )


# <<< bounded: no log file












# >>> bounded: supervisor
# The program writes stderr, and the repo ships the unit that holds it: a compose file's logging
# block, or a journald drop-in. Delete when the repo ships no such unit.
UNIT_FILE = "deploy/compose.yaml"  # its path from the root
UNIT_KIND = "compose"  # "compose" or "journald"


def test_the_supervisor_bounds_the_log():
    found = log_bounds.config_bounds((ROOT / UNIT_FILE).read_text(encoding="utf-8"), UNIT_KIND)
    assert [(one.paths, one.missing) for one in found if one.missing] == []


# <<< bounded: supervisor


# <<< bounded


# --- fitted to zoneedit-mcp -----------------------------------------------------------------------

class Refused(Exception):
    """The tool answered a refusal. Its text went to the caller that sent the value, never to a line."""


class SchemaPage(tw.ListPage):
    """The domain's editor and its add form, as `read_schema` reads them."""

    def wait_for_selector(self, selector, **kw):
        pass

    def evaluate(self, js):
        answers = {s.SETTINGS_JS: {}, s.TYPE_OPTIONS_JS: [{"value": "A", "text": "A"}],
                   s.CAPTURE_FIELDS_JS: tw.TABLE["A"], s.SELECTED_TYPE_JS: "A"}
        return answers[js] if js in answers else super().evaluate(js)


def _set_up_logging():
    zoneedit_gate.start_logging()


async def _through_the_server(name: str, arguments: dict):
    async with Client(srv.mcp) as client:
        return await client.call_tool(name, arguments)


def _call(name: str, arguments: dict, page=None, after=()) -> dict:
    """One real tool call, sent by a client through the whole server. Only the browser and `dig` are faked.
    `after` are the rows the panel shows once a write is done."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv(zoneedit_gate.TRANSPORT_ENV, "stdio")
        patch.setattr(s, "run", tw.runner_for(page))
        if name.startswith("zoneedit_record_"):
            tw.reads(patch, tw.pages_of(tw.BASE), tw.pages_of(list(after)))
            tw.fake_dig(patch, stdout="192.0.2.7\n")
        result = asyncio.run(_through_the_server(name, arguments))
    if result.is_error:
        raise Refused
    answer = json.loads(result.content[0].text)
    if "refused" in answer:
        raise Refused
    return answer


def _run_tool(tool: str, arguments: dict) -> dict:
    if tool == "zoneedit_record_add":
        shown = [tw._row("A", str(arguments["host"]), str(arguments["content"]), "h9")]
        return _call(tool, arguments, tw.add_page(), tw.BASE + shown)
    if tool == "zoneedit_record_update":
        return _call(tool, arguments, tw.FakePage(), tw.AFTER_UPDATE)
    if tool == "zoneedit_record_delete":
        return _call(tool, arguments, tw.FakePage(), tw.BASE_NO_MEET)
    return _call(tool, arguments, (SchemaPage if tool == "zoneedit_schema" else tw.ListPage)([tw.DOMAIN]))


def _arguments(tool: str):
    names = list(inspect.signature(getattr(srv, tool)).parameters)

    def run(**arguments):
        if isinstance(arguments.get("fields"), str):        # planted: a form field of that name and value
            arguments["fields"] = {arguments["fields"]: arguments["fields"]}
        return _run_tool(tool, arguments)

    return run, names, PLANTED_IN[tool]


def _operation(inputs):
    """One write that is done, then one refused call for each way in: the refusal is where a value leaks most often."""
    first, second, third, message = inputs
    done = {**PLANTED_IN["zoneedit_record_add"], "type": "TXT", "content": message}
    with suppress(Refused):         # a value the form cannot hold is refused, and its lines are read too
        _run_tool("zoneedit_record_add", done)
    for tool, planted in (("zoneedit_record_add", {"host": first, "fields": {second: third}}),
                          ("zoneedit_record_update", {"expect_content": first, "new_content": second}),
                          ("zoneedit_record_delete", {"type": third, "host": message}),
                          ("zoneedit_records", {"domain": first}), ("zoneedit_schema", {"record_type": second}),
                          ("zoneedit_get_skill", {"name": third}), (message, {})):
        with suppress(Refused):
            _run_tool(tool, {**PLANTED_IN.get(tool, {}), **planted})


SERVER = [sys.executable, str(ROOT / "zoneedit_server.py"), "--transport", "stdio"]
HANDSHAKE = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
]


def _environment(switch_file: Path) -> dict[str, str]:
    """No setting of a server that runs on this machine reaches the child, the vault CLI's path above all."""
    kept = {k: v for k, v in os.environ.items() if not k.startswith("ZONEEDIT_")}
    return {**kept, SWITCH_SETTING: str(switch_file), "ZONEEDIT_SECRETS_CLI": str(switch_file.parent / "no-vault")}


def _request(number: int, name: str, arguments: dict) -> dict:
    return {"jsonrpc": "2.0", "id": number, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def _lines(*messages) -> str:
    return "".join(json.dumps(m) + "\n" for m in messages)


def _stdio(switch_file: Path):
    """No call here gets as far as a login: each is refused on its arguments, or reads a skill."""
    switch_file.write_text("DEBUG\n")
    a, b, c, d = log_checks.CANARIES
    calls = [_request(2, "zoneedit_get_skill", {"name": a}), _request(3, "zoneedit_records", {"domain": b, "host": c}),
             _request(4, f"{d}\n{log_checks.FORGED}", {"text": d}),
             _request(5, "zoneedit_get_skill", {"name": f"x\n{log_checks.FORGED}"})]
    return SERVER, _lines(*HANDSHAKE, *calls), _environment(switch_file)


def _fit_switch(switch_file: Path):
    moved = [0.0]
    switch = zoneedit_gate.start_logging()
    switch.clock = lambda: time.time() + moved[0]

    def check():
        switch._next = 0            # a second has passed since the last look
        zoneedit_gate.check_log_switch()

    def advance(seconds):
        moved[0] += seconds

    return check, advance, switch.clock


def _child(switch_file: Path):
    held = {"sent": 1}

    def start():
        held["child"] = subprocess.Popen(SERVER, env=_environment(switch_file), text=True, start_new_session=True,
                                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        held["child"].stdin.write(_lines(*HANDSHAKE))
        return held["child"]

    def poke():
        held["sent"] += 1
        held["child"].stdin.write(_lines(_request(held["sent"], "zoneedit_get_skill", {})))
        held["child"].stdin.flush()

    return start, poke
