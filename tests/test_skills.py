"""The served skill: the lookup table, both protocol paths over HTTP, the instructions, the facts in
SKILL.md pinned to the code, and the packaging that ships the skills folder. No test reaches ZoneEdit."""
import asyncio
import importlib.util
import json
import logging
import re
from pathlib import Path

import pytest
from mcp.extensions.skills.server import Skills
from mcp.shared.exceptions import MCPError

import zoneedit_gate
import zoneedit_server as srv
import zoneedit_session
import zoneedit_skills
import zoneedit_tools
from test_protocol_paths import REFUSAL, TOKEN, _run_client, _text, mount  # noqa: F401 (the fixture)

REPO = Path(__file__).resolve().parent.parent
SKILL_PATH = REPO / "skills" / "dns-changes" / "SKILL.md"
TEXT = SKILL_PATH.read_bytes().decode("utf-8")
URI = "skill://dns-changes/SKILL.md"
TOOL = "zoneedit_get_skill"
DESCRIPTION = ("Use before you change a DNS record with zoneedit-mcp, and when a call fails, latches "
               "or returns outcome unknown.")
TRAVERSAL = ["nope", "..", "../../zoneedit_gate.py", "../skills/dns-changes", "/etc/passwd",
             str(SKILL_PATH), "DNS-CHANGES", "dns-changes/", "dns-changes/SKILL.md"]
PROTOCOLS = ["auto", "legacy"]


def test_empty_name_lists_the_skills_with_their_descriptions():
    assert zoneedit_skills.get_skill() == {"skills": {"dns-changes": DESCRIPTION}}


def test_a_known_name_returns_the_whole_file_byte_for_byte():
    result = zoneedit_skills.get_skill("dns-changes")
    assert result == {"name": "dns-changes", "text": TEXT}
    assert result["text"].encode("utf-8") == SKILL_PATH.read_bytes()


@pytest.mark.parametrize("name", TRAVERSAL)
def test_anything_else_is_refused_and_no_file_is_opened_from_it(name):
    assert zoneedit_skills.get_skill(name) == {
        "ok": False, "refused": "unknown_skill", "skills": ["dns-changes"]}


def test_a_broken_skill_folder_stops_the_start(tmp_path):
    (tmp_path / "bad").mkdir()
    (tmp_path / "bad" / "SKILL.md").write_text("no frontmatter here\n", encoding="utf-8")
    with pytest.raises(Exception):
        Skills(tmp_path)


@pytest.mark.parametrize("mode", PROTOCOLS)
def test_skill_resource_is_refused_without_bearer_and_served_with_it(mount, mode):
    async def tokenless(client):
        try:
            await client.read_resource(URI)
        except MCPError as error:
            return str(error)
        return ""

    async def with_bearer(client):
        return (await client.read_resource(URI)).contents[0].text

    assert REFUSAL in _run_client(mount, mode, None, tokenless)
    assert _run_client(mount, mode, TOKEN, with_bearer) == TEXT


@pytest.mark.parametrize("mode", PROTOCOLS)
def test_skill_tool_is_refused_without_bearer_and_returns_the_text_with_it(mount, mode):
    async def call(client):
        return await client.call_tool(TOOL, {"name": "dns-changes"})

    refused = _run_client(mount, mode, None, call)
    assert refused.is_error is True
    assert REFUSAL in _text(refused)
    served = _run_client(mount, mode, TOKEN, call)
    assert served.is_error is not True
    assert json.loads(_text(served))["text"] == TEXT


def test_the_skill_tool_declares_its_read_only_annotations():
    tool = next(t for t in asyncio.run(srv.mcp.list_tools()) if t.name == TOOL)
    assert tool.annotations.title == "ZoneEdit Get Skill"
    assert tool.annotations.read_only_hint is True
    assert tool.annotations.destructive_hint is False
    assert tool.annotations.idempotent_hint is True
    assert tool.annotations.open_world_hint is False


def test_instructions_are_under_the_cap_and_name_the_skill_and_the_tool():
    text = srv.mcp.instructions
    assert len(text) < 1928
    assert "dns-changes" in text and TOOL in text and URI in text


def test_skill_facts_match_the_code():
    assert f"{zoneedit_session.LATCH_S} s" in TEXT
    assert f"{zoneedit_session.RUN_DEADLINE_S} s" in TEXT
    assert f"{zoneedit_session.LOCK_WAIT_S} s" in TEXT


def test_every_backticked_code_in_the_skill_exists_in_the_serving_source():
    source = "\n".join(p.read_text(encoding="utf-8") for p in REPO.glob("zoneedit_*.py"))
    tokens = {t for t in re.findall(r"`([A-Za-z][A-Za-z0-9_]*)`", TEXT) if not t.startswith("zoneedit_")}
    assert "bad_host" in tokens and "RunBusy" in tokens
    missing = sorted(t for t in tokens if t not in source)
    assert missing == []


def test_dockerfile_copies_the_skills_folder_and_the_module():
    text = (REPO / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^COPY skills \./skills$", text, re.M)
    assert re.search(r"^COPY .*\bzoneedit_skills\.py\b.* \./$", text, re.M)
    assert '"mcp[skills]==' in text


def test_pyproject_declares_the_skills_extra_and_the_module():
    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    assert '"mcp[skills]>=2.4,<3"' in text
    assert '"zoneedit_skills"' in text


def test_version_gate_counts_the_skill_and_its_module_as_serving():
    spec = importlib.util.spec_from_file_location("version_bump_gate", REPO / "hooks" / "version_bump_gate.py")
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    assert gate.is_serving("skills/dns-changes/SKILL.md")
    assert gate.is_serving("zoneedit_skills.py")
    assert not gate.is_serving("tests/test_skills.py")


def test_selftest_runner_failure_text_reaches_no_log_record(mount, monkeypatch, caplog):
    """zoneedit_selftest has no ToolError wrapper: a runner failure must not leak its text to any log."""
    marker = "marker-7f3a-do-not-log"

    def raiser(*args, **kwargs):
        raise RuntimeError(marker)

    monkeypatch.setattr(zoneedit_session, "run", raiser)
    zoneedit_gate.configure_call_log()
    caplog.set_level(logging.DEBUG)

    async def call(client):
        return await client.call_tool("zoneedit_selftest", {})

    result = _run_client(mount, "auto", TOKEN, call)
    assert json.loads(_text(result)) == {"ok": False, "error_type": "RuntimeError"}
    assert caplog.records, "the call logged nothing, so the check proves nothing"
    leaked = [record.name for record in caplog.records
              if marker in logging.Formatter().format(record)]
    assert leaked == []


def test_a_plain_install_ships_every_skill_file():
    """`pip install .` must give a server that starts: the skills folder ships beside the modules."""
    import tomllib
    st = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
    files = {p for p in (REPO / "skills").rglob("*") if p.is_file()}
    assert st["packages"] == ["zoneedit_skill_files"] and st["package-dir"] == {"zoneedit_skill_files": "skills"}
    assert files and files == {p for g in st["package-data"]["zoneedit_skill_files"] for p in (REPO / "skills").glob(g)}


def test_every_documented_install_line_names_the_skills_extra():
    docs = [REPO / "README.md", *(REPO / "docs").glob("*.md")]
    lines = [line for p in docs for line in p.read_text(encoding="utf-8").splitlines() if re.search(r"mcp(\[skills\])?>=2", line)]
    assert lines, "no install line found: the scan would be vacuous"
    assert [line for line in lines if re.search(r"mcp>=2", line)] == []


def test_the_skill_gives_both_spellings_of_each_login_error():
    names = {"login_failed": "LoginFailed", "login_latched": "LoginLatched",
             "second_factor_required": "SecondFactorRequired", "second_factor_rejected": "SecondFactorRejected"}
    source = (REPO / "zoneedit_tools.py").read_text(encoding="utf-8")
    for selftest_word, raised in names.items():
        assert zoneedit_tools.safe_error(getattr(zoneedit_session, raised)()) == raised
        assert f'"{selftest_word}"' in source
        assert f"`{selftest_word}` or `{raised}`" in TEXT
    assert zoneedit_session.PasswordResetRequired.error_type == "password_reset_required"


def test_the_skill_never_tells_a_caller_to_resend_a_write_that_ran_out_of_time():
    line = next(x for x in TEXT.splitlines() if x.startswith("- `RunDeadlineExceeded`"))
    assert "On a read or a preview" in line and "`outcome` `unknown`" in line and "`zoneedit_records` first" in line


def test_an_installed_copy_serves_only_its_own_skill_folder(tmp_path):
    """Two servers installed in one venv: a neighbour's generic ``skills`` folder is never served."""
    import importlib.util
    for folder, name in (("zoneedit_skill_files", "ours"), ("skills", "theirs")):
        (tmp_path / folder / name).mkdir(parents=True)
        (tmp_path / folder / name / "SKILL.md").write_text(f"---\nname: {name}\ndescription: d\n---\n", encoding="utf-8")
    copy = tmp_path / "zoneedit_skills.py"
    copy.write_bytes((REPO / "zoneedit_skills.py").read_bytes())
    spec = importlib.util.spec_from_file_location("installed_copy", copy)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert list(module.get_skill()["skills"]) == ["ours"]
