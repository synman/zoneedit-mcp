"""pyproject.toml, the imports and the README's Dependencies section must agree. No network.

A shared virtualenv holds every package, so the suite stays green while a module imports something this project
never declared. A package that only arrives with another one leaves when that one drops it. These tests read the
files instead, see imports inside functions too, and check names, never versions.
Limit: they see packages, not external programs such as `dig` or Chrome.
"""
from __future__ import annotations

import ast
import re
import sys
import tomllib
from pathlib import Path

from test_dependencies_declared import ROOT, _dependencies_section, _tracked_py

# Import name to package name, where the two differ.
PACKAGE_OF = {"yaml": "pyyaml"}


def _runtime_python() -> list[str]:
    kept = [name for name in _tracked_py() if not name.startswith("tests/")]
    assert len(kept) >= 10, kept  # a listing that found nothing would pass
    return kept


def _name(requirement: str) -> str:
    return re.match(r"[\w.-]+", requirement).group().lower().replace("_", "-")


def declared() -> set[str]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    return {_name(line) for line in project["dependencies"]}


def outside_imports() -> dict[str, str]:
    """Each package the runtime code imports, with one file that does."""
    files = _runtime_python()
    own = {Path(name).stem for name in files}
    found: dict[str, str] = {}
    for name in files:
        for node in ast.walk(ast.parse((ROOT / name).read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                tops = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                tops = [node.module.split(".")[0]]
            else:
                continue
            for top in tops:
                if top not in own and top not in sys.stdlib_module_names:
                    found.setdefault(PACKAGE_OF.get(top, top).lower().replace("_", "-"), name)
    return found


def test_every_package_the_server_imports_is_declared():
    missing = {package: path for package, path in outside_imports().items() if package not in declared()}
    assert missing == {}, f"imported but not declared in pyproject.toml: {missing}"


def test_nothing_is_declared_that_is_not_imported():
    assert declared() - set(outside_imports()) == set()


def test_the_readme_names_every_declared_package():
    assert declared() - _dependencies_section() == set()


def test_an_import_inside_a_function_is_seen():
    """`main` imports uvicorn and the browser run imports patchright, both inside a function."""
    assert {"uvicorn", "patchright"} <= set(outside_imports())
