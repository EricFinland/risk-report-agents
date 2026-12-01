"""The reporting agent is document generation only: no tools, scans, network, or files.

These checks read the source of every module the reporter is built from and
fail if any of them imports something that could run a process, open a
socket, reach the network, or touch the filesystem, or calls open()/exec.
"""

import ast
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src" / "riskreport"

# The reporter and everything it imports from this package.
REPORTER_MODULES = [
    "reporter.py",
    "remediation.py",
    "sanitizer.py",
    "models.py",
    "rubric.py",
    "cvss.py",
    "__init__.py",
]

ALLOWED_IMPORTS = {
    "__future__",
    "collections",
    "dataclasses",
    "ipaddress",
    "math",
    "pydantic",
    "re",
    "typing",
    "unicodedata",
    "riskreport",
    "riskreport.cvss",
    "riskreport.models",
    "riskreport.remediation",
    "riskreport.rubric",
    "riskreport.sanitizer",
}
# Builtins called by bare name, and methods called as attributes (os.system, path.write_text).
FORBIDDEN_NAMES = {"open", "exec", "eval", "compile", "__import__", "input", "breakpoint"}
FORBIDDEN_ATTRS = {
    "system",
    "popen",
    "spawn",
    "run",
    "call",
    "urlopen",
    "connect",
    "write_text",
    "write_bytes",
    "read_text",
    "read_bytes",
    "unlink",
    "mkdir",
    "rmtree",
}


def _imports(tree: ast.AST) -> set[str]:
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            names.add(node.module or "")
    return names


@pytest.mark.parametrize("module", REPORTER_MODULES)
def test_reporter_modules_import_nothing_with_side_effects(module):
    tree = ast.parse((SRC / module).read_text(encoding="utf-8"))
    unexpected = _imports(tree) - ALLOWED_IMPORTS
    assert not unexpected, f"{module} imports {unexpected}"


@pytest.mark.parametrize("module", REPORTER_MODULES)
def test_reporter_modules_make_no_io_calls(module):
    tree = ast.parse((SRC / module).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                assert node.func.id not in FORBIDDEN_NAMES, f"{module} calls {node.func.id}()"
            elif isinstance(node.func, ast.Attribute):
                assert node.func.attr not in FORBIDDEN_ATTRS, f"{module} calls .{node.func.attr}()"


def test_reporter_has_no_way_to_turn_off_draft():
    source = (SRC / "reporter.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    render = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "render")
    params = [a.arg for a in render.args.args + render.args.kwonlyargs]
    assert params == ["doc", "report_id", "generated_at"]
