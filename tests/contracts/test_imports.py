"""threadline.contracts imports nothing outside itself and the allowed libraries (P1-01).

import-linter already forbids other Threadline modules (contracts-independent); this test
also pins the third-party libraries, by reading every import statement in the package.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import threadline.contracts as package

ALLOWED_THIRD_PARTY = {"pydantic", "pyarrow"}
OWN_PACKAGE = "threadline.contracts"


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module)
    return modules


def test_contracts_import_only_stdlib_pydantic_pyarrow_and_themselves() -> None:
    package_dir = Path(package.__file__).parent
    offenders: dict[str, set[str]] = {}
    for path in sorted(package_dir.glob("*.py")):
        for module in _imported_modules(path):
            top = module.split(".")[0]
            allowed = (
                module == OWN_PACKAGE
                or module.startswith(f"{OWN_PACKAGE}.")
                or top in sys.stdlib_module_names
                or top == "__future__"
                or top in ALLOWED_THIRD_PARTY
            )
            if not allowed:
                offenders.setdefault(path.name, set()).add(module)
    assert offenders == {}


def test_no_relative_imports() -> None:
    package_dir = Path(package.__file__).parent
    for path in package_dir.glob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        relative = [n for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level > 0]
        assert relative == [], f"{path.name} uses a relative import"


def test_detector_catches_a_forbidden_import(tmp_path: Path) -> None:
    sample = tmp_path / "bad.py"
    sample.write_text("import requests\nfrom threadline.core import ids\n", encoding="utf-8")
    assert _imported_modules(sample) == {"requests", "threadline.core"}
