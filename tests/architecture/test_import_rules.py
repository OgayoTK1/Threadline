"""Import rules from TAD section 3 are enforced by import-linter (P0-01).

The violation test works on a copy of the package in a temporary directory, so a
failing or interrupted run can never leave a forbidden import in the real source tree.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
EXPECTED_CONTRACTS = 17


def _lint_imports_executable() -> str:
    found = shutil.which("lint-imports", path=str(Path(sys.executable).parent))
    if found is None:
        raise RuntimeError("lint-imports is not installed in this environment")
    return found


def _lint_imports(cwd: Path, src: Path) -> subprocess.CompletedProcess[str]:
    # PYTHONPATH comes before site-packages, so the copy shadows the editable install.
    env = {**os.environ, "PYTHONPATH": str(src)}
    return subprocess.run(
        [_lint_imports_executable(), "--no-cache"],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _copy_project(dest: Path) -> Path:
    shutil.copy(REPO_ROOT / "pyproject.toml", dest / "pyproject.toml")
    shutil.copytree(
        REPO_ROOT / "src",
        dest / "src",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    return dest / "src"


def test_current_tree_keeps_every_contract() -> None:
    result = _lint_imports(REPO_ROOT, REPO_ROOT / "src")
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"Contracts: {EXPECTED_CONTRACTS} kept, 0 broken." in result.stdout


@pytest.mark.parametrize(
    ("module_file", "forbidden_import", "broken_contract"),
    [
        ("engine/_violation.py", "import threadline.ai", "engine must not import ai"),
        (
            "tasks/ai_tasks.py",
            "import threadline.security",
            "tasks.ai_tasks must not import security",
        ),
        ("contracts/_violation.py", "import threadline.core", "contracts imports no other"),
    ],
)
def test_forbidden_import_breaks_lint(
    tmp_path: Path, module_file: str, forbidden_import: str, broken_contract: str
) -> None:
    src = _copy_project(tmp_path)
    target = src / "threadline" / module_file
    existing = target.read_text(encoding="utf-8") if target.exists() else ""
    target.write_text(existing + f"\n{forbidden_import}  # deliberate violation\n", "utf-8")

    result = _lint_imports(tmp_path, src)

    assert result.returncode != 0, result.stdout
    assert "1 broken" in result.stdout
    assert broken_contract in result.stdout


def test_indirect_import_breaks_lint(tmp_path: Path) -> None:
    """engine -> transforms -> ai is still a violation (indirect imports count)."""
    src = _copy_project(tmp_path)
    (src / "threadline" / "transforms" / "_bridge.py").write_text("import threadline.ai\n")
    (src / "threadline" / "engine" / "_violation.py").write_text(
        "import threadline.transforms._bridge\n"
    )

    result = _lint_imports(tmp_path, src)

    assert result.returncode != 0, result.stdout
    assert "engine must not import ai" in result.stdout
