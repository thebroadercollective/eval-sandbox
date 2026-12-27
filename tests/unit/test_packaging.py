"""install.sh, pyproject.toml and requirements.lock must agree with each other and with constants.py.

install.sh itself runs only on the VM.
"""

import ast
import inspect
import re
import subprocess
import tomllib
from pathlib import Path

import pytest

from eval_sandbox import apply, constants

ROOT = Path(__file__).resolve().parents[2]
INSTALL = (ROOT / "install.sh").read_text()
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text())


def locked() -> dict[str, tuple[str, list[str]]]:
    """Name -> version and hashes, from requirements.lock. Any line that is not a pinned version or its hash fails."""
    entries: dict[str, tuple[str, list[str]]] = {}
    for line in (ROOT / "requirements.lock").read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if pin := re.fullmatch(r"([a-z0-9-]+)==([^\s;]+)( ; [^\\]+)? \\", line):
            entries[pin[1]] = (pin[2], [])
        elif digest := re.fullmatch(r"    --hash=sha256:([0-9a-f]{64})( \\)?", line):
            entries[list(entries)[-1]][1].append(digest[1])
        else:
            pytest.fail(f"unexpected line in requirements.lock: {line}")
    return entries


def test_lock_has_the_versions_of_pyproject() -> None:
    pins = dict(dependency.split("==") for dependency in PYPROJECT["project"]["dependencies"])
    assert pins
    assert {name: locked()[name][0] for name in pins} == pins


def test_requirements_lock_is_up_to_date_with_uv_lock() -> None:
    packages = {package["name"]: package for package in tomllib.loads((ROOT / "uv.lock").read_text())["package"]}
    needed, todo = set(), [PYPROJECT["project"]["name"]]
    while todo:  # everything the project needs, without the development tools
        for dependency in packages[todo.pop()].get("dependencies", []):
            if dependency["name"] not in needed:
                needed.add(dependency["name"])
                todo.append(dependency["name"])
    assert {name: version for name, (version, _) in locked().items()} == {n: packages[n]["version"] for n in needed}


def test_version() -> None:
    assert constants.VERSION == PYPROJECT["project"]["version"]


def test_every_entry_has_a_hash() -> None:
    assert [name for name, (_, hashes) in locked().items() if not hashes] == []


def test_install_sh_is_valid_bash() -> None:
    result = subprocess.run(["bash", "-n", ROOT / "install.sh"], capture_output=True, text=True)
    assert (result.returncode, result.stderr) == (0, "")
    assert (ROOT / "install.sh").stat().st_mode & 0o111


def test_install_sh_uses_the_values_of_constants() -> None:
    values: dict[str, object] = dict(re.findall(r"^([A-Z_]+)=(.+)$", INSTALL, re.MULTILINE))
    values["WINDOW_MARK"] = int(str(values["WINDOW_MARK"]), 16)
    values["WINDOW_SECONDS"] = int(str(values["WINDOW_SECONDS"]))
    values["BASE_PACKAGES"] = tuple(str(values["BASE_PACKAGES"]).strip("()").split())
    expected = ("INSTALL_ROOT", "ETC", "STATE", "NFT_TABLE", "WINDOW_MARK", "WINDOW_SECONDS", "BASE_PACKAGES")
    assert values == {name: getattr(constants, name) for name in expected}

    # The comparison above only means something if the values are not repeated further down.
    code = "\n".join(line for line in INSTALL.splitlines() if not line.startswith("#"))
    for value in (constants.INSTALL_ROOT, constants.ETC, constants.STATE, "0x5eb", "3600"):
        assert code.count(value) == 1, value
    assert f"inet {constants.NFT_TABLE}" not in code


def test_paths_that_install_sh_derives() -> None:
    assert "venv=$INSTALL_ROOT/venv\n" in INSTALL and "#!$venv/bin/python -I\n" in INSTALL
    assert constants.VENV_PYTHON == f"{constants.INSTALL_ROOT}/venv/bin/python"
    assert 'replace_tree "$here/harness" "$INSTALL_ROOT/harness"\n' in INSTALL
    assert constants.HARNESS_SOURCE_ROOT == f"{constants.INSTALL_ROOT}/harness"
    assert "$ETC/config.toml" in INSTALL
    assert constants.CONFIG_PATH == f"{constants.ETC}/config.toml"


def test_no_run_can_start_after_an_interrupted_install() -> None:
    assert constants.GENERATED == f"{constants.ETC}/generated"
    remove = INSTALL.index('rm -f "$ETC/generated/applied.json"\n')
    assert "applied.json" in inspect.getsource(apply._applied_file)
    body = INSTALL[INSTALL.index("# --- packages") :]
    first_changes = ("\nopen_window\n", "\nsystemctl stop", "\ndpkg --configure", '\n"${apt[@]}"', "\nreplace_tree")
    assert remove < min(INSTALL.index(body) + body.index(change) for change in first_changes)


def code_strings(path: Path) -> list[str]:
    """What a file could execute: the string literals of Python code, or the lines of other files, without comments."""
    if path.suffix != ".py":
        return [line for line in path.read_text().splitlines() if not line.lstrip().startswith("#")]
    tree = ast.parse(path.read_text())
    docstrings = {id(node.value) for node in ast.walk(tree) if isinstance(node, ast.Expr)}
    constants_in_code = [
        node for node in ast.walk(tree) if isinstance(node, ast.Constant) and id(node) not in docstrings
    ]
    return [node.value for node in constants_in_code if isinstance(node.value, str)]


def test_nothing_runs_autoremove() -> None:
    """After packages were purged, it could remove much of the system."""
    files = [ROOT / "install.sh"]
    files += [p for p in (ROOT / "src").rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    assert len(files) > 5
    offenders = [str(p) for p in files if any(re.search("auto-?remove", text) for text in code_strings(p))]
    assert offenders == []
