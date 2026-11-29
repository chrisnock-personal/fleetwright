"""Packaging: what the two PyPI distributions (fleetwright-agent and
fleetwright-cli) say they ship, that their versions match the code, and that the
agent still works from an installed layout (its two modules side by side, with
no FleetWright checkout on the path)."""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

tomllib = pytest.importorskip("tomllib", reason="reading pyproject.toml needs Python 3.11+")

ROOT = Path(__file__).resolve().parent.parent
AGENT_DIR = ROOT / "agent"
CLI_DIR = ROOT / "cli"


def project(dist_dir: Path) -> dict:
    return tomllib.loads((dist_dir / "pyproject.toml").read_text())["project"]


def setuptools_config(dist_dir: Path) -> dict:
    return tomllib.loads((dist_dir / "pyproject.toml").read_text())["tool"]["setuptools"]


def version_in(path: Path, name: str) -> str:
    m = re.search(rf'^{name} = "([^"]+)"', path.read_text(), re.M)
    assert m, f"no {name} in {path}"
    return m.group(1)


def test_both_distributions_ship_the_licence():
    # A symlink to the repository's LICENSE, so both wheels and sdists carry it
    # (setuptools finds it next to each pyproject.toml).
    for dist_dir in (AGENT_DIR, CLI_DIR):
        assert (dist_dir / "LICENSE").resolve() == ROOT / "LICENSE"


# ─── fleetwright-agent ──────────────────────────────────────────────────────

def test_agent_distribution_metadata():
    p = project(AGENT_DIR)
    assert p["name"] == "fleetwright-agent"
    assert p["requires-python"] == ">=3.10"
    assert p["scripts"] == {"fleetwright-agent": "fleetwright_agent:cli"}
    # websockets is the agent's only dependency (the WebSocket client); pkgops
    # and the agent itself are standard library only.
    assert [re.split(r"[<>=!~ ]", r)[0] for r in p["dependencies"]] == ["websockets"]


def test_agent_package_version_matches_the_agent():
    assert project(AGENT_DIR)["version"] == version_in(AGENT_DIR / "fleetwright_agent.py", "AGENT_VERSION")


def test_agent_ships_the_two_files_it_runs():
    assert setuptools_config(AGENT_DIR)["py-modules"] == ["fleetwright_agent", "pkgops"]
    # pkgops.py is the server's own file, symlinked rather than copied: the
    # served installer, the SSH path and the wheel must all run the same code.
    assert (AGENT_DIR / "pkgops.py").resolve() == (ROOT / "fleetwright" / "pkgops.py").resolve()


def test_the_agent_runs_from_an_installed_layout(tmp_path):
    """Copy what the wheel puts in site-packages (two modules, no checkout) and
    run the console entry point there, as `pip install` would."""
    for name in ("fleetwright_agent.py", "pkgops.py"):
        (tmp_path / name).write_bytes((AGENT_DIR / name).read_bytes())
    env = {**os.environ, "PYTHONPATH": str(tmp_path), "PYTHONNOUSERSITE": "1"}
    code = ("import sys, fleetwright_agent, pkgops; "
            "print(fleetwright_agent.AGENT_VERSION, pkgops.VERSION); "
            "sys.argv = ['fleetwright-agent']; "
            "raise SystemExit(fleetwright_agent.cli())")
    r = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, env=env,
                       capture_output=True, text=True)
    assert r.returncode == 2, r.stderr      # no command: it prints its usage
    out = r.stdout.splitlines()
    assert out[0].startswith(version_in(AGENT_DIR / "fleetwright_agent.py", "AGENT_VERSION") + " ")
    assert "FleetWright agent." in out


# ─── fleetwright-cli ────────────────────────────────────────────────────────

def test_cli_distribution_metadata():
    p = project(CLI_DIR)
    assert p["name"] == "fleetwright-cli"
    assert p["requires-python"] == ">=3.10"
    assert p["scripts"] == {"fw": "fleetwright_cli.main:main"}
    assert p["dependencies"] == []          # the client is standard library only


def test_cli_package_version_matches_the_cli():
    assert project(CLI_DIR)["version"] == version_in(CLI_DIR / "fleetwright_cli" / "__init__.py", "__version__")


def test_cli_ships_every_module():
    assert setuptools_config(CLI_DIR)["packages"] == ["fleetwright_cli"]
    # Modules only: nothing here needs package-data entries.
    files = [p for p in (CLI_DIR / "fleetwright_cli").iterdir() if p.name != "__pycache__"]
    assert all(p.is_file() and p.suffix == ".py" for p in files)


def test_cli_entry_point_runs(capsys):
    sys.path.insert(0, str(CLI_DIR))        # as tests/test_cli.py does
    from fleetwright_cli.main import main as fw

    assert fw(["--version"]) == 0
    assert capsys.readouterr().out.strip() == \
        f"fw {version_in(CLI_DIR / 'fleetwright_cli' / '__init__.py', '__version__')}"
