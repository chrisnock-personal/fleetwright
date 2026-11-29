# Releasing `fleetwright-agent` and `fleetwright-cli`

Two small distributions are published from this repository, on their own
schedule. The server is not a PyPI package: it is built and run from the repo
(see `Dockerfile` and `docker-compose.yml`).

| Distribution | Source | Command | Version lives in |
|---|---|---|---|
| `fleetwright-agent` | `agent/` | `fleetwright-agent` | `AGENT_VERSION` in `agent/fleetwright_agent.py`, and `version` in `agent/pyproject.toml` |
| `fleetwright-cli` | `cli/` | `fw` | `__version__` in `cli/fleetwright_cli/__init__.py`, and `version` in `cli/pyproject.toml` |

`tests/test_packaging.py` fails if either `pyproject.toml` disagrees with the
code's version, name, entry point or shipped files, so bump both places in the
same commit.

The agent's package ships `agent/fleetwright_agent.py` and `agent/pkgops.py`
(a symlink to `fleetwright/pkgops.py`): the server hands out exactly those two
files, so a published agent version and the bundle the server serves are always
the same code. A new agent version therefore also changes what deployed agents
self-update to once the server is updated.

## 1. Bump the version

- Agent: `AGENT_VERSION` in `agent/fleetwright_agent.py` and `version` in
  `agent/pyproject.toml`.
- CLI: `__version__` in `cli/fleetwright_cli/__init__.py` and `version` in
  `cli/pyproject.toml`.

Use [semantic versioning](https://semver.org): the agent and the CLI are both
below 1.0, so a behaviour change is a minor bump and a fix is a patch.

## 2. Run the checks

```bash
python -m pytest -q
python -m pyflakes fleetwright agent cli tests
git diff --check
```

## 3. Build and inspect

```bash
python -m venv /tmp/fw-release && /tmp/fw-release/bin/pip install build twine
/tmp/fw-release/bin/python -m build agent
/tmp/fw-release/bin/python -m build cli
/tmp/fw-release/bin/python -m twine check agent/dist/* cli/dist/*
```

The agent wheel must contain `fleetwright_agent.py`, `pkgops.py` and the
`fleetwright-agent` console script; the CLI wheel must contain every module in
`cli/fleetwright_cli/` and the `fw` console script. `python -m zipfile -l
agent/dist/*.whl` lists them.

## 4. Install the built wheels somewhere clean

```bash
python -m venv /tmp/fw-check
/tmp/fw-check/bin/pip install agent/dist/fleetwright_agent-*.whl cli/dist/fleetwright_cli-*.whl
/tmp/fw-check/bin/fleetwright-agent     # prints its usage and exits 2
/tmp/fw-check/bin/fw --version          # fw <version>
```

For the CLI, `pipx install cli/dist/fleetwright_cli-*.whl` checks the `pipx`
path too.

## 5. Upload (a maintainer, by hand)

Publishing is manual; CI never uploads and holds no tokens. Use a PyPI API
token from the environment or `~/.pypirc` — never a password, and never commit
either.

```bash
# Optional but recommended first: TestPyPI, then install from it.
/tmp/fw-release/bin/python -m twine upload --repository testpypi agent/dist/*

/tmp/fw-release/bin/python -m twine upload agent/dist/*
```

The same two commands for `cli/dist/*`. Upload only the distributions whose
version changed. A PyPI name and version cannot be reused: if a file is wrong,
bump the version, do not re-upload it. The names are `fleetwright-agent` and
`fleetwright-cli` (`fleetwright` itself is taken).

Afterwards, check that `pipx install fleetwright-cli` and
`pipx install fleetwright-agent` resolve to the new versions, and tag the
release in git (`agent-vX.Y.Z`, `cli-vX.Y.Z`).
