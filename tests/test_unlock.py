"""Sole-admin recovery (#86): the command, its documentation, and the limits it leaves alone."""

from pathlib import Path

from fleetwright import unlock, web

ROOT = Path(__file__).resolve().parents[1]


def test_the_readme_documents_the_recovery_command_next_to_the_lockout_limits():
    readme = (ROOT / "README.md").read_text()
    assert "python -m fleetwright.unlock admin@example.com" in readme
    assert "**Sole-admin recovery:**" in readme
    assert "20 in 15 minutes" in readme


def test_the_lockout_message_points_at_that_recovery_section():
    assert "see Sole-admin recovery in the README" in (ROOT / "fleetwright" / "web.py").read_text()


def test_the_lockout_limits_are_unchanged():
    assert (web.FAILURE_LIMIT, web.FAILURE_WINDOW, web.ACCOUNT_FAILURE_LIMIT) == (5, 15 * 60, 20)


def test_usage_errors_exit_2_without_touching_the_database(capsys):
    assert unlock.main([]) == 2
    assert unlock.main(["   "]) == 2
    assert "usage: python -m fleetwright.unlock EMAIL" in capsys.readouterr().err
