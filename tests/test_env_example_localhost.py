"""GH #97: the copied .env must not open FleetWright to every interface. The quick start says
the ports are localhost-only unless the operator changes them, so .env.example must match."""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _value(name: str) -> str:
    text = (ROOT / ".env.example").read_text()
    m = re.search(rf"^{name}=(.*)$", text, re.MULTILINE)
    assert m, f"{name} is not set in .env.example"
    return m.group(1).strip()


def test_https_port_is_localhost_by_default():
    assert _value("HTTPS_EXPOSE").startswith("127.0.0.1:")


def test_http_port_is_localhost_by_default():
    assert _value("HTTP_EXPOSE").startswith("127.0.0.1:")
