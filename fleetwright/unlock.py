"""Clear one account's sign-in lockout (sole-admin recovery, #86).

    docker compose exec web python -m fleetwright.unlock admin@example.com
    python -m fleetwright.unlock admin@example.com   (on the host, with the web app's environment)

Forgets the recent failed sign-ins for that email from every address, so the
account can sign in again at once. It changes no limit and no password; the
lockout also ends by itself 15 minutes after the last failure. The removal is
recorded in the audit log.
"""

from __future__ import annotations

import asyncio
import sys

from . import db


async def clear_lockout(email: str) -> bool:
    """Forget the failed sign-ins for this account. False when no account has that email."""
    email = email.strip().lower()
    if not await db.fetchone("SELECT id FROM users WHERE email = %s", email):
        return False
    # Keys are "address|email", with "*" for the per-account count; the address never has a "|".
    await db.execute(
        "DELETE FROM sign_in_failures WHERE substring(key FROM position('|' IN key) + 1) = %s", email)
    await db.audit("command line", f"Cleared the sign-in lockout for {email}")
    return True


async def _run(email: str) -> bool:
    await db.open_pool()
    try:
        return await clear_lockout(email)
    finally:
        await db.close_pool()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or not args[0].strip():
        print("usage: python -m fleetwright.unlock EMAIL", file=sys.stderr)
        return 2
    if not asyncio.run(_run(args[0])):
        print("No account has that email.", file=sys.stderr)
        return 1
    print(f"Cleared the sign-in lockout for {args[0].strip().lower()}. They can sign in now.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
