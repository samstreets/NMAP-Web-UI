"""Command line helpers: `python -m app.cli create-admin [--username NAME]`."""
from __future__ import annotations

import argparse
import getpass
import sys

from scanner_common.config import get_settings
from scanner_common.models import KeyValue, ROLE_ADMIN

from . import database
from .audit import audit
from .routers.auth import create_user


def create_admin(username: str | None) -> int:
    database.init_db(get_settings().database_url)
    db = database.session_factory()()
    try:
        if not username:
            username = input("Admin username: ").strip()
        while True:
            pw = getpass.getpass("Password: ")
            if pw != getpass.getpass("Repeat password: "):
                print("Passwords do not match.", file=sys.stderr)
                continue
            try:
                user = create_user(db, username, pw, ROLE_ADMIN)
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                if "username" in str(exc).lower():
                    return 1
                continue
            break
        db.query(KeyValue).filter(KeyValue.key == "setup_token_sha256").delete()
        audit(db, "user.created", actor=user, ip="cli", target_type="user", target_id=user.id, detail={"role": ROLE_ADMIN, "via": "cli"})
        db.commit()
        print(f"Admin '{user.username}' created. Log in to enrol two-factor authentication.")
        return 0
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="app.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    ca = sub.add_parser("create-admin", help="create an admin account (prompts for the password)")
    ca.add_argument("--username")
    args = p.parse_args(argv)
    if args.cmd == "create-admin":
        return create_admin(args.username)
    return 2


if __name__ == "__main__":
    sys.exit(main())
