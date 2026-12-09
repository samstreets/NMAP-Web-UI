"""Command line helpers.

    python -m app.cli create-admin [--username NAME]
    python -m app.cli recover-exits --snapshot /data/rescue/app.db [--apply] [--include-unverified]
"""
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


def recover_exits(snapshot: str, apply: bool, include_unverified: bool) -> int:
    from . import rescue

    database.init_db(get_settings().database_url)
    db = database.session_factory()()
    try:
        found = rescue.find_exits(db, snapshot)
        if not found:
            print("No deleted exits found in the snapshot.")
            return 1
        results = rescue.restore_exits(db, found, include_unverified=include_unverified)
        print(f"{'Exit':32} {'Type':10} {'Owner':6} {'Config':12} Outcome")
        for rec, outcome in results:
            r = rec.row
            cfg = "ok" if rec.config_ok else "LOST"
            print(f"{r['name'][:32]:32} {r['type']:10} #{r['owner_id']:<5} {cfg:12} {outcome}")
        lost = sum(1 for rec, _ in results if not rec.config_ok)
        if apply:
            n = sum(1 for _, o in results if o.startswith("restored"))
            audit(db, "exits.recovered", ip="cli", detail={"restored": n, "snapshot": snapshot})
            db.commit()
            print(f"\nRestored {n} exit(s).")
        else:
            db.rollback()
            print("\nDry run: nothing was written. Run again with --apply to restore.")
        if lost:
            print(f"{lost} exit(s) have config LOST (overwritten in the file). Restored with --include-unverified,")
            print("they keep their name, type and notes; edit each one and paste its config again.")
        return 0
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="app.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    ca = sub.add_parser("create-admin", help="create an admin account (prompts for the password)")
    ca.add_argument("--username")
    rx = sub.add_parser("recover-exits", help="recover deleted exits from a raw copy of the database file")
    rx.add_argument("--snapshot", required=True, help="path to a byte-for-byte copy of app.db (its -wal file next to it, if any)")
    rx.add_argument("--apply", action="store_true", help="write the recovered exits (default: dry run)")
    rx.add_argument("--include-unverified", action="store_true", help="also restore exits whose config is lost (name/type/notes only)")
    args = p.parse_args(argv)
    if args.cmd == "create-admin":
        return create_admin(args.username)
    if args.cmd == "recover-exits":
        return recover_exits(args.snapshot, args.apply, args.include_unverified)
    return 2


if __name__ == "__main__":
    sys.exit(main())
