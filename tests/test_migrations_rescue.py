"""Migrations must never delete data, and deleted exits can be carved back out of a database copy."""
from __future__ import annotations

import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _alembic(db_path: str, *args: str) -> None:
    env = dict(os.environ, DATABASE_URL=f"sqlite:///{db_path}", PYTHONPATH=f"{ROOT / 'common'}:{ROOT / 'web'}")
    subprocess.run([sys.executable, "-m", "alembic", *args], cwd=ROOT / "web", env=env, check=True, capture_output=True)


def _count(db_path: str, table: str) -> int:
    with sqlite3.connect(db_path) as c:
        return c.execute(f"select count(*) from {table}").fetchone()[0]


def test_migrations_keep_users_children(tmp_path):
    """Rebuilding `users` (or any parent table) must not cascade-delete exits, scans or recovery codes."""
    db = str(tmp_path / "m.db")
    _alembic(db, "upgrade", "0003")
    with sqlite3.connect(db) as c:
        c.execute("insert into users(id,username,password_hash,role,is_active,must_change_password,totp_enabled,created_at)"
                  " values(1,'a','x','admin',1,0,1,'2026-01-01 00:00:00')")
        c.execute("insert into exits(id,owner_id,name,notes,type,visibility,config_enc,preview_json,created_at,updated_at,full_scan)"
                  " values(1,1,'vpn','','wireguard','private',x'00','{}','2026-01-01 00:00:00','2026-01-01 00:00:00',0)")
        c.execute("insert into recovery_codes(user_id,code_hash,created_at) values(1,'h','2026-01-01 00:00:00')")
    _alembic(db, "upgrade", "head")
    assert (_count(db, "users"), _count(db, "exits"), _count(db, "recovery_codes")) == (1, 1, 1)
    _alembic(db, "downgrade", "0003")
    assert (_count(db, "users"), _count(db, "exits"), _count(db, "recovery_codes")) == (1, 1, 1)
    _alembic(db, "upgrade", "head")
    assert _count(db, "exits") == 1


def test_recover_deleted_exits(db):
    import json
    import secrets

    from app import rescue
    from conftest import make_user
    from scanner_common.config import get_settings
    from scanner_common.crypto import decrypt_json, encrypt_json
    from scanner_common.models import Exit

    owner = make_user(db, "olga")
    configs = {
        "small wg": {"config": "[Interface]\nPrivateKey = " + secrets.token_urlsafe(32)},
        "proxy": {"scheme": "socks5", "host": "1.2.3.4", "port": 1080, "password": "pw"},
        "big ovpn": {"config": "client\n<ca>\n" + secrets.token_hex(6000) + "\n</ca>\n"},  # needs overflow pages
    }
    for i, (name, cfg) in enumerate(configs.items()):
        db.add(Exit(owner_id=owner.id, name=name, notes=f"n{i}", type="proxy" if name == "proxy" else "wireguard",
                    visibility="private", config_enc=encrypt_json(cfg), preview_json=json.dumps({"i": i})))
    db.commit()
    live = get_settings().database_url[len("sqlite:///"):]

    def snapshot() -> Path:
        d = Path(tempfile.mkdtemp(prefix="mes-snap-"))
        for suffix in ("", "-wal"):
            if os.path.exists(live + suffix):
                shutil.copyfile(live + suffix, d / ("app.db" + suffix))
        return d / "app.db"

    # Record decoding and overflow-chain following, on rows that are still intact.
    by_name = {r.row["name"]: r for r in rescue.find_exits(db, snapshot())}
    for name, cfg in configs.items():
        assert by_name[name].config_ok and decrypt_json(by_name[name].row["config_enc"]) == cfg

    db.query(Exit).delete()
    db.commit()
    assert db.query(Exit).count() == 0
    snap = snapshot()

    found = rescue.find_exits(db, snap)
    by_name = {r.row["name"]: r for r in found}
    assert set(configs) <= set(by_name)
    for name in ("small wg", "proxy"):  # single-page rows stay intact once deleted
        assert by_name[name].config_ok and decrypt_json(by_name[name].row["config_enc"]) == configs[name]
    # A freed overflow page may be reused for the freelist, damaging that config: it must then be
    # reported as lost, never restored corrupted.
    big = by_name["big ovpn"]
    assert big.config_ok is False or decrypt_json(big.row["config_enc"]) == configs["big ovpn"]

    results = rescue.restore_exits(db, found, include_unverified=True)
    db.commit()
    assert sum(o.startswith("restored") for _, o in results) == len(configs)
    restored = {e.name: e for e in db.query(Exit).all()}
    assert decrypt_json(restored["proxy"].config_enc) == configs["proxy"]
    assert restored["proxy"].owner_id == owner.id and restored["proxy"].notes == "n1"
    if not big.config_ok:
        assert restored["big ovpn"].last_test_ok is False and "paste the config" in restored["big ovpn"].last_test_error
    # running it again adds nothing
    again = rescue.restore_exits(db, rescue.find_exits(db, snap), include_unverified=True)
    assert not any(o.startswith("restored") for _, o in again)


def test_rescue_rejects_non_sqlite(tmp_path):
    from app import rescue

    p = tmp_path / "x.db"
    p.write_bytes(b"not a database")
    with pytest.raises(ValueError):
        rescue.load_raw(p)


def test_admin_can_restore_deleted_direct_exit(client, db):
    from app.directexit import ensure_direct_exit
    from conftest import login_as, make_user
    from scanner_common.models import Exit

    admin = make_user(db, "dora", role="admin")
    user = make_user(db, "ugo")
    ensure_direct_exit(db)
    db.commit()
    db.query(Exit).filter(Exit.type == "direct").delete()  # what the 0004 bug did; the "seeded" flag stays
    db.commit()

    login_as(client, db, user)
    assert "Restore Direct exit" not in client.get("/exits").text
    assert client.post("/exits/direct/restore", follow_redirects=False).status_code == 403

    login_as(client, db, admin)
    assert "Restore Direct exit" in client.get("/exits").text
    assert client.post("/exits/direct/restore", follow_redirects=False).status_code == 303
    db.expire_all()
    assert db.query(Exit).filter(Exit.type == "direct").count() == 1
    assert "Restore Direct exit" not in client.get("/exits").text
    # idempotent
    client.post("/exits/direct/restore", follow_redirects=False)
    db.expire_all()
    assert db.query(Exit).filter(Exit.type == "direct").count() == 1
