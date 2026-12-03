"""The built-in Direct exit: seeded once, shared, not editable, ticked by default, can be disabled."""
from __future__ import annotations

from conftest import login_as, make_user

from scanner_common.config import get_settings
from scanner_common.models import ROLE_ADMIN, Exit, ScanJob


def _make_admin(db, name="boss"):
    from app.routers.auth import create_user

    u = create_user(db, name, "a long admin passphrase", ROLE_ADMIN)
    db.commit()
    return u


def _direct(db):
    return db.query(Exit).filter_by(type="direct").all()


def test_seeded_once_when_first_admin_is_created(db):
    _make_admin(db)
    _make_admin(db, "boss2")
    ex = _direct(db)
    assert len(ex) == 1 and ex[0].visibility == "shared" and ex[0].name.startswith("Direct")


def test_existing_install_gets_it_on_startup(db):
    from app.main import ensure_setup_token

    make_user(db, "oldadmin", role="admin")  # created without create_user, like a pre-upgrade install
    assert not _direct(db)
    ensure_setup_token()
    db.expire_all()
    assert len(_direct(db)) == 1


def test_deleted_direct_exit_stays_deleted(client, db):
    from app.main import ensure_setup_token

    admin = _make_admin(db)
    csrf = login_as(client, db, admin)
    ex = _direct(db)[0]
    assert client.post(f"/exits/{ex.id}/delete", data={"csrf_token": csrf}, follow_redirects=False).status_code == 303
    ensure_setup_token()
    db.expire_all()
    assert not _direct(db)


def test_users_see_and_can_use_but_not_edit_or_delete(client, db):
    _make_admin(db)
    ex = _direct(db)[0]
    u = make_user(db, "carol")
    csrf = login_as(client, db, u)
    page = client.get("/exits").text
    assert "Direct (this server)" in page and f'/exits/{ex.id}/edit' not in page
    assert client.get(f"/exits/{ex.id}/edit").status_code in (400, 403)
    assert client.post(f"/exits/{ex.id}/delete", data={"csrf_token": csrf}, follow_redirects=False).status_code == 403
    form = client.get("/scans/new").text
    assert f'name="exit_ids" value="{ex.id}" checked' in form  # ticked by default
    r = client.post("/scans", data={"target": "8.8.4.4", "exit_ids": str(ex.id), "port_preset": "top1000", "timing": "T4",
                                    "ack": "yes", "timeout_minutes": "10", "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303
    assert db.query(ScanJob).filter_by(exit_id=ex.id).count() == 1


def test_admin_cannot_edit_direct_exit(client, db):
    admin = _make_admin(db)
    csrf = login_as(client, db, admin)
    ex = _direct(db)[0]
    assert client.get(f"/exits/{ex.id}/edit").status_code == 400
    r = client.post(f"/exits/{ex.id}", data={"name": "x", "visibility": "shared", "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 400


def test_disabled_direct_exit_is_hidden_and_refused(client, db, monkeypatch):
    admin = _make_admin(db)
    ex = _direct(db)[0]
    monkeypatch.setattr(get_settings(), "direct_exit", False)
    csrf = login_as(client, db, admin)
    assert f'name="exit_ids" value="{ex.id}"' not in client.get("/scans/new").text
    r = client.post("/scans", data={"target": "8.8.4.4", "exit_ids": str(ex.id), "port_preset": "top1000", "timing": "T4",
                                    "ack": "yes", "timeout_minutes": "10", "csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 400 and "disabled" in r.text
