"""Scans over HTTP: validation, acknowledgement, fan-out, matrix, export, compare, SSE, authorization."""
from __future__ import annotations

import csv
import io
import json

from conftest import login_as, make_user
from test_exits import create_wg

from scanner_common.models import AuditLog, Exit, PortResult, Scan, ScanJob, utcnow


def scan_form(csrf, exit_ids, **kw):
    data = {"target": "8.8.4.4", "exit_ids": [str(i) for i in exit_ids], "port_preset": "all", "timing": "T4", "ack": "yes", "csrf_token": csrf}
    data.update(kw)
    return data


def setup_user_with_exits(client, db, name="alice", n=2):
    u = make_user(db, name)
    csrf = login_as(client, db, u)
    for i in range(n):
        create_wg(client, csrf, name=f"{name}-exit-{i}")
    exits = db.query(Exit).filter_by(owner_id=u.id).order_by(Exit.id).all()
    return u, csrf, exits


def finish_jobs(db, scan_id, ports_by_exit: dict[int, list[int]], failed: set[int] = frozenset()):
    for j in db.query(ScanJob).filter_by(scan_id=scan_id).all():
        if j.exit_id in failed:
            j.status, j.error = "failed", "tunnel verification failed"
            continue
        j.status, j.exit_ip, j.finished_at = "done", f"198.51.100.{j.exit_id}", utcnow()
        j.summary_json = json.dumps({"extraports": [{"state": "filtered", "count": 65530, "proto": "tcp"}], "elapsed": 12.0})
        for p in ports_by_exit.get(j.exit_id, []):
            db.add(PortResult(job_id=j.id, proto="tcp", port=p, state="open", service="http" if p == 80 else "ssh"))
    db.query(Scan).filter_by(id=scan_id).update({Scan.status: "partial" if failed else "done", Scan.finished_at: utcnow()})
    db.commit()


# ------------------------------------------------------------------------------ creation


def test_scan_fans_out_one_job_per_exit(client, db):
    u, csrf, exits = setup_user_with_exits(client, db)
    r = client.post("/scans", data=scan_form(csrf, [e.id for e in exits]), follow_redirects=False)
    assert r.status_code == 303
    scan = db.query(Scan).one()
    assert scan.ack_permission and scan.ack_text.startswith("I own this IP") and scan.ack_ip
    jobs = db.query(ScanJob).filter_by(scan_id=scan.id).all()
    assert sorted(j.exit_id for j in jobs) == sorted(e.id for e in exits)
    assert all(j.status == "queued" and j.kind == "scan" for j in jobs)
    log = db.query(AuditLog).filter_by(action="scan.started").one()
    assert "8.8.4.4" in log.detail and "alice-exit-0" in log.detail


def test_ack_is_required(client, db):
    u, csrf, exits = setup_user_with_exits(client, db, n=1)
    r = client.post("/scans", data=scan_form(csrf, [exits[0].id], ack=""))
    assert r.status_code == 400 and "permission" in r.text
    assert db.query(Scan).count() == 0


def test_target_validation_enforced_server_side(client, db):
    u, csrf, exits = setup_user_with_exits(client, db, n=1)
    for bad in ("10.0.0.1", "127.0.0.1", "203.0.113.7", "8.8.4.0/24", "example.com", "8.8.4.1-5", "8.8.4.4 -oN /tmp/x"):
        r = client.post("/scans", data=scan_form(csrf, [exits[0].id], target=bad))
        assert r.status_code == 400, bad
    assert db.query(Scan).count() == 0


def test_custom_ports_and_timing_validated(client, db):
    u, csrf, exits = setup_user_with_exits(client, db, n=1)
    assert client.post("/scans", data=scan_form(csrf, [exits[0].id], port_preset="custom", custom_ports="22;id")).status_code == 400
    assert client.post("/scans", data=scan_form(csrf, [exits[0].id], timing="T9")).status_code == 400
    assert client.post("/scans", data=scan_form(csrf, [exits[0].id], port_preset="custom", custom_ports="443,22,8000-8010"),
                       follow_redirects=False).status_code == 303
    assert db.query(Scan).one().custom_ports == "22,443,8000-8010"


def test_no_exits_selected(client, db):
    u, csrf, _ = setup_user_with_exits(client, db, n=0)
    assert client.post("/scans", data=scan_form(csrf, [])).status_code == 400


def test_cannot_scan_with_someone_elses_private_exit(client, db):
    _, _, alice_exits = setup_user_with_exits(client, db, "alice")
    mallory = make_user(db, "mallory")
    csrf = login_as(client, db, mallory)
    r = client.post("/scans", data=scan_form(csrf, [alice_exits[0].id]))
    assert r.status_code == 404
    assert db.query(Scan).count() == 0 and db.query(ScanJob).count() == 0


def test_can_scan_with_shared_exit(client, db):
    admin = make_user(db, "admin", role="admin")
    csrf = login_as(client, db, admin)
    create_wg(client, csrf, name="shared", visibility="shared")
    shared = db.query(Exit).one()
    user = make_user(db, "bob")
    csrf = login_as(client, db, user)
    assert "shared" in client.get("/scans/new").text
    r = client.post("/scans", data=scan_form(csrf, [shared.id]), follow_redirects=False)
    assert r.status_code == 303


def test_timeout_capped(client, db):
    u, csrf, exits = setup_user_with_exits(client, db, n=1)
    client.post("/scans", data=scan_form(csrf, [exits[0].id], timeout_minutes="100000"))
    from scanner_common.config import get_settings

    assert db.query(Scan).one().timeout_s == get_settings().scan_timeout_max_s


# ------------------------------------------------------------------------------ results


def test_matrix_highlights_differences(client, db):
    u, csrf, exits = setup_user_with_exits(client, db)
    client.post("/scans", data=scan_form(csrf, [e.id for e in exits]))
    scan = db.query(Scan).one()
    finish_jobs(db, scan.id, {exits[0].id: [22, 80], exits[1].id: [22]})
    page = client.get(f"/scans/{scan.id}").text
    assert "alice-exit-0" in page and "alice-exit-1" in page
    assert page.count('class="differs"') == 1  # only port 80 differs
    assert "65530 filtered" in page
    diff = client.get(f"/scans/{scan.id}/matrix?diff=1").text
    assert "80/tcp" in diff and "22/tcp" not in diff
    full = client.get(f"/scans/{scan.id}/matrix").text
    assert "80/tcp" in full and "22/tcp" in full


def test_failed_exit_column_shows_no_data(client, db):
    u, csrf, exits = setup_user_with_exits(client, db)
    client.post("/scans", data=scan_form(csrf, [e.id for e in exits]))
    scan = db.query(Scan).one()
    finish_jobs(db, scan.id, {exits[0].id: [22]}, failed={exits[1].id})
    page = client.get(f"/scans/{scan.id}").text
    assert "no data" in page and "tunnel verification failed" in page
    assert 'class="differs"' not in page


def test_exports(client, db):
    u, csrf, exits = setup_user_with_exits(client, db)
    client.post("/scans", data=scan_form(csrf, [e.id for e in exits]))
    scan = db.query(Scan).one()
    finish_jobs(db, scan.id, {exits[0].id: [22, 80], exits[1].id: [22]})
    r = client.get(f"/scans/{scan.id}/export.csv")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][:5] == ["scan_id", "target", "proto", "port", "differs"]
    by_port = {row[3]: row for row in rows[1:]}
    assert by_port["80"][4] == "yes" and by_port["22"][4] == "no"
    r = client.get(f"/scans/{scan.id}/export.json")
    d = r.json()
    assert d["scan"]["target"] == "8.8.4.4" and d["scan"]["acknowledgement"]["accepted"] is True
    assert {e["exit"] for e in d["exits"]} == {"alice-exit-0", "alice-exit-1"}
    assert [m["port"] for m in d["matrix"] if m["differs"]] == [80]


def test_csv_injection_neutralised(client, db):
    u, csrf, exits = setup_user_with_exits(client, db, n=1)
    client.post("/scans", data=scan_form(csrf, [exits[0].id]))
    scan = db.query(Scan).one()
    finish_jobs(db, scan.id, {})
    job = db.query(ScanJob).one()
    db.add(PortResult(job_id=job.id, proto="tcp", port=8080, state="open", service="=HYPERLINK(\"http://evil\")"))
    db.commit()
    text = client.get(f"/scans/{scan.id}/export.csv").text
    assert "'=HYPERLINK" in text


def test_compare_two_scans(client, db):
    u, csrf, exits = setup_user_with_exits(client, db, n=1)
    client.post("/scans", data=scan_form(csrf, [exits[0].id]))
    client.post("/scans", data=scan_form(csrf, [exits[0].id]))
    a, b = db.query(Scan).order_by(Scan.id).all()
    finish_jobs(db, a.id, {exits[0].id: [22, 80]})
    finish_jobs(db, b.id, {exits[0].id: [22]})
    r = client.get(f"/scans/compare?id={a.id}&id={b.id}")
    assert r.status_code == 200 and f"A#{a.id}" in r.text and f"B#{b.id}" in r.text
    assert r.text.count('class="differs"') == 1
    assert client.get(f"/scans/compare?id={a.id}").status_code == 400


def test_cancel_marks_queued_jobs(client, db):
    u, csrf, exits = setup_user_with_exits(client, db)
    client.post("/scans", data=scan_form(csrf, [e.id for e in exits]))
    scan = db.query(Scan).one()
    jobs = db.query(ScanJob).order_by(ScanJob.id).all()
    jobs[0].status = "running"
    db.commit()
    r = client.post(f"/scans/{scan.id}/cancel", data={"csrf_token": csrf}, follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    jobs = db.query(ScanJob).order_by(ScanJob.id).all()
    assert jobs[0].status == "running" and jobs[0].cancel_requested
    assert jobs[1].status == "cancelled"
    assert db.get(Scan, scan.id).cancel_requested


def test_sse_stream_reports_final_state(client, db):
    u, csrf, exits = setup_user_with_exits(client, db, n=1)
    client.post("/scans", data=scan_form(csrf, [exits[0].id]))
    scan = db.query(Scan).one()
    finish_jobs(db, scan.id, {exits[0].id: [22]})
    from scanner_common.models import JobEvent

    db.add(JobEvent(job_id=db.query(ScanJob).one().id, scan_id=scan.id, kind="log", message="tunnel verified"))
    db.commit()
    with client.stream("GET", f"/scans/{scan.id}/events") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        body = "".join(r.iter_text())
    assert "event: log" in body and "tunnel verified" in body
    assert "event: job" in body and '"final": true' in body


# ------------------------------------------------------------------------------ authorization


def test_users_cannot_access_each_others_scans(client, db):
    _, csrf, exits = setup_user_with_exits(client, db, "alice", n=1)
    client.post("/scans", data=scan_form(csrf, [exits[0].id]))
    scan = db.query(Scan).one()
    finish_jobs(db, scan.id, {exits[0].id: [22]})

    mallory = make_user(db, "mallory")
    csrf = login_as(client, db, mallory)
    for path in (f"/scans/{scan.id}", f"/scans/{scan.id}/matrix", f"/scans/{scan.id}/export.csv", f"/scans/{scan.id}/export.json",
                 f"/scans/{scan.id}/events", f"/scans/compare?id={scan.id}&id={scan.id}"):
        assert client.get(path).status_code == 404, path
    assert client.post(f"/scans/{scan.id}/cancel", data={"csrf_token": csrf}).status_code == 404
    assert client.post(f"/scans/{scan.id}/delete", data={"csrf_token": csrf}).status_code == 404
    assert "8.8.4.4" not in client.get("/scans").text
    db.expire_all()
    assert db.get(Scan, scan.id) is not None


def test_admin_sees_all_scans(client, db):
    _, csrf, exits = setup_user_with_exits(client, db, "alice", n=1)
    client.post("/scans", data=scan_form(csrf, [exits[0].id]))
    scan = db.query(Scan).one()
    admin = make_user(db, "root", role="admin")
    login_as(client, db, admin)
    page = client.get("/scans").text
    assert "8.8.4.4" in page and "alice" in page
    assert client.get(f"/scans/{scan.id}").status_code == 200
    assert client.get(f"/scans/{scan.id}/export.json").status_code == 200


def test_history_only_lists_own_scans(client, db):
    _, csrf, exits = setup_user_with_exits(client, db, "alice", n=1)
    client.post("/scans", data=scan_form(csrf, [exits[0].id], target="1.1.1.1"))
    _, csrf, exits = setup_user_with_exits(client, db, "bob", n=1)
    client.post("/scans", data=scan_form(csrf, [exits[0].id], target="9.9.9.9"))
    page = client.get("/scans").text
    assert "9.9.9.9" in page and "1.1.1.1" not in page


def test_unauthenticated_access_redirects(client, db):
    for path in ("/scans", "/scans/new", "/scans/1", "/exits", "/account", "/admin/users", "/scans/1/export.csv"):
        r = client.get(path, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login", path


def test_non_admin_blocked_from_admin_pages(client, db):
    u = make_user(db, "plain")
    csrf = login_as(client, db, u)
    assert client.get("/admin/users").status_code == 403
    assert client.get("/admin/audit").status_code == 403
    assert client.post("/admin/users", data={"username": "x", "password": "y" * 20, "csrf_token": csrf}).status_code == 403
    assert client.post(f"/admin/users/{u.id}/role", data={"role": "admin", "csrf_token": csrf}).status_code == 403
