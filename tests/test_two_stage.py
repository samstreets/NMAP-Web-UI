"""Two-stage scans: Direct scans the chosen ports first; the other exits then only check what Direct found open."""
from __future__ import annotations

import asyncio
import json

import pytest
from conftest import login_as, make_user
from test_exits import create_wg
from test_scans import scan_form
from test_worker import FakeRunner, host_cache, job_row  # noqa: F401  (fixtures below come from test_worker)
from test_worker import settings, store  # noqa: F401

from scanner_common.diff import NOT_CHECKED, build_matrix
from scanner_common.models import Exit, JobEvent, PortResult, Scan, ScanJob, utcnow
from scanner_common.scanstatus import compute_status
from scanworker.runner import JobRunner
from scanworker.store import stage2_port_list


@pytest.fixture()
def two_exits(client, db):
    from test_direct_exit import _make_admin

    _make_admin(db)  # seeds the shared Direct exit
    u = make_user(db, "alice")
    csrf = login_as(client, db, u)
    create_wg(client, csrf, name="vpn-a")
    create_wg(client, csrf, name="vpn-b")
    direct = db.query(Exit).filter_by(type="direct").one()
    vpns = db.query(Exit).filter_by(owner_id=u.id).order_by(Exit.id).all()
    return csrf, direct, vpns


def start(client, db, csrf, exit_ids, **kw):
    r = client.post("/scans", data=scan_form(csrf, exit_ids, two_stage="1", **kw), follow_redirects=False)
    assert r.status_code == 303, r.text[:500]
    return db.query(Scan).order_by(Scan.id.desc()).first()


def finish_direct(db, scan, ports, status="done"):
    j = db.query(ScanJob).filter_by(scan_id=scan.id, exit_type="direct").one()
    j.status, j.finished_at = status, utcnow()
    for p, proto in ports:
        db.add(PortResult(job_id=j.id, proto=proto, port=p, state="open"))
    db.commit()
    return j


# ------------------------------------------------------------------------------ creation


def test_direct_is_stage_one_and_vpns_wait(client, db, two_exits):
    csrf, direct, vpns = two_exits
    scan = start(client, db, csrf, [direct.id] + [v.id for v in vpns], stage2_extra_ports="3389, 22")
    assert scan.two_stage and scan.stage2_extra_ports == "22,3389"
    jobs = {j.exit_id: j for j in db.query(ScanJob).filter_by(scan_id=scan.id)}
    assert (jobs[direct.id].stage, jobs[direct.id].status) == (1, "queued")
    assert all((jobs[v.id].stage, jobs[v.id].status, jobs[v.id].port_override) == (2, "waiting", None) for v in vpns)
    assert scan.status == "queued"
    page = client.get(f"/scans/{scan.id}").text
    assert "two-stage" in page and "stage 2: starts after Direct" in page


def test_two_stage_is_the_default(client, db, two_exits):
    assert 'name="two_stage" value="1" checked' in client.get("/scans/new").text


def test_two_stage_needs_direct(client, db, two_exits):
    csrf, direct, vpns = two_exits
    r = client.post("/scans", data=scan_form(csrf, [v.id for v in vpns], two_stage="1"))
    assert r.status_code == 400 and "Direct" in r.text
    assert db.query(Scan).count() == 0


def test_two_stage_with_only_direct_is_a_normal_scan(client, db, two_exits):
    csrf, direct, _ = two_exits
    scan = start(client, db, csrf, [direct.id])
    assert not scan.two_stage
    assert [j.status for j in scan.jobs] == ["queued"]


def test_bad_extra_ports_rejected(client, db, two_exits):
    csrf, direct, vpns = two_exits
    r = client.post("/scans", data=scan_form(csrf, [direct.id, vpns[0].id], two_stage="1", stage2_extra_ports="22;rm"))
    assert r.status_code == 400 and "Extra ports" in r.text


def test_without_two_stage_everything_queues(client, db, two_exits):
    csrf, direct, vpns = two_exits
    client.post("/scans", data=scan_form(csrf, [direct.id, vpns[0].id]), follow_redirects=False)
    scan = db.query(Scan).one()
    assert not scan.two_stage and {j.status for j in scan.jobs} == {"queued"} and {j.stage for j in scan.jobs} == {1}


def test_cancel_cancels_waiting_jobs(client, db, two_exits):
    csrf, direct, vpns = two_exits
    scan = start(client, db, csrf, [direct.id, vpns[0].id])
    client.post(f"/scans/{scan.id}/cancel", data={"csrf_token": csrf}, follow_redirects=False)
    db.expire_all()
    assert {j.status for j in db.get(Scan, scan.id).jobs} == {"cancelled"}
    assert db.get(Scan, scan.id).status == "cancelled"


def test_waiting_counts_as_pending():
    assert compute_status(["running", "waiting"], False) == "running"
    assert compute_status(["done", "waiting"], False) == "running"
    assert compute_status(["queued", "waiting"], False) == "queued"


# ------------------------------------------------------------------------------ release (worker)


def test_release_after_direct_finishes(client, db, store, two_exits):  # noqa: F811
    csrf, direct, vpns = two_exits
    scan = start(client, db, csrf, [direct.id] + [v.id for v in vpns], stage2_extra_ports="22,8000-8002")
    assert store.release_stage2() == 0  # Direct still queued
    finish_direct(db, scan, [(1433, "tcp"), (8001, "tcp"), (9524, "tcp"), (53, "udp")])
    assert store.release_stage2() == 2
    db.expire_all()
    for j in db.query(ScanJob).filter_by(scan_id=scan.id, stage=2):
        assert j.status == "queued" and j.port_override == "22,1433,8000-8002,9524"  # UDP is not re-checked
    assert db.query(JobEvent).filter(JobEvent.message.like("%checking TCP ports 22,1433%")).count() == 2
    # load_job feeds the port list to nmap as a custom TCP-only scan
    job = store.load_job(db.query(ScanJob).filter_by(scan_id=scan.id, stage=2).first().id)
    assert job["scan"]["port_preset"] == "custom" and job["scan"]["custom_ports"] == "22,1433,8000-8002,9524"
    assert job["scan"]["udp"] is False and job["stage2"]


def test_claim_next_releases_and_skips_waiting(client, db, store, two_exits):  # noqa: F811
    csrf, direct, vpns = two_exits
    scan = start(client, db, csrf, [direct.id, vpns[0].id])
    first = store.claim_next()
    assert db.get(ScanJob, first).exit_id == direct.id
    assert store.claim_next() is None  # the VPN job waits for Direct
    store.finish(first, "done", ports=[])
    db.expire_all()
    vpn_job = db.query(ScanJob).filter_by(scan_id=scan.id, stage=2).one()
    # Direct found nothing and no extras: nothing to check, the VPN job finishes without touching the network
    assert vpn_job.status == "done" and vpn_job.port_override == "" and "nothing to check" in vpn_job.warnings
    assert db.get(Scan, scan.id).status == "done"


def test_direct_failure_cancels_stage_two(client, db, store, two_exits):  # noqa: F811
    csrf, direct, vpns = two_exits
    scan = start(client, db, csrf, [direct.id, vpns[0].id], stage2_extra_ports="443")
    finish_direct(db, scan, [], status="timeout")
    store.release_stage2()
    db.expire_all()
    vpn_job = db.query(ScanJob).filter_by(scan_id=scan.id, stage=2).one()
    assert vpn_job.status == "cancelled" and "stage 1 (Direct / full-scan exits) did not finish" in vpn_job.error
    assert db.get(Scan, scan.id).status == "failed"


def test_stage2_port_list_merges():
    class J:
        status = "done"
        id = 1
        summary_json = "{}"

        def __init__(self, ports):
            self.ports = [type("P", (), {"proto": pr, "port": p, "state": st}) for p, pr, st in ports]

    assert stage2_port_list([J([(80, "tcp", "open"), (81, "tcp", "open"), (82, "tcp", "filtered")])], "") == "80-81"
    assert stage2_port_list([J([])], "") == ""
    assert stage2_port_list([J([(5, "tcp", "open")])], "1-10,20") == "1-10,20"


def test_stage2_vpn_job_runs_nmap_on_the_port_list(client, db, store, settings, two_exits):  # noqa: F811
    csrf, direct, vpns = two_exits
    scan = start(client, db, csrf, [direct.id, vpns[0].id], udp="1")
    finish_direct(db, scan, [(22, "tcp"), (443, "tcp")])
    store.release_stage2()
    job_id = store.claim_next()
    fr = FakeRunner()
    asyncio.run(JobRunner(settings, store, fr, host_cache(settings)).run(job_id))
    j = job_row(db, job_id)
    assert j.status == "done", j.error
    nmaps = fr.spawned("nmap")
    assert len(nmaps) == 1  # no UDP phase through the VPN
    argv = nmaps[0][1]
    assert argv[argv.index("-p") + 1] == "22,443" and "-p-" not in argv
    assert "UDP was not scanned here" in j.warnings


# ------------------------------------------------------------------------------ matrix


def test_matrix_marks_unchecked_ports(client, db, two_exits):
    from app.results import scan_json, scan_matrix

    csrf, direct, vpns = two_exits
    scan = start(client, db, csrf, [direct.id, vpns[0].id])
    d = finish_direct(db, scan, [(22, "tcp"), (53, "udp")])
    v = db.query(ScanJob).filter_by(scan_id=scan.id, stage=2).one()
    v.status, v.port_override, v.finished_at = "done", "22", utcnow()
    db.commit()
    db.expire_all()
    scan = db.get(Scan, scan.id)
    m = scan_matrix(scan)
    rows = {(r.proto, r.port): [c.state for c in r.cells] for r in m.rows}
    cols = [c.key for c in m.columns]
    vi = cols.index(str(v.id))
    assert rows[("tcp", 22)][vi] == "not open"
    assert rows[("udp", 53)][vi] == NOT_CHECKED
    assert not next(r for r in m.rows if r.proto == "udp").differs  # unchecked is not a difference
    data = scan_json(scan, m)
    assert data["scan"]["two_stage"] and next(e for e in data["exits"] if e["job_id"] == v.id)["ports_checked"] == "22"
    assert "stage 2: 22" in client.get(f"/scans/{scan.id}/matrix").text
    assert d.id in [int(c) for c in cols]
    assert build_matrix([]).rows == []
    assert json.dumps(data)


# ------------------------------------------------------------------------------ full-scan exits


def test_full_scan_flag_saved_on_exit(client, db, two_exits):
    csrf, direct, vpns = two_exits
    v = vpns[0]
    page = client.get(f"/exits/{v.id}/edit").text
    assert 'name="full_scan"' in page and 'name="full_scan" value="1" checked' not in page
    r = client.post(f"/exits/{v.id}", data={"name": v.name, "notes": "", "visibility": "private", "full_scan": "1", "csrf_token": csrf},
                    follow_redirects=False)
    assert r.status_code == 303
    db.expire_all()
    assert db.get(Exit, v.id).full_scan
    assert 'name="full_scan" value="1" checked' in client.get(f"/exits/{v.id}/edit").text
    assert "full scan" in client.get("/exits").text
    client.post(f"/exits/{v.id}", data={"name": v.name, "notes": "", "visibility": "private", "csrf_token": csrf})
    db.expire_all()
    assert not db.get(Exit, v.id).full_scan


def test_full_scan_exit_runs_in_stage_one(client, db, store, two_exits):  # noqa: F811
    csrf, direct, vpns = two_exits
    router, proton = vpns
    router.full_scan = True
    db.commit()
    scan = start(client, db, csrf, [direct.id, router.id, proton.id])
    jobs = {j.exit_id: j for j in db.query(ScanJob).filter_by(scan_id=scan.id)}
    assert (jobs[router.id].stage, jobs[router.id].status) == (1, "queued")
    assert (jobs[proton.id].stage, jobs[proton.id].status) == (2, "waiting")
    # stage 2 waits for every stage-1 exit and re-checks the union of their open ports
    finish_direct(db, scan, [(443, "tcp")])
    assert store.release_stage2() == 0
    r = jobs[router.id]
    r.status, r.finished_at = "done", utcnow()
    db.add(PortResult(job_id=r.id, proto="tcp", port=3389, state="open"))
    db.commit()
    assert store.release_stage2() == 1
    db.expire_all()
    assert db.get(ScanJob, jobs[proton.id].id).port_override == "443,3389"


def test_full_scan_exits_only_is_a_normal_scan(client, db, two_exits):
    csrf, direct, vpns = two_exits
    vpns[0].full_scan = True
    db.commit()
    scan = start(client, db, csrf, [direct.id, vpns[0].id])
    assert not scan.two_stage and {j.status for j in scan.jobs} == {"queued"}


def test_stage_one_exit_that_answers_everything_is_ignored():
    class J:
        status = "done"
        id = 7
        summary_json = json.dumps({"extraports": [{"state": "filtered", "count": 2, "proto": "tcp"}]})
        ports = [type("P", (), {"proto": "tcp", "port": p, "state": "open"}) for p in range(1000, 1050)]

    class D(J):
        summary_json = "{}"
        ports = [type("P", (), {"proto": "tcp", "port": 22, "state": "open"})]

    assert stage2_port_list([J(), D()], "") == "22"
