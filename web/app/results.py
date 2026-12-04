"""Turn stored jobs/ports into matrix columns, CSV and JSON exports."""
from __future__ import annotations

import csv
import io
import json
from typing import Any

from scanner_common.diff import Cell, Column, Matrix, answers_everything, build_matrix
from scanner_common.models import JOB_DONE, Scan, ScanJob
from scanner_common.validators import ValidationError, parse_port_list


def job_column(job: ScanJob, prefix: str = "") -> Column:
    label = f"{prefix}{job.exit_name or 'exit #%s' % job.exit_id}"
    summary = json.loads(job.summary_json or "{}")
    col = Column(
        key=str(job.id),
        label=label,
        ok=job.status == JOB_DONE,
        meta={
            "job_id": job.id,
            "status": job.status,
            "country": job.exit_country,
            "exit_ip": job.exit_ip,
            "exit_type": job.exit_type,
            "error": job.error,
            "warnings": [w for w in (job.warnings or "").split("\n") if w],
            "extraports": summary.get("extraports", []),
            "elapsed": summary.get("elapsed"),
            "stage": job.stage,
            "ports_checked": job.port_override,
        },
    )
    if job.port_override is not None:  # stage-2 job of a two-stage scan
        try:
            col.checked_tcp = parse_port_list(job.port_override, max_items=100_000) if job.port_override else []
        except ValidationError:
            col.checked_tcp = []
    for p in job.ports:
        col.ports[(p.proto, p.port)] = Cell(state=p.state, service=p.service, product=p.product, version=p.version, reason=p.reason)
    col.partial = not col.ok and bool(col.ports) and job.status in ("timeout", "cancelled", "failed")
    if col.ok:
        open_tcp = sum(1 for (proto, _), c in col.ports.items() if proto == "tcp" and c.state == "open")
        col.unreliable = answers_everything(open_tcp, col.meta["extraports"])
    return col


def scan_matrix(scan: Scan) -> Matrix:
    return build_matrix([job_column(j) for j in scan.jobs])


def compare_matrix(a: Scan, b: Scan) -> Matrix:
    cols = [job_column(j, f"A#{a.id}: ") for j in a.jobs] + [job_column(j, f"B#{b.id}: ") for j in b.jobs]
    return build_matrix(cols)


def _csv_safe(v: Any) -> str:
    s = "" if v is None else str(v)
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        s = "'" + s
    return s


def scan_csv(scan: Scan, matrix: Matrix) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    header = ["scan_id", "target", "proto", "port", "differs"]
    for c in matrix.columns:
        header += [f"{c.label} state", f"{c.label} service"]
    w.writerow([_csv_safe(h) for h in header])
    for r in matrix.rows:
        row = [scan.id, scan.target_ip, r.proto, r.port, "yes" if r.differs else "no"]
        for cell in r.cells:
            row += [cell.state, cell.service_text]
        w.writerow([_csv_safe(v) for v in row])
    return buf.getvalue()


def scan_json(scan: Scan, matrix: Matrix) -> dict:
    return {
        "scan": {
            "id": scan.id,
            "user": scan.user.username if scan.user else None,
            "target": scan.target_ip,
            "port_preset": scan.port_preset,
            "custom_ports": scan.custom_ports,
            "timing": scan.timing,
            "service_detection": scan.service_detection,
            "udp": scan.udp,
            "two_stage": scan.two_stage,
            "stage2_extra_ports": scan.stage2_extra_ports,
            "status": scan.status,
            "created_at": scan.created_at.isoformat() + "Z",
            "finished_at": scan.finished_at.isoformat() + "Z" if scan.finished_at else None,
            "acknowledgement": {"text": scan.ack_text, "accepted": scan.ack_permission, "at": scan.ack_at.isoformat() + "Z", "ip": scan.ack_ip},
        },
        "exits": [
            {
                "job_id": j.id,
                "exit": j.exit_name,
                "type": j.exit_type,
                "country": j.exit_country,
                "exit_ip": j.exit_ip,
                "status": j.status,
                "stage": j.stage,
                "ports_checked": j.port_override,
                "error": j.error,
                "warnings": [w for w in (j.warnings or "").split("\n") if w],
                "summary": json.loads(j.summary_json or "{}"),
                "unreliable": next((c.unreliable for c in matrix.columns if c.key == str(j.id)), ""),
                "ports": [
                    {"proto": p.proto, "port": p.port, "state": p.state, "reason": p.reason, "service": p.service, "product": p.product, "version": p.version}
                    for p in j.ports
                ],
            }
            for j in scan.jobs
        ],
        "matrix": [
            {"proto": r.proto, "port": r.port, "differs": r.differs, "cells": [{"job_id": c.meta.get("job_id"), "exit": c.label, "state": cell.state, "service": cell.service_text} for c, cell in zip(matrix.columns, r.cells)]}
            for r in matrix.rows
        ],
    }
