"""Recover deleted exits from a copy of the SQLite database file.

SQLite does not wipe deleted rows (secure_delete is off): their bytes stay in the file until the
space is reused. This module scans every page of a database copy (and its -wal file, if any) for
byte sequences that decode as a row of the `exits` table, follows overflow pages for large
configs, and checks each candidate's encrypted config by decrypting it with APP_ENCRYPTION_KEY.
Fernet tokens carry an HMAC, so a damaged config is detected rather than restored.

It only ever reads raw bytes of the copy: it never opens the copy with SQLite, which could
checkpoint the WAL or reuse free space.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import inspect
from sqlalchemy.orm import Session

from scanner_common.crypto import CryptoError, decrypt_json
from scanner_common.models import EXIT_DIRECT, ROLE_ADMIN, Exit, User

EXIT_TYPES = {"wireguard", "openvpn", "proxy", "direct"}
VISIBILITIES = {"private", "shared"}
DATETIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(\.\d+)?$")
MAX_OVERFLOW_PAGES = 64


# ---------------------------------------------------------------------------- raw file access


@dataclass
class RawDB:
    page_size: int
    usable: int
    # page number -> page images, newest first (WAL frames, then the main file)
    pages: dict[int, list[bytes]] = field(default_factory=dict)

    def images(self, pgno: int) -> list[bytes]:
        return self.pages.get(pgno, [])

    def all_images(self):
        for imgs in self.pages.values():
            yield from imgs


def load_raw(path: str | Path) -> RawDB:
    path = Path(path)
    data = path.read_bytes()
    if not data.startswith(b"SQLite format 3\x00"):
        raise ValueError(f"{path} is not an SQLite database file")
    page_size = struct.unpack(">H", data[16:18])[0]
    page_size = 65536 if page_size == 1 else page_size
    usable = page_size - data[20]
    raw = RawDB(page_size=page_size, usable=usable)
    wal = Path(str(path) + "-wal")
    if wal.exists() and wal.stat().st_size > 32:
        w = wal.read_bytes()
        wps = struct.unpack(">I", w[8:12])[0]
        if wps == page_size:
            frames = []
            off = 32
            while off + 24 + page_size <= len(w):
                pgno = struct.unpack(">I", w[off:off + 4])[0]
                frames.append((pgno, w[off + 24:off + 24 + page_size]))
                off += 24 + page_size
            for pgno, img in reversed(frames):
                raw.pages.setdefault(pgno, []).append(img)
    for i in range(len(data) // page_size):
        raw.pages.setdefault(i + 1, []).append(data[i * page_size:(i + 1) * page_size])
    return raw


# ---------------------------------------------------------------------------- record decoding


def _varint(buf: bytes, i: int) -> tuple[int, int]:
    v = 0
    for n in range(9):
        if i + n >= len(buf):
            raise IndexError
        b = buf[i + n]
        if n == 8:
            return (v << 8) | b, i + 9
        v = (v << 7) | (b & 0x7F)
        if b < 0x80:
            return v, i + n + 1
    raise IndexError  # pragma: no cover


def _serial_len(t: int) -> int:
    if t in (0, 8, 9):
        return 0
    if 1 <= t <= 4:
        return t
    if t == 5:
        return 6
    if t in (6, 7):
        return 8
    if t >= 12:
        return (t - 12) // 2 if t % 2 == 0 else (t - 13) // 2
    raise ValueError


def _decode(t: int, b: bytes):
    if t == 0:
        return None
    if t == 8:
        return 0
    if t == 9:
        return 1
    if 1 <= t <= 6:
        return int.from_bytes(b, "big", signed=True)
    if t == 7:
        return struct.unpack(">d", b)[0]
    if t >= 12 and t % 2 == 0:
        return bytes(b)
    return b.decode("utf-8")  # strict: invalid UTF-8 rejects the candidate


@dataclass
class Column:
    name: str
    kind: str  # int | text | blob
    nullable: bool
    rowid: bool = False


def _type_ok(col: Column, t: int) -> bool:
    if col.rowid:
        return t == 0
    if t == 0:
        return col.nullable
    if col.kind == "int":
        return 1 <= t <= 6 or t in (8, 9)
    if col.kind == "text":
        return t >= 13 and t % 2 == 1
    if col.kind == "blob":
        return t >= 12 and t % 2 == 0
    return False


def table_columns(db: Session, table: str) -> list[Column]:
    """Column order and kinds of `table` as it is in the live database (same schema as the copy)."""
    cols = []
    for c in inspect(db.get_bind()).get_columns(table):
        tname = str(c["type"]).upper()
        if "INT" in tname or "BOOL" in tname:
            kind = "int"
        elif "BLOB" in tname or "BINARY" in tname:
            kind = "blob"
        else:
            kind = "text"
        cols.append(Column(c["name"], kind, bool(c["nullable"]), rowid=bool(c.get("primary_key")) and kind == "int"))
    return cols


def _local_size(payload: int, usable: int) -> int:
    x = usable - 35
    if payload <= x:
        return payload
    m = ((usable - 12) * 32 // 255) - 23
    k = m + ((payload - m) % (usable - 4))
    return k if k <= x else m


def _overflow_chains(raw: RawDB, first: int, need: int, depth: int = 0):
    """Yield candidate byte strings of length `need` read along an overflow chain (all page versions)."""
    if need <= 0:
        yield b""
        return
    if depth >= MAX_OVERFLOW_PAGES or first < 1:
        return
    for img in raw.images(first)[:3]:
        chunk = img[4:raw.usable][:need]
        if len(chunk) == need:
            yield chunk
            continue
        nxt = struct.unpack(">I", img[:4])[0]
        # A freed overflow page can have its pointer overwritten (e.g. when it became a freelist trunk
        # page); overflow pages are usually allocated consecutively, so also try the next page.
        tries = [nxt] if nxt in raw.pages else []
        if first + 1 not in tries:
            tries.append(first + 1)
        for n in tries:
            for rest in _overflow_chains(raw, n, need - len(chunk), depth + 1):
                yield chunk + rest


def carve(raw: RawDB, cols: list[Column], accept, accept_partial=None) -> list[dict]:
    """Find every byte run in any page that decodes as a row of a table with these columns.

    The record header's serial types are matched in place (the 4 bytes before them may have been
    overwritten when the row was deleted), so candidates are found even in freed space.
    If no overflow chain gives an acceptable row, the part stored in the page itself is decoded
    (later columns None) and offered to `accept_partial`; such rows get "_partial": True."""
    n = len(cols)
    found = []
    for img in raw.all_images():
        limit = len(img)
        for o in range(limit - n):
            if img[o] != 0 and cols[0].rowid:
                continue
            try:
                types, i = [], o
                for c in cols:
                    t, i = _varint(img, i)
                    if not _type_ok(c, t):
                        raise ValueError
                    types.append(t)
                lens = [_serial_len(t) for t in types]
            except (IndexError, ValueError):
                continue
            hdr_types = i - o
            hdr_size = hdr_types + 1
            body = sum(lens)
            payload = hdr_size + body
            local = _local_size(payload, raw.usable)
            start = o - 1  # where the header-size byte is (may be clobbered)
            if start < 0:
                continue
            if local == payload:
                if start + payload > limit:
                    continue
                candidates = [img[start:start + payload]]
            else:
                if start + local + 4 > limit:
                    continue
                first = struct.unpack(">I", img[start + local:start + local + 4])[0]
                candidates = [img[start:start + local] + rest for rest in _overflow_chains(raw, first, payload - local)]
            hit = False
            for n_tried, rec_bytes in enumerate(candidates):
                if n_tried >= 256:
                    break
                row = _decode_body(rec_bytes[hdr_size:], cols, types, lens)
                if row is not None and accept(row):
                    found.append(row)
                    hit = True
                    break
            if not hit and accept_partial is not None and local < payload:
                row = _decode_body(img[start + hdr_size:start + local], cols, types, lens, partial=True)
                if row is not None and accept_partial(row):
                    row["_partial"] = True
                    found.append(row)
    return found


def _decode_body(body: bytes, cols, types, lens, partial: bool = False) -> dict | None:
    """Decode a record body. With partial=True, columns that run past the available bytes are None."""
    row, p = {}, 0
    try:
        for c, t, ln in zip(cols, types, lens):
            if partial and p + ln > len(body):
                row[c.name] = None
            else:
                row[c.name] = _decode(t, body[p:p + ln])
            p += ln
    except (UnicodeDecodeError, ValueError, struct.error):
        return None
    return row


# ---------------------------------------------------------------------------- exits


@dataclass
class Recovered:
    row: dict
    config_ok: bool


def _plausible_exit(row: dict) -> bool:
    try:
        return (
            row.get("type") in EXIT_TYPES
            and row.get("visibility") in VISIBILITIES
            and isinstance(row.get("owner_id"), int) and row["owner_id"] > 0
            and isinstance(row.get("name"), str) and 0 < len(row["name"]) <= 64
            and bool(DATETIME_RE.match(row.get("created_at") or ""))
            and bool(DATETIME_RE.match(row.get("updated_at") or ""))
            and isinstance(row.get("config_enc"), bytes)
        )
    except TypeError:
        return False


def _plausible_partial_exit(row: dict) -> bool:
    try:
        return (
            row.get("type") in EXIT_TYPES
            and row.get("visibility") in VISIBILITIES
            and isinstance(row.get("owner_id"), int) and row["owner_id"] > 0
            and isinstance(row.get("name"), str) and 0 < len(row["name"]) <= 64 and row["name"].isprintable()
            and isinstance(row.get("notes"), str) and row["notes"].isprintable()
        )
    except TypeError:
        return False


def _config_ok(row: dict) -> bool:
    if not isinstance(row.get("config_enc"), bytes):
        return False
    try:
        decrypt_json(row["config_enc"])
        return True
    except (CryptoError, ValueError, TypeError, json.JSONDecodeError):
        return False
    except Exception:  # noqa: BLE001 - any decryption failure means "not recoverable"
        return False


def find_exits(db: Session, snapshot: str | Path) -> list[Recovered]:
    raw = load_raw(snapshot)
    cols = table_columns(db, "exits")
    rows = carve(raw, cols, _plausible_exit, _plausible_partial_exit)
    # Several copies of a row can exist (old versions, WAL frames). Keep, per exit (owner, name,
    # created_at), the newest version whose config decrypts; else the newest version at all.
    best: dict[tuple, Recovered] = {}
    partial: dict[tuple, Recovered] = {}
    for row in rows:
        rec = Recovered(row, _config_ok(row))
        if row.get("_partial"):
            partial.setdefault((row["owner_id"], row["name"]), rec)
            continue
        key = (row["owner_id"], row["name"], row["created_at"])
        cur = best.get(key)
        rank = (rec.config_ok, row["updated_at"])
        if cur is None or rank > (cur.config_ok, cur.row["updated_at"]):
            best[key] = rec
    complete = {(k[0], k[1]) for k in best}
    out = sorted(best.values(), key=lambda r: r.row["created_at"])
    out += [r for k, r in partial.items() if k not in complete]
    return out


def _parse_dt(v):
    if v is None:
        return None
    return dt.datetime.fromisoformat(v)


def restore_exits(db: Session, found: list[Recovered], *, include_unverified: bool = False) -> list[tuple[Recovered, str]]:
    """Insert recovered exits that are not in the live database. Returns (exit, outcome) pairs.

    Nothing is committed: the caller commits."""
    first_admin = db.query(User).filter(User.role == ROLE_ADMIN).order_by(User.id).first()
    existing = {(e.owner_id, e.name, e.created_at.isoformat(sep=" ")) for e in db.query(Exit).all()}
    existing |= {(o, n, c.replace("T", " ")) for (o, n, c) in list(existing)}
    have_direct = db.query(Exit).filter(Exit.type == EXIT_DIRECT).first() is not None
    out = []
    for rec in found:
        r = {k: v for k, v in rec.row.items() if not k.startswith("_")}
        created = _parse_dt(r.get("created_at")) or dt.datetime.now(dt.UTC).replace(tzinfo=None)
        r["created_at"] = r.get("created_at") or created.isoformat(sep=" ")
        r["updated_at"] = r.get("updated_at") or r["created_at"]
        if r.get("preview_json") is None:
            r["preview_json"] = "{}"
        if r.get("config_enc") is None:
            r["config_enc"] = b""
        same_name = any((o, n) == (r["owner_id"], r["name"]) for (o, n, _) in existing)
        if (r["owner_id"], r["name"], created.isoformat(sep=" ")) in existing or (rec.row.get("_partial") and same_name):
            out.append((rec, "already present"))
            continue
        if r["type"] == EXIT_DIRECT and have_direct:
            out.append((rec, "skipped: a Direct exit already exists"))
            continue
        if not rec.config_ok and not include_unverified:
            out.append((rec, "skipped: config could not be decrypted (re-enter it)"))
            continue
        owner = db.get(User, r["owner_id"])
        note = ""
        if owner is None:
            owner = first_admin
            note = f" (original owner #{r['owner_id']} no longer exists: given to {owner.username})"
        ex = Exit(owner_id=owner.id)
        for k, v in r.items():
            if k in ("id", "owner_id") or not hasattr(Exit, k):
                continue
            if k in ("created_at", "updated_at", "last_test_at"):
                v = _parse_dt(v)
            elif k in ("last_test_ok", "last_test_same_as_host", "full_scan") and v is not None:
                v = bool(v)
            setattr(ex, k, v)
        if not rec.config_ok:
            ex.last_test_ok = False
            ex.last_test_error = "Recovered without a working config: edit this exit and paste the config again."
        db.add(ex)
        db.flush()
        if r["type"] == EXIT_DIRECT:
            have_direct = True
        out.append((rec, f"restored as exit #{ex.id}{note}"))
    return out
