"""Build the ports x exits results matrix and work out which rows differ."""
from __future__ import annotations

from dataclasses import dataclass, field

NOT_OPEN = "not open"  # port not reported by nmap (we scan with --open)
NO_DATA = "no data"  # the job for that column failed / did not run
UNKNOWN = "unknown"  # the column's scan stopped early (timeout/cancel) before telling us about this port
UNRELIABLE = "unreliable"  # the exit answered for (nearly) every port, so its "open" means nothing
NOT_CHECKED = "not checked"  # two-stage scan: this exit only checked a port list, and this port was not on it

ANSWERS_EVERYTHING_MIN_OPEN = 20
ANSWERS_EVERYTHING_RATIO = 0.9
ANSWERS_EVERYTHING_REASON = (
    "This exit reported {open} of {total} scanned TCP ports open. Something between the VPN and the target "
    "(typically the VPN server's TCP proxy/accelerator, e.g. Proton's \"VPN Accelerator\") completes every "
    "TCP handshake itself, so a SYN scan cannot see the target's real ports. Its results are hidden and excluded "
    "from the comparison. For Proton, download the WireGuard config again with VPN Accelerator switched off."
)


def answers_everything(open_tcp: int, extraports: list[dict]) -> str:
    """Non-empty reason if a column's TCP results look like an exit that SYN-ACKs every port."""
    other = sum(int(e.get("count") or 0) for e in extraports if (e.get("proto") or "tcp") == "tcp")
    total = open_tcp + other
    if open_tcp >= ANSWERS_EVERYTHING_MIN_OPEN and total and open_tcp / total >= ANSWERS_EVERYTHING_RATIO:
        return ANSWERS_EVERYTHING_REASON.format(open=open_tcp, total=total)
    return ""


@dataclass
class Cell:
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    reason: str = ""

    @property
    def service_text(self) -> str:
        return " ".join(p for p in (self.service, self.product, self.version) if p)


@dataclass
class Column:
    key: str
    label: str
    ok: bool  # job finished successfully; failed columns are shown but excluded from diffing
    ports: dict[tuple[str, int], Cell] = field(default_factory=dict)
    meta: dict = field(default_factory=dict)
    unreliable: str = ""  # reason; such columns are shown but excluded from rows and diffing
    partial: bool = False  # stopped early: its open ports are real, everything else is unknown; not diffed
    # two-stage scans: the TCP port ranges this column checked (None = the scan's full port selection)
    checked_tcp: list[tuple[int, int]] | None = None

    def checked(self, proto: str, port: int) -> bool:
        if self.checked_tcp is None:
            return True
        return proto == "tcp" and any(lo <= port <= hi for lo, hi in self.checked_tcp)


@dataclass
class Row:
    proto: str
    port: int
    cells: list[Cell]
    differs: bool

    @property
    def services(self) -> str:
        seen: list[str] = []
        for c in self.cells:
            t = c.service_text
            if t and t not in seen:
                seen.append(t)
        return " / ".join(seen)


@dataclass
class Matrix:
    columns: list[Column]
    rows: list[Row]

    @property
    def diff_count(self) -> int:
        return sum(1 for r in self.rows if r.differs)


def build_matrix(columns: list[Column]) -> Matrix:
    keys: set[tuple[str, int]] = set()
    for col in columns:
        if (col.ok or col.partial) and not col.unreliable:
            keys.update(col.ports.keys())
    rows: list[Row] = []
    for proto, port in sorted(keys, key=lambda k: (k[0], k[1])):
        cells: list[Cell] = []
        ok_states: set[str] = set()
        for col in columns:
            if (col.ok or col.partial) and not col.checked(proto, port):
                cells.append(Cell(state=NOT_CHECKED))
                continue
            if col.partial:
                cells.append(col.ports.get((proto, port)) or Cell(state=UNKNOWN))
                continue
            if not col.ok:
                cells.append(Cell(state=NO_DATA))
                continue
            if col.unreliable:
                cells.append(Cell(state=UNRELIABLE))
                continue
            cell = col.ports.get((proto, port)) or Cell(state=NOT_OPEN)
            cells.append(cell)
            ok_states.add(normalize_state(cell.state))
        rows.append(Row(proto=proto, port=port, cells=cells, differs=len(ok_states) > 1))
    return Matrix(columns=columns, rows=rows)


def normalize_state(state: str) -> str:
    """States that mean the same thing for diffing purposes.

    With --open, nmap omits closed/filtered ports; a port explicitly reported as closed or
    filtered and one that is simply absent are both "not open" from the user's perspective.
    """
    s = state.lower()
    if s in ("closed", "filtered", "closed|filtered", NOT_OPEN):
        return NOT_OPEN
    return s


def filter_rows(matrix: Matrix, differences_only: bool) -> list[Row]:
    return [r for r in matrix.rows if r.differs] if differences_only else list(matrix.rows)
