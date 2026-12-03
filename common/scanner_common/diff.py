"""Build the ports x exits results matrix and work out which rows differ."""
from __future__ import annotations

from dataclasses import dataclass, field

NOT_OPEN = "not open"  # port not reported by nmap (we scan with --open)
NO_DATA = "no data"  # the job for that column failed / did not run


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
        keys.update(col.ports.keys())
    rows: list[Row] = []
    for proto, port in sorted(keys, key=lambda k: (k[0], k[1])):
        cells: list[Cell] = []
        ok_states: set[str] = set()
        for col in columns:
            if not col.ok:
                cells.append(Cell(state=NO_DATA))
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
