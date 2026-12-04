"""Results matrix and difference detection."""
from __future__ import annotations

from scanner_common.diff import NO_DATA, NOT_OPEN, Cell, Column, build_matrix, filter_rows, normalize_state


def col(key, ok=True, **ports):
    c = Column(key=key, label=key, ok=ok)
    for spec, state in ports.items():
        port = int(spec[1:])
        c.ports[("tcp", port)] = Cell(state=state, service="svc%d" % port)
    return c


def test_identical_exits_have_no_differences():
    m = build_matrix([col("nl", p22="open", p443="open"), col("us", p22="open", p443="open")])
    assert [(r.port, r.differs) for r in m.rows] == [(22, False), (443, False)]
    assert m.diff_count == 0


def test_geoblocked_port_differs():
    m = build_matrix([col("nl", p22="open", p443="open"), col("us", p22="open")])
    rows = {r.port: r for r in m.rows}
    assert rows[443].differs and not rows[22].differs
    assert [c.state for c in rows[443].cells] == ["open", NOT_OPEN]
    assert [r.port for r in filter_rows(m, True)] == [443]
    assert len(filter_rows(m, False)) == 2


def test_closed_filtered_and_absent_are_equivalent():
    assert normalize_state("closed") == normalize_state("filtered") == normalize_state(NOT_OPEN)
    m = build_matrix([col("a", p80="filtered"), col("b", p80="closed"), col("c")])
    assert not m.rows[0].differs


def test_open_filtered_differs_from_open():
    m = build_matrix([col("a", p53="open"), col("b", p53="open|filtered")])
    assert m.rows[0].differs


def test_failed_columns_are_excluded_from_diff():
    m = build_matrix([col("a", p22="open"), col("b", p22="open"), col("broken", ok=False)])
    assert not m.rows[0].differs
    assert m.rows[0].cells[2].state == NO_DATA


def test_rows_sorted_by_proto_then_port():
    a = col("a", p443="open", p22="open")
    a.ports[("udp", 53)] = Cell(state="open")
    m = build_matrix([a])
    assert [(r.proto, r.port) for r in m.rows] == [("tcp", 22), ("tcp", 443), ("udp", 53)]


def test_services_merged():
    a = Column(key="a", label="a", ok=True, ports={("tcp", 22): Cell("open", "ssh", "OpenSSH", "9.2")})
    b = Column(key="b", label="b", ok=True, ports={("tcp", 22): Cell("open", "ssh", "OpenSSH", "9.2")})
    m = build_matrix([a, b])
    assert m.rows[0].services == "ssh OpenSSH 9.2"


def test_single_successful_column_never_differs():
    m = build_matrix([col("a", p1="open"), col("b", ok=False)])
    assert not m.rows[0].differs



def test_answers_everything_detection():
    from scanner_common.diff import answers_everything

    assert answers_everything(1000, [])  # every port open, nothing else reported
    assert answers_everything(950, [{"state": "filtered", "count": 50, "proto": "tcp"}])
    assert not answers_everything(2, [{"state": "filtered", "count": 997, "proto": "tcp"}, {"state": "closed", "count": 1}])
    assert not answers_everything(10, [])  # small custom lists can legitimately be all open
    assert not answers_everything(300, [{"state": "closed", "count": 700, "proto": "tcp"}])


def test_unreliable_column_is_hidden_and_not_diffed():
    from scanner_common.diff import UNRELIABLE, Cell, Column, build_matrix

    good = Column("1", "direct", ok=True, ports={("tcp", 22): Cell("open")})
    bad = Column("2", "proton", ok=True, ports={("tcp", p): Cell("open") for p in range(1, 1001)}, unreliable="answers everything")
    m = build_matrix([good, bad])
    assert [(r.port, [c.state for c in r.cells], r.differs) for r in m.rows] == [(22, ["open", UNRELIABLE], False)]
