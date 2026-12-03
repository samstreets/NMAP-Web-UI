"""nmap XML parser."""
from __future__ import annotations

from pathlib import Path

import pytest

from scanner_common.nmapxml import NmapParseError, parse_nmap_xml, parse_progress

FIX = Path(__file__).parent / "fixtures" / "nmap_basic.xml"


def test_parse_basic():
    r = parse_nmap_xml(FIX.read_text())
    assert r.host_state == "up"
    assert [(p.proto, p.port, p.state) for p in r.ports] == [
        ("tcp", 22, "open"), ("tcp", 80, "open"), ("tcp", 443, "open"), ("tcp", 8443, "open|filtered")]
    ssh = r.ports[0]
    assert (ssh.service, ssh.product, ssh.version, ssh.reason) == ("ssh", "OpenSSH", "9.2p1 Debian 2", "syn-ack")
    assert r.extraports == [{"state": "filtered", "count": 65531, "proto": "tcp"}]
    assert r.elapsed == pytest.approx(22.10)
    assert r.exit_status == "success"


def test_progress_lines():
    assert parse_progress(FIX.read_text()) == [("SYN Stealth Scan", 12.5), ("SYN Stealth Scan", 47.1)]
    assert parse_progress("<port ...>") == []


def test_no_host_means_no_ports():
    xml = '<?xml version="1.0"?><nmaprun args="nmap"><runstats><finished elapsed="1.0" exit="success"/></runstats></nmaprun>'
    r = parse_nmap_xml(xml)
    assert r.ports == [] and r.host_state == "unknown"


@pytest.mark.parametrize("bad", [
    "", "   ", "not xml", "<foo/>", "<nmaprun><host>",
    '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>',  # entity expansion refused
])
def test_rejects_bad_xml(bad):
    with pytest.raises(NmapParseError):
        parse_nmap_xml(bad)


def test_ignores_bogus_port_numbers():
    xml = ('<nmaprun><host><status state="up"/><ports>'
           '<port protocol="tcp" portid="99999"><state state="open"/></port>'
           '<port protocol="tcp" portid="abc"><state state="open"/></port>'
           '<port protocol="tcp" portid="25"><state state="open"/></port></ports></host></nmaprun>')
    assert [p.port for p in parse_nmap_xml(xml).ports] == [25]


def test_multiple_hosts_rejected():
    xml = '<nmaprun><host/><host/></nmaprun>'
    with pytest.raises(NmapParseError):
        parse_nmap_xml(xml)
