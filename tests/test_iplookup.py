"""IP lookup: parsers, the worker's lookup runner and queue, and the web pages."""
from __future__ import annotations

import asyncio
import json
import os

import pytest
from conftest import login_as, make_user

from scanner_common.config import Settings
from scanner_common.iplookup import (
    LookupInputError,
    classify,
    flag_emoji,
    normalise_ip,
    parse_geo,
    parse_rdap,
)
from scanner_common.models import AuditLog, IpLookup, User, utcnow
from scanworker.lookup import LookupFetchError, run_lookup
from scanworker.store import Store

IPWHOIS = {
    "ip": "8.8.8.8", "success": True, "type": "IPv4", "continent": "North America", "continent_code": "NA",
    "country": "United States", "country_code": "US", "region": "California", "region_code": "CA",
    "city": "Mountain View", "latitude": 37.3860517, "longitude": -122.0838511, "postal": "94039",
    "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC", "domain": "google.com"},
    "timezone": {"id": "America/Los_Angeles", "abbr": "PST", "is_dst": False, "offset": -28800, "utc": "-08:00"},
}
IPAPI_COM = {
    "status": "success", "country": "Germany", "countryCode": "DE", "regionName": "Hesse", "city": "Frankfurt am Main",
    "zip": "60313", "lat": 50.1109, "lon": 8.68213, "timezone": "Europe/Berlin", "isp": "Hetzner Online GmbH",
    "org": "Hetzner", "as": "AS24940 Hetzner Online GmbH", "asname": "HETZNER-AS", "reverse": "static.example.your-server.de",
    "mobile": False, "proxy": False, "hosting": True, "query": "88.198.1.1",
}
IPINFO = {"ip": "1.1.1.1", "hostname": "one.one.one.one", "city": "Brisbane", "region": "Queensland", "country": "AU",
          "loc": "-27.4820,153.0136", "org": "AS13335 Cloudflare, Inc.", "postal": "4101", "timezone": "Australia/Brisbane"}
IPAPI_CO = {"ip": "9.9.9.9", "city": "Berkeley", "region": "California", "country_name": "United States", "country_code": "US",
            "latitude": 37.87, "longitude": -122.27, "timezone": "America/Los_Angeles", "utc_offset": "-0800",
            "asn": "AS19281", "org": "QUAD9-AS-1", "network": "9.9.9.0/24"}
RDAP = {
    "objectClassName": "ip network", "handle": "NET-8-8-8-0-2", "startAddress": "8.8.8.0", "endAddress": "8.8.8.255",
    "ipVersion": "v4", "name": "GOGL", "type": "DIRECT ALLOCATION", "parentHandle": "NET-8-0-0-0-0", "port43": "whois.arin.net",
    "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
    "events": [{"eventAction": "last changed", "eventDate": "2023-12-28T17:24:56-05:00"},
               {"eventAction": "registration", "eventDate": "2023-12-28T17:24:33-05:00"}],
    "remarks": [{"title": "Registration Comments", "description": ["Google public DNS"]}],
    "entities": [{
        "objectClassName": "entity", "handle": "GOGL", "roles": ["registrant"],
        "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Google LLC"],
                                 ["adr", {"label": "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States"}, "text",
                                  ["", "", "", "", "", "", ""]], ["kind", {}, "text", "org"]]],
        "entities": [{
            "objectClassName": "entity", "handle": "ABUSE5250-ARIN", "roles": ["abuse"],
            "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Abuse"],
                                     ["email", {}, "text", "network-abuse@google.com"],
                                     ["tel", {"type": ["work", "voice"]}, "text", "+1-650-253-0000"]]],
        }],
    }],
}


# --------------------------------------------------------------------------- parsers


def test_normalise_ip():
    assert normalise_ip(" 8.8.8.8 ") == "8.8.8.8"
    assert normalise_ip("[2001:4860:4860:0000::8888]") == "2001:4860:4860::8888"
    for bad in ("", "example.com", "8.8.8", "1.2.3.4/24", "x" * 80):
        with pytest.raises(LookupInputError):
            normalise_ip(bad)


def test_classify():
    assert classify("8.8.8.8")["is_global"] is True
    p = classify("192.168.1.10")
    assert p["is_global"] is False and "RFC 1918" in p["special"]
    assert classify("203.0.113.5")["special"].startswith("documentation")
    assert classify("100.64.1.1")["is_global"] is False
    assert classify("::ffff:8.8.8.8")["embedded_ipv4"] == "8.8.8.8"
    assert classify("224.0.0.1")["is_global"] is False
    assert classify("2001:4860:4860::8888")["version"] == 6
    assert flag_emoji("us") == "\U0001F1FA\U0001F1F8" and flag_emoji("") == ""


def test_parse_geo_ipwhois():
    g = parse_geo(json.dumps(IPWHOIS))
    assert g["country"] == "United States" and g["country_code"] == "US" and g["city"] == "Mountain View"
    assert g["asn"] == "AS15169" and g["isp"] == "Google LLC" and g["domain"] == "google.com"
    assert g["timezone"] == "America/Los_Angeles" and g["utc_offset"] == "-08:00"
    assert round(g["latitude"], 2) == 37.39


def test_parse_geo_other_shapes():
    g = parse_geo(json.dumps(IPAPI_COM))
    assert g["asn"] == "AS24940" and g["as_name"] == "HETZNER-AS" and g["isp"] == "Hetzner Online GmbH"
    assert g["flags"] == {"proxy": False, "hosting": True, "mobile": False}
    assert g["reverse"].endswith("your-server.de") and g["postal"] == "60313"
    g = parse_geo(json.dumps(IPINFO))
    assert g["country_code"] == "AU" and "country" not in g and g["asn"] == "AS13335" and g["org"] == "Cloudflare, Inc."
    assert g["latitude"] == -27.482 and g["longitude"] == 153.0136
    g = parse_geo(json.dumps(IPAPI_CO))
    assert g["asn"] == "AS19281" and g["network"] == "9.9.9.0/24" and g["utc_offset"] == "-08:00"


def test_parse_geo_errors():
    with pytest.raises(LookupInputError, match="reserved range"):
        parse_geo(json.dumps({"success": False, "message": "reserved range"}))
    with pytest.raises(LookupInputError, match="invalid query"):
        parse_geo(json.dumps({"status": "fail", "message": "invalid query"}))
    with pytest.raises(LookupInputError):
        parse_geo("<html>")


def test_parse_rdap():
    r = parse_rdap(json.dumps(RDAP))
    assert r["name"] == "GOGL" and r["cidrs"] == ["8.8.8.0/24"] and r["range"] == "8.8.8.0 – 8.8.8.255"
    assert r["registered"] == "2023-12-28" and r["type"] == "DIRECT ALLOCATION"
    assert r["contacts"]["registrant"]["name"] == "Google LLC"
    assert "Mountain View" in r["contacts"]["registrant"]["address"]
    assert r["contacts"]["abuse"]["email"] == "network-abuse@google.com"
    assert r["contacts"]["abuse"]["phone"] == "+1-650-253-0000"
    assert r["remarks"] == ["Google public DNS"]
    # no cidr0 extension: the range is summarised locally
    d = dict(RDAP)
    d.pop("cidr0_cidrs")
    assert parse_rdap(json.dumps(d))["cidrs"] == ["8.8.8.0/24"]
    with pytest.raises(LookupInputError):
        parse_rdap(json.dumps({"errorCode": 404, "title": "Not Found"}))


# --------------------------------------------------------------------------- worker


@pytest.fixture()
def settings():
    return Settings(app_encryption_key=os.environ["APP_ENCRYPTION_KEY"])


def fake_fetch(answers: dict[str, str | Exception]):
    calls = []

    async def fetch(url: str, accept: str) -> str:
        calls.append((url, accept))
        for key, val in answers.items():
            if key in url:
                if isinstance(val, Exception):
                    raise val
                return val
        raise LookupFetchError("HTTP 404")

    fetch.calls = calls  # type: ignore[attr-defined]
    return fetch


async def fake_rdns(ip, timeout):
    return {"ptr": "dns.google", "forward_confirmed": True}


def test_run_lookup_all_sources(settings):
    fetch = fake_fetch({"ipwho.is": json.dumps(IPWHOIS), "rdap.org": json.dumps(RDAP)})
    result, warnings = asyncio.run(run_lookup("8.8.8.8", settings, fetch=fetch, rdns=fake_rdns))
    assert warnings == []
    assert result["geo"]["isp"] == "Google LLC" and result["geo_source"] == "ipwho.is"
    assert result["rdap"]["registry"] == "ARIN" and result["dns"]["ptr"] == "dns.google"
    assert result["local"]["is_global"] is True
    urls = sorted(u for u, _ in fetch.calls)
    assert urls == ["https://ipwho.is/8.8.8.8", "https://rdap.org/ip/8.8.8.8"]


def test_run_lookup_partial_and_total_failure(settings):
    fetch = fake_fetch({"ipwho.is": LookupFetchError("rate limited by the service (HTTP 429); try again later"),
                        "rdap.org": json.dumps(RDAP)})
    result, warnings = asyncio.run(run_lookup("8.8.8.8", settings, fetch=fetch, rdns=fake_rdns))
    assert "geo" not in result and result["rdap"]["name"] == "GOGL"
    assert len(warnings) == 1 and "429" in warnings[0]

    async def no_rdns(ip, timeout):
        return {"error": "timed out"}

    with pytest.raises(LookupFetchError):
        asyncio.run(run_lookup("8.8.8.8", settings, fetch=fake_fetch({}), rdns=no_rdns))


def test_run_lookup_disabled_sources(settings):
    s = settings.model_copy(update={"lookup_rdap_url": "", "lookup_reverse_dns": False,
                                    "lookup_api_url": "http://ip-api.com/json/{ip}?fields=66846719"})
    fetch = fake_fetch({"ip-api.com": json.dumps(IPAPI_COM)})
    result, _ = asyncio.run(run_lookup("2a01:4f8::1", s, fetch=fetch, rdns=fake_rdns))
    assert fetch.calls[0][0] == "http://ip-api.com/json/2a01:4f8::1?fields=66846719"
    assert "rdap" not in result and "dns" not in result and result["geo"]["asn"] == "AS24940"


def test_store_lookup_queue(app, db):
    from app import database

    u = make_user(db, "q")
    db.add_all([IpLookup(user_id=u.id, ip="8.8.8.8"), IpLookup(user_id=u.id, ip="1.1.1.1")])
    db.commit()
    store = Store(database.session_factory(), "w1")
    first = store.claim_lookup()
    assert first is not None and first[1] == "8.8.8.8"
    store.finish_lookup(first[0], result={"ip": "8.8.8.8", "geo": {"country": "United States"}})
    second = store.claim_lookup()
    assert second[1] == "1.1.1.1"
    assert store.claim_lookup() is None
    store.recover_stale()  # the running one was interrupted
    db.expire_all()
    rows = {lk.ip: lk for lk in db.query(IpLookup).all()}
    assert rows["8.8.8.8"].status == "done" and json.loads(rows["8.8.8.8"].result_json)["geo"]["country"] == "United States"
    assert rows["1.1.1.1"].status == "failed" and "restarted" in rows["1.1.1.1"].error


# --------------------------------------------------------------------------- web


def test_lookup_requires_login(client):
    r = client.get("/lookup", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_lookup_flow(client, db):
    u = make_user(db, "alice")
    login_as(client, db, u)
    assert "IP lookup" in client.get("/lookup").text

    r = client.post("/lookup", data={"ip": "not-an-ip"})
    assert r.status_code == 400 and "not a valid" in r.text

    r = client.post("/lookup", data={"ip": " 8.8.8.8 "}, follow_redirects=False)
    assert r.status_code == 303
    lk = db.query(IpLookup).one()
    assert lk.ip == "8.8.8.8" and lk.status == "queued" and lk.user_id == u.id
    assert db.query(AuditLog).filter_by(action="ip.lookup").count() == 1
    page = client.get(r.headers["location"]).text
    assert "Looking up 8.8.8.8" in page and 'hx-get="/lookup/%d/result"' % lk.id in page

    # the worker finishes it
    result = {"ip": "8.8.8.8", "local": classify("8.8.8.8"), "geo": parse_geo(json.dumps(IPWHOIS)),
              "geo_source": "ipwho.is", "rdap": parse_rdap(json.dumps(RDAP)) | {"registry": "ARIN"},
              "dns": {"ptr": "dns.google", "forward_confirmed": True}}
    lk.status, lk.result_json, lk.finished_at = "done", json.dumps(result), utcnow()
    db.commit()
    part = client.get(f"/lookup/{lk.id}/result").text
    assert "hx-get" not in part
    for text in ("Mountain View", "Google LLC", "AS15169", "8.8.8.0/24", "network-abuse@google.com", "dns.google",
                 "forward-confirmed", "openstreetmap.org", "ARIN"):
        assert text in part, text
    hist = client.get("/lookup").text
    assert "Mountain View, United States" in hist

    # a second lookup within the cache window reuses the result without queueing work
    r = client.post("/lookup", data={"ip": "8.8.8.8"}, follow_redirects=False)
    newest = db.query(IpLookup).order_by(IpLookup.id.desc()).first()
    assert newest.id != lk.id and newest.from_cache and newest.status == "done"
    assert "cached result" in client.get(f"/lookup/{newest.id}").text
    # ... unless a refresh is asked for
    client.post("/lookup", data={"ip": "8.8.8.8", "refresh": "1"}, follow_redirects=False)
    assert db.query(IpLookup).order_by(IpLookup.id.desc()).first().status == "queued"


def test_lookup_private_address_is_answered_locally(client, db):
    login_as(client, db, make_user(db, "bob"))
    r = client.post("/lookup", data={"ip": "10.1.2.3"}, follow_redirects=True)
    assert "Not a public internet address" in r.text and "RFC 1918" in r.text
    lk = db.query(IpLookup).one()
    assert lk.status == "done"
    assert db.query(AuditLog).filter_by(action="ip.lookup").count() == 0


def test_lookup_rate_limit(client, db, monkeypatch):
    from scanner_common.config import get_settings

    monkeypatch.setattr(get_settings(), "lookup_rate_per_min", 2)
    login_as(client, db, make_user(db, "carol"))
    for ip in ("8.8.8.8", "8.8.4.4"):
        assert client.post("/lookup", data={"ip": ip}, follow_redirects=False).status_code == 303
    r = client.post("/lookup", data={"ip": "9.9.9.9"})
    assert r.status_code == 429 and "Too many lookups" in r.text


def test_lookup_is_private_to_its_owner(client, db):
    a, b = make_user(db, "owner1"), make_user(db, "other1")
    db.add(IpLookup(user_id=a.id, ip="8.8.8.8"))
    db.commit()
    lk = db.query(IpLookup).one()
    login_as(client, db, b)
    assert client.get(f"/lookup/{lk.id}").status_code == 404
    assert client.post(f"/lookup/{lk.id}/delete").status_code == 404
    assert f"/lookup/{lk.id}\"" not in client.get("/lookup").text
    login_as(client, db, a)
    assert client.post(f"/lookup/{lk.id}/delete", follow_redirects=False).status_code == 303
    assert db.query(IpLookup).count() == 0


def test_lookup_prefill_links(client, db):
    login_as(client, db, make_user(db, "dave"))
    assert 'value="8.8.8.8"' in client.get("/lookup?ip=8.8.8.8").text
    assert 'value="8.8.8.8"' in client.get("/scans/new?target=8.8.8.8").text


def test_user_delete_cascades_lookups(db, app):
    u = make_user(db, "gone")
    db.add(IpLookup(user_id=u.id, ip="8.8.8.8"))
    db.commit()
    db.delete(db.get(User, u.id))
    db.commit()
    assert db.query(IpLookup).count() == 0
