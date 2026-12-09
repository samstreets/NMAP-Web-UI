"""Runs IP address lookups: geolocation / network provider, RDAP registration and reverse DNS.

Lookups are made from the worker's own (host) connection, never through an exit: the services
learn this server's IP and the address being looked up, nothing else.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import ssl
import urllib.error
import urllib.request
from typing import Any, Awaitable, Callable
from urllib.parse import quote, urlsplit

from scanner_common.config import Settings
from scanner_common.iplookup import LookupInputError, classify, parse_geo, parse_rdap, registry_name

from .httpmini import MAX_BODY, USER_AGENT

log = logging.getLogger("worker.lookup")

Fetch = Callable[[str, str], Awaitable[str]]


class LookupFetchError(Exception):
    pass


class _HttpsOnlyRedirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 4

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if req.full_url.lower().startswith("https://") and not newurl.lower().startswith("https://"):
            raise urllib.error.HTTPError(newurl, code, "refusing to follow a redirect away from HTTPS", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _fetch_blocking(url: str, accept: str, timeout: float) -> str:
    opener = urllib.request.build_opener(_HttpsOnlyRedirects(), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BODY * 4 + 1)
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_BODY) if exc.fp else b""
        if exc.code == 404:
            raise LookupFetchError("no record found (HTTP 404)") from None
        if exc.code == 429:
            raise LookupFetchError("rate limited by the service (HTTP 429); try again later") from None
        # Some services report errors as JSON with a 4xx status: let the parser show their message.
        if body.strip().startswith(b"{") and exc.code in (400, 403, 422):
            return body.decode("utf-8", "replace")
        raise LookupFetchError(f"HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        raise LookupFetchError(f"could not reach the service ({type(reason).__name__ if not isinstance(reason, str) else reason})") from None
    if len(body) > MAX_BODY * 4:
        raise LookupFetchError("answer too large")
    return body.decode("utf-8", "replace")


async def default_fetch(url: str, accept: str, timeout: float = 10.0) -> str:
    return await asyncio.to_thread(_fetch_blocking, url, accept, timeout)


def _reverse_dns_blocking(ip: str) -> dict[str, Any]:
    try:
        name = socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return {"ptr": ""}
    except OSError as exc:
        return {"error": type(exc).__name__}
    out: dict[str, Any] = {"ptr": name}
    try:
        addrs = {i[4][0] for i in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
        out["forward_confirmed"] = ip in addrs
    except OSError:
        out["forward_confirmed"] = False
    return out


async def reverse_dns(ip: str, timeout: float) -> dict[str, Any]:
    try:
        return await asyncio.wait_for(asyncio.to_thread(_reverse_dns_blocking, ip), timeout)
    except asyncio.TimeoutError:
        return {"error": "timed out"}


def _url(template: str, ip: str) -> str:
    return template.replace("{ip}", quote(ip, safe=":."))


async def run_lookup(ip: str, settings: Settings, fetch: Fetch | None = None,
                     rdns: Callable[[str, float], Awaitable[dict]] | None = None) -> tuple[dict[str, Any], list[str]]:
    """Look up one address. Returns (result, warnings); raises LookupFetchError if every source failed."""
    timeout = float(settings.lookup_timeout_s)

    async def _fetch(url: str, accept: str) -> str:
        if fetch is not None:
            return await fetch(url, accept)
        return await default_fetch(url, accept, timeout)

    rdns = rdns or reverse_dns
    result: dict[str, Any] = {"ip": ip, "local": classify(ip)}
    warnings: list[str] = []

    async def geo_part():
        if not settings.lookup_api_url:
            return
        try:
            result["geo"] = parse_geo(await _fetch(_url(settings.lookup_api_url, ip), "application/json"))
            result["geo_source"] = _host_of(settings.lookup_api_url)
        except (LookupFetchError, LookupInputError) as exc:
            warnings.append(f"geolocation ({_host_of(settings.lookup_api_url)}): {exc}")

    async def rdap_part():
        if not settings.lookup_rdap_url:
            return
        try:
            rd = parse_rdap(await _fetch(_url(settings.lookup_rdap_url, ip), "application/rdap+json, application/json"))
            reg = registry_name(rd.get("port43", ""))
            if reg:
                rd["registry"] = reg
            result["rdap"] = rd
        except (LookupFetchError, LookupInputError) as exc:
            warnings.append(f"registration (RDAP): {exc}")

    async def dns_part():
        if not settings.lookup_reverse_dns:
            return
        d = await rdns(ip, timeout)
        if d.get("error"):
            warnings.append(f"reverse DNS: {d['error']}")
        else:
            result["dns"] = d

    await asyncio.gather(geo_part(), rdap_part(), dns_part())
    if not any(k in result for k in ("geo", "rdap", "dns")) and warnings:
        raise LookupFetchError("; ".join(warnings))
    return result, warnings


def _host_of(url: str) -> str:
    return urlsplit(url).hostname or url
