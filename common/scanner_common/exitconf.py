"""Parsing and sanitising of exit configurations (WireGuard, OpenVPN, proxies).

Everything here is *allow-list* based: a directive that is not explicitly known to be
safe is rejected. Sanitised configs are rebuilt from parsed tokens rather than passed
through, so nothing unexpected can be smuggled to the worker.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any

MAX_CONFIG_BYTES = 64 * 1024

_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")
_SAFE_ARG = re.compile(r"^[A-Za-z0-9._:@/+=,\-\[\]]+$")
_SAFE_ARG_SPACES = re.compile(r"^[A-Za-z0-9._:@/+=, \-\[\]]+$")


class ConfigError(ValueError):
    def __init__(self, message: str, line: int | None = None):
        self.line = line
        super().__init__(f"line {line}: {message}" if line else message)


def _check_text(text: str) -> str:
    if text is None:
        raise ConfigError("Config is empty.")
    if isinstance(text, bytes):
        try:
            text = text.decode("utf-8")
        except UnicodeDecodeError:
            raise ConfigError("Config must be UTF-8 text.") from None
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ConfigError("Config is too large (max 64 KiB).")
    if "\x00" in text:
        raise ConfigError("Config contains NUL bytes.")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if text.startswith("﻿"):
        text = text[1:]
    if not text.strip():
        raise ConfigError("Config is empty.")
    for i, line in enumerate(text.split("\n"), 1):
        if any(ord(c) < 32 and c != "\t" for c in line):
            raise ConfigError("Config contains control characters.", i)
    return text


def is_valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return bool(_HOSTNAME.match(host))


# --------------------------------------------------------------------------------------
# WireGuard
# --------------------------------------------------------------------------------------

WG_FORBIDDEN = {
    "preup": "PreUp runs shell commands",
    "postup": "PostUp runs shell commands",
    "predown": "PreDown runs shell commands",
    "postdown": "PostDown runs shell commands",
    "saveconfig": "SaveConfig writes to disk",
    "table": "Table changes host routing",
    "fwmark": "FwMark is managed by the worker",
}
WG_INTERFACE_KEYS = {"privatekey", "address", "dns", "mtu", "listenport"}
WG_PEER_KEYS = {"publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"}


def _wg_key(value: str, what: str, line: int) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ConfigError(f"{what} is not valid base64.", line) from None
    if len(raw) != 32:
        raise ConfigError(f"{what} must decode to 32 bytes.", line)
    return base64.b64encode(raw).decode()


def _parse_endpoint(value: str, line: int) -> tuple[str, int]:
    m = re.match(r"^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$", value) or re.match(r"^([^:\[\]]+):(\d{1,5})$", value)
    if not m:
        raise ConfigError("Endpoint must be host:port or [ipv6]:port.", line)
    host, port = m.group(1), int(m.group(2))
    if not is_valid_host(host):
        raise ConfigError("Endpoint host is not a valid IP or hostname.", line)
    if not 1 <= port <= 65535:
        raise ConfigError("Endpoint port out of range.", line)
    return host, port


@dataclass
class WireGuardConfig:
    private_key: str
    addresses: list[str]
    dns: list[str]
    mtu: int | None
    public_key: str
    preshared_key: str | None
    endpoint_host: str
    endpoint_port: int
    allowed_ips: list[str]
    persistent_keepalive: int | None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d.pop("warnings", None)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "WireGuardConfig":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})

    @property
    def endpoint(self) -> str:
        h = self.endpoint_host
        return f"[{h}]:{self.endpoint_port}" if ":" in h else f"{h}:{self.endpoint_port}"

    def has_ipv4_default(self) -> bool:
        return any(ipaddress.ip_network(n, strict=False).prefixlen == 0 and ipaddress.ip_network(n, strict=False).version == 4 for n in self.allowed_ips)

    def has_ipv6_default(self) -> bool:
        return any(ipaddress.ip_network(n, strict=False).prefixlen == 0 and ipaddress.ip_network(n, strict=False).version == 6 for n in self.allowed_ips)

    def to_setconf(self) -> str:
        """Render a config for `wg setconf` (wg(8) format, wg-quick-only keys removed)."""
        lines = ["[Interface]", f"PrivateKey = {self.private_key}", "", "[Peer]", f"PublicKey = {self.public_key}"]
        if self.preshared_key:
            lines.append(f"PresharedKey = {self.preshared_key}")
        lines.append(f"Endpoint = {self.endpoint}")
        lines.append(f"AllowedIPs = {', '.join(self.allowed_ips)}")
        if self.persistent_keepalive:
            lines.append(f"PersistentKeepalive = {self.persistent_keepalive}")
        return "\n".join(lines) + "\n"

    def preview(self) -> dict[str, Any]:
        return {
            "PrivateKey": "•••••••• (hidden)",
            "PublicKey (peer)": "…" + self.public_key[-6:],
            "PresharedKey": "•••••••• (set)" if self.preshared_key else "none",
            "Address": ", ".join(self.addresses),
            "DNS": ", ".join(self.dns) or "(worker default)",
            "Endpoint": self.endpoint,
            "AllowedIPs": ", ".join(self.allowed_ips),
        }


def parse_wireguard(text: str | bytes) -> WireGuardConfig:
    text = _check_text(text)  # type: ignore[arg-type]
    section: str | None = None
    iface_count = peer_count = 0
    iface: dict[str, list[tuple[str, int]]] = {}
    peer: dict[str, list[tuple[str, int]]] = {}
    warnings: list[str] = []

    for n, rawline in enumerate(text.split("\n"), 1):
        line = rawline.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            if name == "interface":
                iface_count += 1
                section = "interface"
            elif name == "peer":
                peer_count += 1
                section = "peer"
            else:
                raise ConfigError(f"Unknown section [{line[1:-1][:30]}].", n)
            continue
        if "=" not in line:
            raise ConfigError("Expected 'Key = Value'.", n)
        key, value = (p.strip() for p in line.split("=", 1))
        lkey = key.lower()
        if lkey in WG_FORBIDDEN:
            raise ConfigError(f"{key} is not allowed: {WG_FORBIDDEN[lkey]}.", n)
        if section is None:
            raise ConfigError("Key outside of a section.", n)
        if section == "interface":
            if lkey not in WG_INTERFACE_KEYS:
                raise ConfigError(f"Unsupported [Interface] key {key[:30]!r}.", n)
            iface.setdefault(lkey, []).append((value, n))
        else:
            if lkey not in WG_PEER_KEYS:
                raise ConfigError(f"Unsupported [Peer] key {key[:30]!r}.", n)
            peer.setdefault(lkey, []).append((value, n))

    if iface_count != 1:
        raise ConfigError("Config must contain exactly one [Interface] section.")
    if peer_count != 1:
        raise ConfigError("Config must contain exactly one [Peer] section.")

    def single(d: dict, k: str, required: bool = True) -> tuple[str, int] | None:
        vals = d.get(k, [])
        if len(vals) > 1:
            raise ConfigError(f"Duplicate key {k}.", vals[1][1])
        if not vals:
            if required:
                raise ConfigError(f"Missing required key {k}.")
            return None
        return vals[0]

    def multi(d: dict, k: str) -> list[tuple[str, int]]:
        out = []
        for value, n in d.get(k, []):
            out.extend((v.strip(), n) for v in value.split(",") if v.strip())
        return out

    pk, pk_line = single(iface, "privatekey")  # type: ignore[misc]
    private_key = _wg_key(pk, "PrivateKey", pk_line)

    addresses = []
    for v, n in multi(iface, "address"):
        try:
            addresses.append(str(ipaddress.ip_interface(v)))
        except ValueError:
            raise ConfigError(f"Invalid Address {v[:50]!r}.", n) from None
    if not addresses:
        raise ConfigError("Missing Address in [Interface].")

    dns = []
    for v, n in multi(iface, "dns"):
        try:
            dns.append(str(ipaddress.ip_address(v)))
        except ValueError:
            warnings.append(f"line {n}: DNS search domain {v[:40]!r} ignored")

    mtu = None
    if (m := single(iface, "mtu", False)) is not None:
        if not m[0].isdigit() or not 576 <= int(m[0]) <= 9000:
            raise ConfigError("MTU must be between 576 and 9000.", m[1])
        mtu = int(m[0])
    if single(iface, "listenport", False) is not None:
        warnings.append("ListenPort ignored (the worker picks a random port)")

    pub, pub_line = single(peer, "publickey")  # type: ignore[misc]
    public_key = _wg_key(pub, "PublicKey", pub_line)
    psk = None
    if (p := single(peer, "presharedkey", False)) is not None:
        psk = _wg_key(p[0], "PresharedKey", p[1])
    ep, ep_line = single(peer, "endpoint")  # type: ignore[misc]
    host, port = _parse_endpoint(ep, ep_line)

    allowed = []
    for v, n in multi(peer, "allowedips"):
        try:
            allowed.append(str(ipaddress.ip_network(v, strict=False)))
        except ValueError:
            raise ConfigError(f"Invalid AllowedIPs entry {v[:50]!r}.", n) from None
    if not any(ipaddress.ip_network(a).prefixlen == 0 for a in allowed):
        raise ConfigError("AllowedIPs must include 0.0.0.0/0 (and/or ::/0) so all scan traffic uses the tunnel.")

    keepalive = None
    if (k := single(peer, "persistentkeepalive", False)) is not None:
        if k[0].lower() == "off":
            keepalive = None
        elif not k[0].isdigit() or not 0 <= int(k[0]) <= 65535:
            raise ConfigError("PersistentKeepalive must be 0-65535.", k[1])
        else:
            keepalive = int(k[0]) or None

    return WireGuardConfig(
        private_key=private_key,
        addresses=addresses,
        dns=dns,
        mtu=mtu,
        public_key=public_key,
        preshared_key=psk,
        endpoint_host=host,
        endpoint_port=port,
        allowed_ips=allowed,
        persistent_keepalive=keepalive,
        warnings=warnings,
    )


# --------------------------------------------------------------------------------------
# OpenVPN
# --------------------------------------------------------------------------------------

OVPN_FORBIDDEN = {
    # anything that executes programs / scripts
    "script-security": "enables running external scripts",
    "up": "runs a script",
    "down": "runs a script",
    "down-pre": "modifies script behaviour",
    "up-restart": "modifies script behaviour",
    "route-up": "runs a script",
    "route-pre-down": "runs a script",
    "ipchange": "runs a script",
    "learn-address": "runs a script",
    "client-connect": "runs a script",
    "client-disconnect": "runs a script",
    "tls-verify": "runs a script",
    "auth-user-pass-verify": "runs a script",
    "plugin": "loads a shared library",
    "engine": "loads a crypto engine",
    "providers": "loads crypto providers",
    "iproute": "replaces the ip command",
    "setenv": "sets script environment variables",
    "setenv-safe": "sets script environment variables",
    # filesystem / process control
    "config": "includes another file",
    "cd": "changes directory",
    "chroot": "changes root",
    "daemon": "forks into the background",
    "log": "writes files",
    "log-append": "writes files",
    "syslog": "changes logging",
    "writepid": "writes files",
    "status": "writes files",
    "tmp-dir": "changes temp directory",
    "dev-node": "opens arbitrary device nodes",
    "askpass": "reads files",
    "capath": "reads a directory",
    "tls-export-cert": "writes files",
    "management": "is managed by the worker",
    "management-client": "is managed by the worker",
    "management-hold": "is managed by the worker",
    "management-query-passwords": "is managed by the worker",
    # networking the worker controls itself
    "ifconfig": "is managed by the worker",
    "ifconfig-ipv6": "is managed by the worker",
    "ifconfig-noexec": "is managed by the worker",
    "route-noexec": "is managed by the worker",
    "lladdr": "is managed by the worker",
    "http-proxy": "is not supported",
    "http-proxy-user-pass": "is not supported",
    "socks-proxy": "is not supported",
    "static-challenge": "needs interactive input",
    "auth-user-pass-optional": "is a server option",
}

# Directives silently removed (with a warning) because they are irrelevant or Windows-only.
OVPN_STRIP = {
    "block-outside-dns", "register-dns", "route-method", "ip-win32", "dhcp-option",
    "ignore-unknown-option", "tun-ipv6", "user", "group", "persist-tun", "service",
    "win-sys", "dhcp-renew", "dhcp-release", "allow-recursive-routing", "route-delay",
    "mute-replay-warnings",
}


def _int_range(lo: int, hi: int):
    def check(args: list[str]) -> list[str]:
        for a in args:
            if not a.isdigit() or not lo <= int(a) <= hi:
                raise ValueError(f"expected integer {lo}-{hi}")
        return args
    return check


def _choice(*opts: str):
    def check(args: list[str]) -> list[str]:
        for a in args:
            if a.lower() not in opts:
                raise ValueError(f"expected one of {', '.join(opts)}")
        return [a.lower() for a in args]
    return check


def _safe_args(args: list[str]) -> list[str]:
    for a in args:
        if not _SAFE_ARG.match(a):
            raise ValueError("argument contains unsupported characters")
    return args


def _safe_args_spaces(args: list[str]) -> list[str]:
    for a in args:
        if not _SAFE_ARG_SPACES.match(a):
            raise ValueError("argument contains unsupported characters")
    return args


def _remote(args: list[str]) -> list[str]:
    host = args[0]
    if not is_valid_host(host):
        raise ValueError("remote host must be an IP or hostname")
    out = [host]
    if len(args) > 1:
        _int_range(1, 65535)([args[1]])
        out.append(args[1])
    if len(args) > 2:
        out.append(_choice(*OVPN_PROTOS)([args[2]])[0])
    return out


def _dev(args: list[str]) -> list[str]:
    if not re.match(r"^tun\d*$", args[0]):
        raise ValueError("only tun devices are supported (tap is not)")
    return ["tun"]


def _inline_only(args: list[str]) -> list[str]:
    if args and args[0] != "[inline]":
        raise ValueError("file references are not allowed; paste the content as an inline <block>")
    return args


def _tls_auth(args: list[str]) -> list[str]:
    if args and args[0] != "[inline]":
        raise ValueError("file references are not allowed; paste the key as an inline <tls-auth> block")
    if len(args) > 1:
        _choice("0", "1")(args[1:2])
    return args


def _no_args(args: list[str]) -> list[str]:
    if args:
        raise ValueError("this option takes no arguments here (credentials are entered in the form)")
    return args


OVPN_PROTOS = ("udp", "tcp", "tcp-client", "udp4", "udp6", "tcp4", "tcp6", "tcp4-client", "tcp6-client")

# name -> (min_args, max_args, checker)
OVPN_ALLOWED: dict[str, tuple[int, int, Any]] = {
    "client": (0, 0, None),
    "tls-client": (0, 0, None),
    "pull": (0, 0, None),
    "dev": (1, 1, _dev),
    "dev-type": (1, 1, _choice("tun")),
    "proto": (1, 1, _choice(*OVPN_PROTOS)),
    "remote": (1, 3, _remote),
    "remote-random": (0, 0, None),
    "remote-random-hostname": (0, 0, None),
    "port": (1, 1, _int_range(1, 65535)),
    "rport": (1, 1, _int_range(1, 65535)),
    "nobind": (0, 0, None),
    "float": (0, 0, None),
    "resolv-retry": (1, 1, _safe_args),
    "connect-retry": (1, 2, _int_range(0, 3600)),
    "connect-retry-max": (1, 1, _int_range(0, 1000)),
    "connect-timeout": (1, 1, _int_range(1, 600)),
    "server-poll-timeout": (1, 1, _int_range(1, 600)),
    "persist-key": (0, 0, None),
    "persist-remote-ip": (0, 0, None),
    "persist-local-ip": (0, 0, None),
    "cipher": (1, 1, _safe_args),
    "data-ciphers": (1, 1, _safe_args),
    "data-ciphers-fallback": (1, 1, _safe_args),
    "ncp-ciphers": (1, 1, _safe_args),
    "ncp-disable": (0, 0, None),
    "auth": (1, 1, _safe_args),
    "tls-cipher": (1, 1, _safe_args),
    "tls-ciphersuites": (1, 1, _safe_args),
    "tls-groups": (1, 1, _safe_args),
    "tls-version-min": (1, 2, _safe_args),
    "tls-version-max": (1, 1, _safe_args),
    "tls-timeout": (1, 1, _int_range(1, 600)),
    "tls-cert-profile": (1, 1, _choice("insecure", "legacy", "preferred", "suiteb")),
    "remote-cert-tls": (1, 1, _choice("server")),
    "remote-cert-ku": (1, 4, _safe_args),
    "remote-cert-eku": (1, 1, _safe_args_spaces),
    "ns-cert-type": (1, 1, _choice("server")),
    "verify-x509-name": (1, 2, _safe_args_spaces),
    "key-direction": (1, 1, _choice("0", "1")),
    "comp-lzo": (0, 1, _choice("yes", "no", "adaptive")),
    "compress": (0, 1, _choice("lzo", "lz4", "lz4-v2", "stub", "stub-v2", "migrate")),
    "allow-compression": (1, 1, _choice("yes", "no", "asym")),
    "verb": (1, 1, _int_range(0, 11)),
    "mute": (1, 1, _int_range(0, 100000)),
    "reneg-sec": (1, 2, _int_range(0, 1000000)),
    "reneg-bytes": (1, 1, _int_range(0, 2**62)),
    "reneg-pkts": (1, 1, _int_range(0, 2**62)),
    "keepalive": (2, 2, _int_range(0, 100000)),
    "ping": (1, 1, _int_range(0, 100000)),
    "ping-restart": (1, 1, _int_range(0, 100000)),
    "ping-exit": (1, 1, _int_range(0, 100000)),
    "ping-timer-rem": (0, 0, None),
    "explicit-exit-notify": (0, 1, _int_range(0, 10)),
    "auth-user-pass": (0, 0, _no_args),
    "auth-nocache": (0, 0, None),
    "auth-retry": (1, 1, _choice("none", "nointeract")),
    "auth-token-user": (1, 1, _safe_args),
    "redirect-gateway": (0, 4, _choice("local", "autolocal", "def1", "bypass-dhcp", "bypass-dns", "block-local", "ipv6", "!ipv4")),
    "redirect-private": (0, 4, _safe_args),
    "route": (1, 4, _safe_args),
    "route-ipv6": (1, 3, _safe_args),
    "pull-filter": (2, 2, _safe_args_spaces),
    "push-peer-info": (0, 0, None),
    "tun-mtu": (1, 1, _int_range(576, 65535)),
    "tun-mtu-extra": (1, 1, _int_range(0, 65535)),
    "link-mtu": (1, 1, _int_range(576, 65535)),
    "mssfix": (0, 2, _safe_args),
    "fragment": (1, 2, _safe_args),
    "mtu-disc": (1, 1, _choice("no", "maybe", "yes")),
    "sndbuf": (1, 1, _int_range(0, 2**31)),
    "rcvbuf": (1, 1, _int_range(0, 2**31)),
    "fast-io": (0, 0, None),
    "txqueuelen": (1, 1, _int_range(0, 100000)),
    "replay-window": (1, 2, _int_range(0, 100000)),
    "hand-window": (1, 1, _int_range(0, 3600)),
    "tran-window": (1, 1, _int_range(0, 100000)),
    "ca": (1, 1, _inline_only),
    "cert": (1, 1, _inline_only),
    "key": (1, 1, _inline_only),
    "tls-crypt": (1, 1, _inline_only),
    "tls-crypt-v2": (1, 1, _inline_only),
    "extra-certs": (1, 1, _inline_only),
    "pkcs12": (1, 1, _inline_only),
    "crl-verify": (1, 2, _inline_only),
    "secret": (1, 2, _tls_auth),
    "tls-auth": (1, 2, _tls_auth),
    "peer-fingerprint": (1, 1, _safe_args),
    "x509-track": (1, 1, _safe_args),
}

OVPN_INLINE_TAGS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "pkcs12", "crl-verify", "secret", "peer-fingerprint"}
OVPN_CONNECTION_ALLOWED = {
    "remote", "proto", "port", "rport", "nobind", "float", "connect-retry", "connect-retry-max",
    "connect-timeout", "server-poll-timeout", "explicit-exit-notify", "tun-mtu", "link-mtu", "mssfix", "fragment",
}
_INLINE_CONTENT = re.compile(r"^[\x20-\x3b\x3d\x3f-\x7e\t]*$")  # printable ASCII except '<' and '>'


@dataclass
class OpenVPNConfig:
    text: str  # canonical, sanitised config
    remotes: list[str]
    protos: list[str]
    needs_auth: bool
    has_client_cert: bool
    warnings: list[str] = field(default_factory=list)

    def preview(self, username: str | None = None) -> dict[str, Any]:
        p = {
            "Remotes": ", ".join(self.remotes) or "(none)",
            "Protocol": ", ".join(sorted(set(self.protos))) or "udp (default)",
            "Client certificate": "embedded (hidden)" if self.has_client_cert else "none",
            "Username/password": "required" if self.needs_auth else "not used",
        }
        if self.needs_auth:
            p["Username"] = username or "(missing)"
            p["Password"] = "•••••••• (hidden)"
        return p


def _quote(arg: str) -> str:
    return f'"{arg}"' if " " in arg else arg


def _tokenize(line: str, n: int) -> list[str]:
    try:
        lex = shlex.shlex(line, posix=True, punctuation_chars=False)
        lex.whitespace_split = True
        lex.commenters = ""
        lex.escape = ""  # openvpn uses backslash escapes; we simply refuse them below
        tokens = list(lex)
    except ValueError:
        raise ConfigError("Could not parse line (unbalanced quotes?).", n) from None
    if any("\\" in t for t in tokens):
        raise ConfigError("Backslashes are not supported.", n)
    return tokens


def _check_directive(name: str, args: list[str], n: int, allowed: dict | set | None = None) -> list[str]:
    if name in OVPN_FORBIDDEN:
        raise ConfigError(f"'{name}' is not allowed: it {OVPN_FORBIDDEN[name]}.", n)
    if name.startswith("management"):
        raise ConfigError(f"'{name}' is not allowed: management is controlled by the worker.", n)
    if name not in OVPN_ALLOWED or (allowed is not None and name not in allowed):
        raise ConfigError(f"Unsupported directive '{name[:40]}'.", n)
    lo, hi, checker = OVPN_ALLOWED[name]
    if not lo <= len(args) <= hi:
        raise ConfigError(f"'{name}' expects {lo}-{hi} argument(s).", n)
    if checker:
        try:
            args = checker(args)
        except ValueError as exc:
            raise ConfigError(f"'{name}': {exc}.", n) from None
    return args


def parse_openvpn(text: str | bytes) -> OpenVPNConfig:
    text = _check_text(text)  # type: ignore[arg-type]
    out: list[str] = []
    warnings: list[str] = []
    remotes: list[str] = []
    protos: list[str] = []
    needs_auth = False
    inline_seen: set[str] = set()
    lines = text.split("\n")
    i = 0
    in_connection = False

    while i < len(lines):
        n = i + 1
        line = lines[i].strip()
        i += 1
        if not line or line[0] in "#;":
            continue

        m = re.match(r"^<(/?)([A-Za-z0-9-]+)>$", line)
        if m:
            closing, tag = m.group(1) == "/", m.group(2).lower()
            if tag == "connection":
                if closing:
                    if not in_connection:
                        raise ConfigError("Unexpected </connection>.", n)
                    in_connection = False
                    out.append("</connection>")
                else:
                    if in_connection:
                        raise ConfigError("Nested <connection> blocks are not allowed.", n)
                    in_connection = True
                    out.append("<connection>")
                continue
            if closing:
                raise ConfigError(f"Unexpected </{tag}>.", n)
            if in_connection:
                raise ConfigError(f"<{tag}> is not allowed inside <connection>.", n)
            if tag not in OVPN_INLINE_TAGS:
                if tag in ("auth-user-pass", "http-proxy-user-pass"):
                    raise ConfigError(f"Inline <{tag}> is not allowed; enter credentials in the form.", n)
                raise ConfigError(f"Unsupported inline block <{tag[:30]}>.", n)
            if tag in inline_seen:
                raise ConfigError(f"Duplicate <{tag}> block.", n)
            inline_seen.add(tag)
            body: list[str] = []
            while True:
                if i >= len(lines):
                    raise ConfigError(f"Unterminated <{tag}> block.", n)
                bl = lines[i].rstrip()
                i += 1
                if bl.strip().lower() == f"</{tag}>":
                    break
                if not _INLINE_CONTENT.match(bl):
                    raise ConfigError(f"Invalid characters inside <{tag}>.", i)
                body.append(bl)
            if not any(b.strip() for b in body):
                raise ConfigError(f"Empty <{tag}> block.", n)
            out.append(f"<{tag}>")
            out.extend(body)
            out.append(f"</{tag}>")
            continue
        if line.startswith("<"):
            raise ConfigError("Malformed inline block tag.", n)

        tokens = _tokenize(line, n)
        if not tokens:
            continue
        name = tokens[0].lower()
        if name.startswith("--"):
            name = name[2:]
        args = tokens[1:]
        if name in OVPN_STRIP and name not in OVPN_FORBIDDEN:
            warnings.append(f"line {n}: '{name}' removed (not needed / not supported)")
            continue
        args = _check_directive(name, args, n, OVPN_CONNECTION_ALLOWED if in_connection else None)
        if name == "remote":
            remotes.append(":".join(args[:2]))
        if name == "proto":
            protos.append(args[0])
        if name == "auth-user-pass":
            needs_auth = True
        out.append(" ".join([name] + [_quote(a) for a in args]))

    if in_connection:
        raise ConfigError("Unterminated <connection> block.")
    if not remotes:
        raise ConfigError("Config has no 'remote' directive.")
    if not ({"ca"} & inline_seen) and "peer-fingerprint" not in inline_seen:
        raise ConfigError("Config has no inline <ca> block (file references are not allowed).")
    has_cert = bool({"cert", "key", "pkcs12"} & inline_seen)
    if not has_cert and not needs_auth:
        warnings.append("No client certificate and no auth-user-pass: the server may reject the connection")
    if not any(o.split(" ")[0] in ("client", "tls-client") for o in out):
        out.insert(0, "client")
        warnings.append("'client' directive added")
    return OpenVPNConfig(text="\n".join(out) + "\n", remotes=remotes, protos=protos, needs_auth=needs_auth, has_client_cert=has_cert, warnings=warnings)


# --------------------------------------------------------------------------------------
# Proxies
# --------------------------------------------------------------------------------------

PROXY_SCHEMES = ("socks5", "http")


@dataclass
class ProxyConfig:
    scheme: str
    host: str
    port: int
    username: str | None = None
    password: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ProxyConfig":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})

    def preview(self) -> dict[str, Any]:
        p = {"Proxy": f"{self.scheme}://{self.host}:{self.port}", "Auth": "yes" if self.username else "none"}
        if self.username:
            p["Username"] = self.username
            p["Password"] = "•••••••• (hidden)" if self.password else "(empty)"
        return p


def parse_proxy(scheme: str, host: str, port: str | int, username: str | None, password: str | None) -> ProxyConfig:
    scheme = (scheme or "").strip().lower()
    if scheme not in PROXY_SCHEMES:
        raise ConfigError("Proxy type must be socks5 or http.")
    host = (host or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not is_valid_host(host):
        raise ConfigError("Proxy host must be an IP address or hostname.")
    try:
        port_i = int(str(port).strip())
    except ValueError:
        raise ConfigError("Proxy port must be a number.") from None
    if not 1 <= port_i <= 65535:
        raise ConfigError("Proxy port out of range.")
    username = (username or "").strip() or None
    password = password or None
    for v, what in ((username, "username"), (password, "password")):
        if v is not None and (len(v) > 255 or any(ord(c) < 32 for c in v)):
            raise ConfigError(f"Proxy {what} is invalid (max 255 printable characters).")
    if password and not username:
        raise ConfigError("Proxy password given without a username.")
    return ProxyConfig(scheme=scheme, host=host, port=port_i, username=username, password=password)
