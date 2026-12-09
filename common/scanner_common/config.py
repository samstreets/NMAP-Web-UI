"""Runtime configuration, read from environment variables (see .env.example)."""
from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore", case_sensitive=False)

    # --- shared -----------------------------------------------------------
    database_url: str = "sqlite:////data/app.db"
    app_encryption_key: str = Field(..., description="Fernet key(s), comma separated; first is used to encrypt")
    log_level: str = "INFO"

    # --- web --------------------------------------------------------------
    session_secret: str = ""
    cookie_secure: bool = True
    session_idle_minutes: int = 30
    session_absolute_hours: int = 12
    pending_2fa_minutes: int = 5
    trusted_proxies: str = ""  # comma separated IPs/CIDRs whose X-Forwarded-For we trust
    allowed_origins: str = ""  # extra allowed Origin values, comma separated (e.g. https://scan.example.com)
    password_min_length: int = 12
    login_max_failures: int = 5  # per account before backoff starts
    ip_max_failures: int = 20  # per IP before backoff starts
    lockout_base_seconds: int = 2
    lockout_cap_seconds: int = 900
    failure_window_seconds: int = 3600
    argon2_time_cost: int = 3
    argon2_memory_cost: int = 65536
    argon2_parallelism: int = 4
    # Passkeys (WebAuthn). Empty = derived from the request: the origin is https://<Host header>
    # (http:// when COOKIE_SECURE=false) and the RP ID is its hostname. Set them if the proxy rewrites Host.
    # Passkeys are bound to the RP ID: changing it later makes existing passkeys unusable.
    webauthn_origin: str = ""  # e.g. https://scan.example.com
    webauthn_rp_id: str = ""  # e.g. scan.example.com
    webauthn_rp_name: str = "Multi-Exit Scanner"

    # --- scanning ---------------------------------------------------------
    allow_private: bool = False
    # Built-in "Direct" exit: scans from the server's own connection. Every other exit still fails
    # closed if its IP equals the host's. Set to false to remove the option entirely.
    direct_exit: bool = True
    max_parallel_exits: int = 4
    scan_timeout_s: int = 3600
    scan_timeout_max_s: int = 4 * 3600
    exit_test_timeout_s: int = 90

    # --- worker -----------------------------------------------------------
    worker_id: str = ""
    workdir: str = "/work"
    # IP echo service(s), comma separated: tried in order until one answers (some are blocked in some countries).
    ip_echo_url: str = "https://api.ipify.org,https://icanhazip.com,https://ifconfig.me/ip"
    host_public_ip: str = ""  # optional comma-separated list of the host's real public IP(s), always treated as "not an exit"
    host_ip_cache_s: int = 300
    dns_fallback: str = "1.1.1.1"
    tunnel_up_timeout_s: int = 45
    geo_provider: Literal["none", "ipapi", "geolite"] = "ipapi"
    geo_api_url: str = "https://ipapi.co/{ip}/json/"
    geolite_country_db: str = "/geoip/GeoLite2-Country.mmdb"
    geolite_asn_db: str = "/geoip/GeoLite2-ASN.mmdb"
    proxy_scan_concurrency: int = 200
    # nmap through VPN tunnels. Every probe creates a connection-tracking entry on the VPN server, and for
    # filtered ports it lingers ~2 minutes; past the provider's per-client limit the server drops ALL new
    # traffic (the tunnel looks dead). So cap the rate (packets/s), bound retries, and set no minimum rate.
    # 0 / -1 restore nmap's own behaviour.
    tunnel_nmap_max_rate: int = 100
    tunnel_nmap_min_rate: int = 0
    tunnel_nmap_max_retries: int = 2
    # During a tunnel scan, check every N seconds that the tunnel still passes traffic; after 3 failures
    # in a row nmap is stopped and the job fails (keeping ports found so far). 0 disables.
    tunnel_watchdog_s: int = 45

    # --- IP lookup (run by the worker from the host's own connection) -------
    # Geolocation / provider API; {ip} is replaced. Empty disables it. Accepts ipwho.is, ip-api.com,
    # ipapi.co and ipinfo.io answer formats.
    lookup_api_url: str = "https://ipwho.is/{ip}"
    # RDAP (structured whois) for the network's registration and abuse contact; {ip} is replaced. Empty disables it.
    lookup_rdap_url: str = "https://rdap.org/ip/{ip}"
    lookup_reverse_dns: bool = True
    lookup_timeout_s: int = 10
    # Reuse a finished lookup of the same IP for this many seconds (0 = always query again).
    lookup_cache_s: int = 3600
    # Lookups that reach the external services, per user per minute (cached answers do not count).
    lookup_rate_per_min: int = 10

    @field_validator("dns_fallback")
    @classmethod
    def _dns_ip(cls, v: str) -> str:
        ipaddress.ip_address(v)
        return v

    @field_validator("max_parallel_exits")
    @classmethod
    def _positive(cls, v: int) -> int:
        if v < 1:
            raise ValueError("must be >= 1")
        return v

    @field_validator("host_public_ip")
    @classmethod
    def _host_ips(cls, v: str) -> str:
        for part in v.split(","):
            if part.strip():
                ipaddress.ip_address(part.strip())
        return v

    def ip_echo_urls(self) -> list[str]:
        return [u.strip() for u in self.ip_echo_url.split(",") if u.strip()]

    def host_public_ip_list(self) -> list[str]:
        return [str(ipaddress.ip_address(p.strip())) for p in self.host_public_ip.split(",") if p.strip()]

    def trusted_proxy_networks(self) -> list[ipaddress._BaseNetwork]:
        return [ipaddress.ip_network(p.strip(), strict=False) for p in self.trusted_proxies.split(",") if p.strip()]

    def allowed_origin_list(self) -> list[str]:
        return [o.strip().rstrip("/") for o in self.allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
