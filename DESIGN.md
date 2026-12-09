# Multi-Exit Port Scanner — Design Doc

Status: **DRAFT, awaiting approval.** No application code has been written.

## 1. Key decisions (please confirm or override)

| # | Decision | Rationale |
|---|----------|-----------|
| D1 | **Job queue in SQLite, not Redis.** | One fewer service, one fewer thing to secure. Volume is tiny (a handful of jobs per scan). Worker polls with `UPDATE ... WHERE status='queued' ... RETURNING` (atomic claim). SSE is fed by polling `job_events` rows (~1 s). Redis would only pay off with many workers or sub-second latency. |
| D2 | **Shared SQLite volume, WAL mode**, mounted rw in both services. | Worker needs to write job status/results. Both are on one host; SQLite WAL handles this. Alembic migrations run only from `web` at startup. |
| D3 | **Worker never parses untrusted HTML/web input**; it only reads job rows the web app wrote, and decrypts exit configs itself (it also holds `APP_ENCRYPTION_KEY`). | Web must never write decrypted configs to shared disk. Decryption happens in the worker, in a `tmpfs` workdir. |
| D4 | **No Alpine for worker**; `python:3.12-slim-bookworm` for both. | nmap/openvpn/wireguard-tools are well packaged on Debian; slim keeps it small. Dependencies pinned with hashes (`requirements.txt` generated via pip-compile). |
| D5 | **Namespace isolation uses `ip netns` + `unshare`-free approach**: named netns in `/run/netns` inside the worker container. | Needs `NET_ADMIN` (+`SYS_ADMIN` is *usually* required for `ip netns add`, see §6 — this is the one risk I want to flag). |
| D6 | **Geo lookup**: configurable `GEO_PROVIDER=none\|ipapi\|geolite`. Default `ipapi` (ip-api.com-style JSON endpoint, URL configurable); optional local GeoLite2 mmdb mounted by the user (not bundled — licence). The public-IP check itself uses a configurable echo URL (`IP_ECHO_URL`, default `https://api.ipify.org`). | Both are called *from inside the namespace* so they report the exit's IP. |
| D7 | **Sessions are server-side** (DB table, opaque random token, stored hashed). | Enables "log out everywhere", idle/absolute timeouts and session listing. |
| D8 | **CSRF**: per-session token, required in a form field or `X-CSRF-Token` header (HTMX sends it via `hx-headers`) on every non-GET; plus `Origin` check. | |
| D9 | **Rate limiting in DB** (`login_attempts` table), not memory. | Survives restarts; per-account and per-IP, exponential backoff. |
| D10 | **CSP without inline JS**: HTMX and a tiny SSE helper are vendored as static files; no CDN. | Strict `script-src 'self'`. |

### The one honest risk (D5 / §6)

Creating *named* network namespaces (`ip netns add`) does `mount --bind` on `/run/netns/<name>`, which needs `CAP_SYS_ADMIN`. You asked for NET_ADMIN + NET_RAW + `/dev/net/tun` only. Options:

* **A (preferred, designed below): avoid named netns.** Worker spawns each job via `unshare --net` in a *child process* and holds the namespace by that process's PID; configuration is done with `nsenter --net=/proc/<pid>/ns/net`. Creating a new netns with `unshare(CLONE_NEWNET)` requires `CAP_SYS_ADMIN` in the *owning user namespace*, so this too needs either SYS_ADMIN or an unprivileged user namespace.
* **B: user namespace per job** (`unshare --user --map-root-user --net`). Then caps inside are scoped to that userns and the container needs no SYS_ADMIN, but Docker's default seccomp profile blocks `unshare`/`clone(CLONE_NEWUSER)` — we'd need a custom seccomp profile allowing just those syscalls. WireGuard interface creation inside a userns netns works on modern kernels; `/dev/net/tun` for OpenVPN works if the device is accessible.
* **C: add `SYS_ADMIN`** (broad, defeats the minimal-caps goal).

**Proposal:** go with **B** — ship a tight custom seccomp profile (Docker default + `unshare`, `setns`, `clone` with namespace flags) and `cap_add: [NET_ADMIN, NET_RAW]`, no SYS_ADMIN, `no-new-privileges`, read-only rootfs, tmpfs workdir. I will verify on the actual kernel as part of the WireGuard milestone; if B doesn't work on your host, I'll stop and ask before falling back to C. **I cannot test real tunnels in this cloud sandbox** (no TUN, no external VPN), so end-to-end netns behaviour will be unit/integration-tested against mocks plus a documented manual smoke test you run on your host.

## 2. File layout

```
.
├── docker-compose.yml
├── .env.example
├── Makefile
├── README.md / DESIGN.md
├── docs/Caddyfile.example
├── seccomp/worker.json
├── common/                     # shared python package "scanner_common" (installed in both images)
│   ├── config.py               # env settings (pydantic-settings)
│   ├── crypto.py               # Fernet wrap, masking helpers
│   ├── models.py               # SQLAlchemy models
│   ├── db.py                   # engine/session, WAL pragma
│   ├── validators.py           # target validator, config sanitizers (wg/ovpn/proxy)
│   ├── nmapxml.py              # XML parser -> dataclasses
│   ├── diff.py                 # matrix + difference logic
│   └── redact.py               # log redaction filter
├── web/
│   ├── Dockerfile, requirements.txt
│   ├── alembic.ini, alembic/versions/
│   └── app/
│       ├── main.py, deps.py, security.py (headers, CSRF, sessions)
│       ├── auth/ (passwords, totp, ratelimit, recovery)
│       ├── routers/ setup, auth, account, users(admin), exits, scans, history, export, sse, audit
│       ├── services/ (audit, exits, scans, authz)
│       ├── templates/ (Jinja + HTMX partials)
│       ├── static/ (htmx.min.js vendored, app.css, sse.js)
│       └── data/common-passwords.txt
├── worker/
│   ├── Dockerfile, requirements.txt, entrypoint.sh
│   └── worker/
│       ├── main.py             # poll loop, semaphore(MAX_PARALLEL_EXITS), startup janitor
│       ├── runner.py           # per-job orchestration, fail-closed checks
│       ├── netns.py            # namespace create/teardown
│       ├── wg.py, ovpn.py, proxy.py
│       ├── nmap.py             # build argv, run, stream progress, parse
│       ├── geo.py, janitor.py
└── tests/                      # pytest; runs in web image (`make test`)
```

## 3. DB schema (SQLite, SQLAlchemy; Alembic migration 0001)

* **users**: id, username (unique), password_hash (argon2id), role (`admin|user`), is_active, totp_secret_enc, totp_enabled, totp_last_step (replay guard), must_change_pw, created_at, last_login_at
* **recovery_codes**: id, user_id, code_hash (argon2id), used_at
* **sessions**: id, user_id, token_hash, csrf_token, stage (`pw_ok` pending-2FA | `active`), created_at, last_seen_at, expires_idle, expires_abs, ip, user_agent, revoked_at
* **login_attempts**: id, kind (`pw|totp`), username, ip, success, at; lockout derived (count of recent failures → backoff `min(2^n·base, cap)`)
* **audit_log**: id, at, actor_user_id, actor_name, action, target_type, target_id, detail (redacted JSON), ip
* **exits**: id, owner_id, name, notes, type (`wireguard|openvpn|proxy`), visibility (`private|shared`), config_enc (Fernet blob of full config / JSON), secret_present flags, masked_preview (JSON, no secrets), last_test_at, last_test_ok, last_test_ip, last_test_country, last_test_asn, last_test_same_as_host (bool), last_test_error, created_at, updated_at
* **scans**: id, user_id, target_ip, port_spec (`all|top1000|custom:…`), timing (T3/T4/T5…), proto_udp (bool, default off), ack_permission (bool, must be true), ack_at, ack_ip, status (`queued|running|done|partial|failed|cancelled`), timeout_s, created_at, started_at, finished_at, cancel_requested
* **scan_jobs**: id, scan_id, exit_id, exit_name_snapshot, exit_country_snapshot, status (`queued|claimed|running|done|failed|cancelled|timeout`), claimed_by, claimed_at, heartbeat_at, exit_ip, host_ip, error, started_at, finished_at, nmap_xml_enc (optional), cancel_requested
* **job_events**: id, job_id, scan_id, at, kind (`stage|progress|log`), message (redacted), pct — consumed by SSE via `id > last_event_id`
* **port_results**: id, job_id, proto, port, state, reason, service, product, version

Authorization: every query for exits/scans goes through `services/authz.py` helpers (`visible_exits(user)`, `get_scan_for(user, id)`) so no router writes ad-hoc filters. Non-owners get 404 (not 403).

## 4. Job flow

1. User submits scan form → web validates target, ack, exit visibility → inserts `scans` + one `scan_jobs` per exit (`queued`), audit `scan.start`.
2. Worker loop (every 1 s): if free slots < `MAX_PARALLEL_EXITS`, atomically claim oldest `queued` job (`claimed`, `claimed_by`, heartbeat). Cancelled-before-start jobs are skipped.
3. `runner.run_job`: decrypt exit config → tmpfs workdir (0700) → netns up → tunnel up → **verify** → nmap → parse → store → teardown (in `finally`).
4. Each stage writes `job_events`; heartbeat every 5 s. Web `/scans/{id}/events` (SSE) streams new events and final matrix refreshes; auth + ownership checked.
5. Cancellation: web sets `cancel_requested`; worker checks each loop tick and kills the process group (SIGTERM → SIGKILL) then runs teardown.
6. Timeout: `asyncio.wait_for` around the whole job using `SCAN_TIMEOUT_S` (per-scan override capped by max).
7. Worker restart: janitor at startup deletes all `scan-*` namespaces/`wg-*` ifaces/workdirs and marks `claimed/running` jobs with stale heartbeat as `failed("worker restarted")`. (Not auto-retried, to avoid surprise rescans.)
8. Scan status derived from jobs (`done` all ok, `partial` mixed, `failed` all failed).

## 5. Fail-closed rules (worker)

* Job runs inside a brand-new empty netns containing only `lo`. No route exists until the tunnel is configured, so a failure means *no* connectivity, not host fallback.
* Tunnel verification: from inside the ns, fetch `IP_ECHO_URL`; require success, valid IP, and `exit_ip != host_ip` (host IP measured once per N minutes from the worker's root ns, cached). If equal, or lookup fails → job `failed`, nmap not started.
* nmap is launched only by the same function that received a successful verification token; there is no code path that runs nmap in the root ns. For proxy exits nmap runs in the root ns **only** with `--proxies` and `-sT -Pn`, plus a pre-flight proxy IP check; additionally nmap is run inside an empty netns whose only route is to the proxy host `/32` (so a proxy-ignoring probe has nowhere to go). DNS is not used (target is an IP literal).
* Default-route kill-switch inside ns: after tunnel up, a final `nft`/`iptables` drop for anything not via the tunnel interface (defence against leaks if the VPN drops mid-scan).
* Host's `/etc/resolv.conf` is never touched; DNS inside the ns uses a per-ns `/etc/netns/<name>/resolv.conf`-style bind (or the VPN-pushed DNS / provider DNS from config / fallback `DNS_FALLBACK`).

## 6. Namespace setup commands (per job)

Names: `ns=sc<jobid>`, interface `wg<jobid>` (≤15 chars).

**WireGuard** (userns+netns via `unshare --user --map-root-user --net` holder process; shown with `nsenter`):
```
# holder: unshare ... --net sleep infinity   -> pid $H
ip link set lo up                                   # (in ns)
ip link add wg$J type wireguard                     # created in ns directly
wg setconf wg$J /work/wg.conf                       # config stripped of Address/DNS/MTU (those are wg-quick only)
ip -4 addr add <Address> dev wg$J   (and -6)
ip link set wg$J mtu <MTU|1420> up
ip route add default dev wg$J       (and -6)        # AllowedIPs 0.0.0.0/0 required; else rejected at validation
# endpoint reachability: the UDP socket for WG is created in the ns where the interface was created,
# but the endpoint must be reachable from there. So instead:
#   create wg iface in ROOT ns, then `ip link set wg$J netns <pid>`  — the encrypted UDP socket stays in the root ns,
#   plaintext traffic is in the ns. This is the standard WireGuard netns trick and what I will use.
```
(Hence the interface is created in the worker's root ns for an instant then moved; named per job so the janitor can find leftovers.)

**OpenVPN**: `openvpn --config /work/client.ovpn --auth-user-pass /work/auth --dev tun$J --ifconfig-noexec --route-noexec` is *not* used; instead run OpenVPN *inside* the netns (`nsenter --net`) with sanitised config, `--script-security 0`, `--pull-filter ignore "dhcp-option"`-free; routes/DNS applied by the worker from OpenVPN's `--up` equivalent via management interface (unix socket) — **no `up`/`down` scripts**. Use `--management /work/mgmt.sock unix` to read pushed `ifconfig`/`route`/`dhcp-option` and apply them with `ip`. Needs the ns to reach the VPN server: the ns gets a veth pair to the root ns with a `/32` route to the server IP only, nftables allowing only that host:port, so the tunnel can establish but nothing else leaks. Once tunnel is up, default route moves to tun and the veth route is removed.

**Proxy**: ns with veth to root ns, single `/32` route to proxy host, NAT in root ns scoped to that /30 only; nmap `-sT -Pn --proxies socks4://|http://… ` (SOCKS5 isn't supported by nmap `--proxies`; see note).

> **Heads-up on proxies:** nmap `--proxies` supports only `http://` and `socks4://` URLs. **SOCKS5 is not supported by nmap itself.** Plan: for SOCKS5 exits the worker starts a tiny local HTTP-CONNECT→SOCKS5 shim (pure Python, `PySocks`) bound to the ns-local address and points nmap at it. I'll flag any limitations in the UI/README.

Teardown (always, in `finally`): kill process group → `ip link del` for veth/wg (best-effort) → kill holder pid (ns vanishes with last process) → `rm -rf` workdir → verify nothing named `sc<id>`/`wg<id>` remains, log if so.

## 7. Auth & security design summary

* Argon2id (`argon2-cffi`), min length 12, bundled ~1k common-password list, no composition rules.
* Login: `POST /login` (password) → session stage `pw_ok` (short-lived, 5 min) → `/2fa` TOTP or recovery code → session `active`. First login for a user without TOTP forces `/2fa/enroll` (QR via `qrcode` as inline SVG + manual secret; must verify a code before `totp_enabled`). Recovery codes: 10, 10-char, shown once, stored argon2id hashed, single-use.
* Passkeys (WebAuthn, `webauthn` library): discoverable credentials with user verification required, so a passkey assertion is a complete MFA login (`POST /login/passkey/options` → `navigator.credentials.get` → `POST /login/passkey` → session `active`). Registered from Account after re-entering the password. Table **passkeys** (credential_id, public_key, sign_count, transports, backed_up, name); **webauthn_challenges** holds single-use challenges (5 min) bound to the browser's pre-auth cookie. RP ID/origin from `WEBAUTHN_ORIGIN`/`WEBAUTHN_RP_ID`, else from the `Host` header. Admin 2FA reset deletes passkeys.
* TOTP replay: store `totp_last_step`; reject code whose step ≤ last accepted (checked with ±1 window). Atomic UPDATE to avoid races.
* Cookies: `HttpOnly; SameSite=Lax; Secure` when `COOKIE_SECURE=true` (default true; set false only for plain-HTTP localhost dev) with `__Host-` prefix when secure. Idle 30 min, absolute 12 h (configurable). Session secret used to HMAC the cookie/CSRF tokens.
* Generic login error messages, constant-time-ish behaviour for unknown users (dummy hash verify).
* Lockout: per-account and per-IP; delay doubles after 5 failures, cap 15 min; admins see locked state. Behind a reverse proxy, client IP from `X-Forwarded-For` only if `TRUSTED_PROXIES` is set.
* Headers: CSP (`default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, HSTS when secure, `Cache-Control: no-store` on authenticated pages.
* Logging: a `logging.Filter` redacts PEM/`PrivateKey =`/`password`/Fernet-looking strings; exception handlers never include config bodies.
* Setup: `/setup` page exists only while `users` is empty and is additionally guarded by a one-time setup token printed to the web container log (so a freshly exposed instance can't be claimed by a stranger); `make create-admin` CLI as the alternative.

## 8. Exit validation rules

* **WireGuard**: parse INI; allow `[Interface]`: PrivateKey, Address, DNS, MTU, ListenPort(ignored); `[Peer]`: PublicKey, PresharedKey, Endpoint, AllowedIPs, PersistentKeepalive. Reject `PreUp/PostUp/PreDown/PostDown/SaveConfig/Table` and **any unknown key** (allow-list, not deny-list). Require exactly one peer, keys valid base64/32 bytes, `AllowedIPs` containing a default route.
* **OpenVPN**: allow-list of directives (client, dev, proto, remote, port, nobind, persist-*, resolv-retry, cipher/data-ciphers, auth, tls-*, remote-cert-tls, verb, key-direction, comp-lzo/compress, `<ca> <cert> <key> <tls-auth> <tls-crypt> …` inline blocks, `auth-user-pass` (no file arg), …). Hard-reject (case-insensitive, including with leading `--`): `script-security`, `up`, `down`, `route-up`, `route-pre-down`, `ipchange`, `learn-address`, `client-connect`, `client-disconnect`, `tls-verify`, `auth-user-pass-verify`, `plugin`, `setenv`/`setenv-safe` w/ exec, `up-restart`, `management`, `config` (include), `cd`, `chroot`, `daemon`, `log`/`log-append`, `writepid`, `status`, `ca/cert/key/...` pointing at **file paths** (must be inline), `dev-node`, `ifconfig-noexec` tricks, `pkcs12`, `engine`, `tmp-dir`, `error-exec`. Anything unknown → rejected with the line number. Credentials stored separately (encrypted); the worker writes them to tmpfs 0600 and deletes after connect.
* **Proxy**: host (IP or hostname), port 1–65535, type socks5/http, optional user/pass.
* Common: size cap (64 KiB), UTF-8 only, no NUL bytes.
* Masked preview: `PrivateKey = ••••••••` + last-4 of public key / endpoint / address; passwords shown as `••••••`. Edit form never repopulates secrets; blank = keep existing.

## 9. UI & results

HTMX pages: login, 2FA, enrol, account (password, recovery codes, sessions), exits (cards w/ country flag-less text badge + warnings: "same as host IP", "proxy: connect scan only"), scan new, scan detail (live SSE progress per exit + matrix), history, compare, admin users, audit log.

Matrix: rows = (proto, port); columns = exits (jobs); cell = `open|filtered|closed|—(job failed/no data)`. A port absent from a job's output while nmap ran with `--open` is **`closed/not-open`**; filtered counts come from nmap's "extraports" summary, so per-port `filtered` only appears for ports nmap lists. To make filtered-vs-closed visible I use `--open` off for `--reason`? **Decision:** run with `-sS -T4 -Pn --reason` and `--open` per your spec; cell values for unlisted ports render as "not open"; the extraports line ("65,530 filtered") is shown per exit as a header summary. "Differs" = the set of states among *successful* jobs for that row has >1 distinct value; failed jobs excluded and shown as a column warning. Differences-only filter is an HTMX query param. Compare-two-scans: same matrix logic, columns = scan A / scan B (per-exit when matched by name). Export CSV/JSON include scan metadata, ack, exits, rows.

Target validation: `ipaddress.ip_address` on the exact stripped string; reject if it contains `/`, whitespace, comma, or is not a bare literal; reject private/loopback/link-local/multicast/unspecified/reserved/IPv4-mapped-private unless `ALLOW_PRIVATE=true`. Also always reject the worker's/web's own addresses? (optional; not planned.)

## 10. Compose / deployment

* `web`: `read_only`, non-root uid 10001, `cap_drop: ALL`, `no-new-privileges`, ports `127.0.0.1:8000:8000`, volume `data:/data`.
* `worker`: uid 0 inside container is **not** required if caps are granted via file/ambient; plan: run as root but with `cap_drop: ALL` + `cap_add: [NET_ADMIN, NET_RAW]`, custom seccomp, `no-new-privileges`, read-only rootfs, tmpfs `/work`, `devices: [/dev/net/tun]`, no docker socket, not privileged, no published ports, own network with no inbound. Volume `data:/data`.
* Blast radius doc: caps scoped to the worker's own netns; worker can't see other containers' traffic; secrets only decrypted in tmpfs for the job's lifetime; the worker is the only component with tunnel configs in plaintext (a worker compromise = exposure of exit configs — documented in the threat model).

## 11. Build order / milestones (each ends with tests passing)

1. Common package + web skeleton, DB/Alembic, auth, 2FA, sessions, rate-limit, audit, admin users, account page, security headers, CSRF.
2. Exits CRUD, Fernet encryption, validators, masking, visibility/authz.
3. Worker + WireGuard end-to-end (netns, fail-closed, nmap, parser, SSE, cancel/timeout/janitor), Test-exit button.
4. OpenVPN + proxy exits.
5. Multi-exit fan-out, matrix, diff, differences-only filter.
6. History, compare, CSV/JSON export; README, Caddy example, Makefile; `docker compose config` + full test run.

## 12. Testing scope

pytest: target validator; WG/OpenVPN sanitizers (script directives rejected, unknown directives rejected); nmap XML parser (fixtures); diff logic; TOTP (enrol, verify, replay rejected, recovery code single-use, lockout); authorization matrix (user A can't read/edit/use/scan with user B's exits or view B's scans; shared exits usable but not editable; non-admin can't create shared; admin endpoints 403); CSRF required; password policy. Worker netns/tunnel code is unit-tested with a mocked command runner (asserting the exact command sequence and fail-closed behaviour); real-tunnel testing is a manual smoke test on your host and cannot be done in this sandbox.

## 13. Questions for you

1. **D1** SQLite queue instead of Redis — OK?
2. **D5/B** custom seccomp + user-namespace netns (no SYS_ADMIN), falling back to asking you if your kernel won't allow it — OK?
3. SOCKS5 shim (nmap only does HTTP/SOCKS4) — OK?
4. Setup-token guard on the first-run `/setup` page — OK?
5. Default geo provider is a third-party HTTP API (sends the exit's IP to it). Prefer `none`/local GeoLite by default?
