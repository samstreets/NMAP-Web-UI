# Multi-Exit Port Scanner

A self-hosted web app that runs the same nmap TCP scan against **one target IP you own** from
several network "exits" at the same time: WireGuard tunnels, OpenVPN tunnels and SOCKS5/HTTP
proxies. The results appear side by side, so ports that are open from one country or network
and not another (geoblocking, per-ASN firewall rules, CDN edge differences) stand out.

> **Only scan infrastructure you own or are explicitly authorised to test.** Every scan needs
> an "I own this IP or have permission to scan it" acknowledgement, which is stored with the
> scan along with the user, time and client IP.

The design and its rationale are in [DESIGN.md](DESIGN.md).

---

## Contents

1. [Architecture](#architecture)
2. [Setup](#setup)
3. [Adding an exit](#adding-an-exit)
4. [Running a scan and reading the matrix](#running-a-scan-and-reading-the-matrix)
5. [IP lookup](#ip-lookup)
6. [Users, 2FA and administration](#users-2fa-and-administration)
7. [Limits and caveats](#limits-and-caveats)
8. [Threat model](#threat-model)
9. [Why the worker needs NET_ADMIN / NET_RAW / SETFCAP](#why-the-worker-needs-net_admin--net_raw--setfcap)
10. [Troubleshooting](#troubleshooting)
11. [Development and tests](#development-and-tests)

---

## Architecture

```
 browser ──HTTPS──> reverse proxy (Caddy) ──> web (127.0.0.1:8000)
                                               FastAPI + Jinja/HTMX, non-root, no capabilities
                                                    │  SQLite (WAL) on the "data" volume:
                                                    │  users, exits (encrypted), scans, job queue
                                                    ▼
                                               worker
                                               nmap, wireguard-tools, openvpn, iproute2
                                               one user+network namespace per (scan, exit) job
                                                    │
                        ┌───────────────────────────┼──────────────────────────┐
                    netns job 1                 netns job 2                 job 3
                    wgj1 (WireGuard)            tun (OpenVPN)               SOCKS5/HTTP proxy
                    nmap -sS …                  nmap -sS …                  connect scan via proxy
```

- **web** only serves the UI and writes rows to the database. It has no capabilities, runs as uid 10001 with a read-only root filesystem, and never touches the network on a user's behalf.
- **worker** polls the database for queued jobs. For each (scan, exit) pair it:
  1. creates a fresh user + network namespace;
  2. brings the tunnel up so that only its interface lives inside the namespace (no veth, no route to the host network);
  3. checks the public IP seen from inside the namespace;
  4. runs nmap, parses the XML and stores the results;
  5. tears everything down.
- The two containers share nothing but the database volume. The worker does **not** get the Docker socket and is **not** privileged.

## Setup

Requirements:

- A Linux host (amd64 or arm64) with Docker Engine and the Compose plugin.
- Kernel 5.6 or newer with the `wireguard` module, which ships with almost every distribution kernel.
- `/dev/net/tun`, for OpenVPN.
- Unprivileged user namespaces enabled (see [Troubleshooting](#troubleshooting)).

Run everything from a clone of the repository. Even with the prebuilt images, the stack needs
more than `docker-compose.yml`: the worker's seccomp profile (`seccomp/worker.json`) is loaded
from the host, next to the compose file, and the Makefile drives the commands below.

```bash
git clone https://github.com/samstreets/NMAP-Web-UI.git multi-exit-scanner && cd multi-exit-scanner
```

```bash
cp .env.example .env
```

```bash
make secrets        # prints APP_ENCRYPTION_KEY and SESSION_SECRET; paste them into .env
```

```bash
make up             # pulls the prebuilt images from GHCR and starts web + worker
```

```bash
make logs           # the first start prints a one-time setup code
```

On the first start, while no users exist, the web container prints a **one-time setup code**.
Open `http://127.0.0.1:8000/setup`, enter the code and create the first admin. You are then
made to enrol TOTP 2FA and shown 10 recovery codes. You can create the admin from the CLI
instead:

```bash
make create-admin USERNAME=alice
```

There are no default passwords. The setup page stops working as soon as any user exists.

### Prebuilt images (GitHub Actions)

[.github/workflows/docker.yml](.github/workflows/docker.yml) runs the tests, including the live
namespace tests under the worker's restrictions, and then builds both images.

- **Pull requests and other branches:** build only.
- **Pushes to the default branch and `v*` tags:** also publish to the GitHub Container Registry:
  - `ghcr.io/samstreets/multi-exit-scanner-web`
  - `ghcr.io/samstreets/multi-exit-scanner-worker`

  Tags are `latest` and `edge` (the default branch), `sha-<short>`, and the version for `v*` tags.

`docker-compose.yml` runs these images by default. `IMAGE_TAG` in `.env` chooses the tag: pin a
version or a `sha-…` tag for reproducible deploys. `make pull && make up` updates to the newest
images. GHCR packages start private: make them public in each package's settings, or
`docker login ghcr.io` first.

To build from your checkout instead, for example after changing code, use `make up-local`. It
adds [docker-compose.build.yml](docker-compose.build.yml) and tags the results `:local`, so they
never get mixed up with the pulled images.

### Plain HTTP on localhost

`COOKIE_SECURE=true` (the default) means browsers only send the session cookie over HTTPS.
For a quick local test without a TLS proxy, set `COOKIE_SECURE=false`. Do not run it like that
anywhere else.

### Reverse proxy

The UI is published on `127.0.0.1:8000` only. Put a TLS reverse proxy in front of it:
[docs/Caddyfile.example](docs/Caddyfile.example) is a complete Caddy config. Set
`TRUSTED_PROXIES` so the client IP in the audit log and the per-IP rate limiting come from
`X-Forwarded-For`, and leave SSE buffering off (`flush_interval -1`) so live progress works.
Even though the app has its own 2FA login, restricting the UI by source IP or keeping it behind
a VPN is recommended.

### Keys

| Variable | Purpose |
|---|---|
| `APP_ENCRYPTION_KEY` | Fernet key that encrypts exit configs, credentials and TOTP secrets. **Back it up**: losing it makes every stored exit and every 2FA enrolment unusable. To rotate, set `NEW_KEY,OLD_KEY`: new writes use the first key and old data still decrypts. |
| `SESSION_SECRET` | HMAC key for CSRF tokens and recovery-code hashes. Changing it invalidates outstanding recovery codes. |

Every other setting is documented in [.env.example](.env.example).

### Make targets

| Target | What it does |
|---|---|
| `make up` / `make down` | pull the GHCR images and start / stop the stack (`down` keeps the data volume) |
| `make up-local`, `make build` | build the images from this checkout (and start them) instead of pulling |
| `make pull` | pull newer images for `IMAGE_TAG`; then `make up` |
| `make logs`, `make ps` | follow logs, show status |
| `make create-admin USERNAME=…` | create an admin from the CLI (prompts for the password; 2FA is enrolled at first login) |
| `make test` | build the test image and run the full test suite with networking disabled |
| `make test-live` | namespace/nmap integration tests inside a container with exactly the worker's restrictions |
| `make config` | `docker compose config` sanity check |

## Adding an exit

Go to **Exits → New exit** and choose a type:

- **WireGuard:** paste a `.conf` file, for example one downloaded from your VPN provider or your own WireGuard server.
  - `[Interface]` must contain `PrivateKey` and `Address`; `DNS` and `MTU` are used if present. Each `[Peer]` needs `PublicKey`, `Endpoint` and `AllowedIPs`; `PresharedKey` and `PersistentKeepalive` are allowed.
  - **Rejected:** `PostUp`, `PreUp`, `PostDown`, `PreDown` (these run shell commands), `Table`, `SaveConfig`, `FwMark` and any unknown key.
  - Use `AllowedIPs = 0.0.0.0/0, ::/0` so the scan traffic goes through the tunnel. To scan an IPv6 target, the tunnel needs an IPv6 address and an IPv6 default route.
- **OpenVPN:** paste a `.ovpn`. Inline `<ca>`, `<cert>`, `<key>`, `<tls-auth>`, `<tls-crypt>` and `<tls-crypt-v2>` blocks are supported, as is an optional username and password for `auth-user-pass`.
  - The config is parsed against an **allow-list** and rebuilt.
  - **Rejected:** `script-security`, `up`/`down`, `plugin`, `client-connect` and every other hook.
  - **Dropped:** directives that only make sense on a desktop (`user`, `group`, `log`, `daemon`, …) and file references outside the inline blocks.
- **SOCKS5 / HTTP proxy:** `socks5://host:port` or `http://host:port`, with optional credentials. Marked **connect-only** everywhere (see [Limits](#limits-and-caveats)).

Fields: name, notes, type and visibility. **Private** exits are visible to their owner only.
**Shared** exits can be used by every user, and only admins can create or edit them.

Secrets (private keys, PSKs, passwords, proxy credentials) are encrypted at rest and **never
shown again**: the edit form shows only a masked preview. Leave the password field blank to
keep the stored one. Pasting a new config replaces the whole config and clears the last test
result.

### The built-in Direct exit

Creating the first admin also creates a shared exit called **Direct (this server)**. It scans
from the worker container's own internet connection, so the traffic comes from your server's
public IP, with no tunnel. It's useful as a baseline: a port that is open from Direct but not
through a VPN exit shows what the outside world sees from those locations.

- It is ticked by default on the New scan form. Untick it to scan only through tunnels.
- It supports everything a VPN exit does (SYN scan, `-sV`, UDP).
- It has no settings, so it can't be edited. An admin can delete it, and it stays deleted.
- Set `DIRECT_EXIT=false` in `.env` to remove it from the scan form. The worker also refuses Direct jobs then.

Direct is the **only** exit that skips the "exit IP must differ from the host IP" check. Every
WireGuard, OpenVPN and proxy exit still fails closed exactly as described below, so a broken
tunnel can never quietly fall back to your server's IP.

### Test exit

**Test exit** brings the exit up in a throwaway namespace and records:

- the exit's public IP;
- its country and ASN (via `GEO_PROVIDER`: `ipapi` queries the API *through the exit*, `geolite` uses local MaxMind databases mounted at `/geoip`, `none` disables lookups);
- a loud warning if that IP equals the host's own public IP. Such an exit could never be used for a scan anyway.

The country shows up in the scan form and the results matrix.

## Running a scan and reading the matrix

**New scan:**

- **Target:** a single IPv4 or IPv6 address. Hostnames, CIDRs and ranges are rejected. Private, loopback, link-local, multicast, reserved and documentation ranges are refused unless `ALLOW_PRIVATE=true`. The worker re-checks the target, so a tampered row in the database cannot get past this.
- **Exits:** pick any number, up to 20. They run in parallel, up to `MAX_PARALLEL_EXITS` at once; the rest queue.
- **Ports:** all 65535 TCP ports (`-p-`, the default), top 1000, or a custom list like `22,80,443,8000-8100`.
- **Timing:** `-T2` to `-T5`, default `-T4`.
- **Options:** `-sV` service/version detection (VPN exits only), the top 100 UDP ports (VPN exits only, off by default), and a per-exit timeout.
- **Two-stage** (on by default): see below.
- The **acknowledgement checkbox** is required.

**Two-stage scans.** VPN providers watch for port scans. A full `-p-` sweep through Proton,
for example, gets the tunnel cut after a few minutes and the WireGuard key blocked. With
**Two-stage** ticked:

1. **Stage 1:** the Direct exit runs with the ports you chose (all 65535 by default), together with any exit marked **Always scan all chosen ports**.
2. **Stage 2:** once stage 1 finishes, every other exit checks only the TCP ports stage 1 found open, plus any **extra ports** you typed. Use the extras for ports you expect to be filtered from this server but open elsewhere, such as an RDP port allow-listed for one country. That is usually a handful of probes per exit instead of 65535.

**Always scan all chosen ports** is a per-exit setting, on the exit's add/edit form. Tick it for
exits that won't punish a port scan, such as a WireGuard/OpenVPN tunnel to your own router at
another site. That exit then gets a full scan from its own IP. The ports it finds open are also
re-checked through the stage-2 exits, such as Proton. Leave it off for commercial VPNs.

The rules:

- Direct must be ticked. If every ticked exit is Direct or a full-scan exit, it's an ordinary scan.
- Stage-2 exits show `waiting` until every stage-1 exit finishes.
- If no stage-1 exit completes, the stage-2 jobs are cancelled: there is no port list to check. A stage-1 exit that "answers every port" is ignored when building the list.
- If Direct found nothing and no extras were given, they finish straight away with "nothing to check".
- Stage 2 is TCP only.
- In the matrix, a stage-2 column's header shows the port list it checked. Ports outside that list show `not checked` and are not counted as differences.
- The trade-off: a port that is filtered from this server but open from a VPN is found only if it is in the extra ports.

The VPN command is `nmap -n -Pn -sS -T4 --open --reason -oX - -p- <target>`, run inside the job's namespace.

The scan page streams progress live over Server-Sent Events: a per-exit status, a progress bar
and a log (tunnel up, exit IP verified, nmap progress, results). You can **cancel** a running
scan. Cancelled and failed jobs are torn down exactly like successful ones.

**The results matrix**

- **Rows:** every port reported open by at least one exit. **Columns:** one per exit, with its type, country, the verified exit IP and the job status.
- **Cells:**
  - `open`: the exit saw the port open.
  - `not open`: closed or filtered; the scan runs with `--open`, so only open ports are listed.
  - `no data`: that exit's job failed or was cancelled.
  - `not checked`: two-stage scans only; the port was not on that exit's stage-2 list.
- **Highlighted rows** differ between the exits that completed. Failed exits are left out of the comparison, so one broken VPN cannot make every port look different.
- **Differences only** hides the rows that agree.
- The **Service** column shows nmap's service name plus product and version (with `-sV`). If exits disagree, every distinct value is shown.

**History** lists your scans; admins see everyone's. **Compare** shows any two scans you can see side by side,
for example the same target before and after a firewall change.
**Export** downloads a scan as CSV (spreadsheet-safe: cells starting with `=+-@` are
neutralised) or JSON. The JSON includes per-exit metadata, warnings and errors.

## IP lookup

**IP lookup** (in the top bar) takes any IPv4 or IPv6 address and shows:

- **Location:** country, region, city, postcode, continent, coordinates (with an OpenStreetMap link) and time zone;
- **Network & provider:** ISP, organisation, ASN and AS name, the provider's domain and, where the service reports them, proxy / hosting / mobile flags;
- **Registration (RDAP, the structured successor of whois):** network name and handle, the allocated block and range, allocation type, registry (ARIN, RIPE NCC, APNIC, LACNIC, AFRINIC), registration dates, the registrant and the **abuse contact**;
- **Address:** IP version, whether it is publicly routable, reverse DNS (PTR) and whether that name resolves back to the address (forward-confirmed), plus any IPv4 address embedded in an IPv6 one.

Private, reserved, documentation and other special-purpose addresses are answered locally ("private network
(RFC 1918)" and so on) and nothing is sent anywhere. The scan page, the exit test result and the lookup page link
to each other ("Look up IP", "Scan this IP").

As with everything else that touches the network, the **worker** does the lookup, from the server's own
connection (not through an exit); the web container only queues it and shows the result. Settings:

| Variable | Default | Meaning |
|---|---|---|
| `LOOKUP_API_URL` | `https://ipwho.is/{ip}` | Geolocation / provider API. The answer formats of ipwho.is, ip-api.com, ipapi.co and ipinfo.io are understood, e.g. `http://ip-api.com/json/{ip}?fields=66846719` adds proxy/hosting/mobile flags (HTTP only on its free tier). Empty disables it. |
| `LOOKUP_RDAP_URL` | `https://rdap.org/ip/{ip}` | RDAP lookup; rdap.org redirects to the right regional registry. Empty disables it. |
| `LOOKUP_REVERSE_DNS` | `true` | Reverse DNS with the worker's resolver. |
| `LOOKUP_TIMEOUT_S` | `10` | Per-request timeout. |
| `LOOKUP_CACHE_S` | `3600` | A finished lookup of the same IP is reused for this long ("Look up again" forces a fresh one). `0` disables the cache. |
| `LOOKUP_RATE_PER_MIN` | `10` | Lookups per user per minute that reach the external services (cached answers don't count). |

Lookups are kept per user (admins can open anyone's), listed under "Your recent lookups", and recorded in the audit
log as `ip.lookup`. The free geolocation services have rate limits; if one source fails, the others are still shown
with a "partial result" note.

## Users, 2FA and administration

- **Roles:** `admin` and `user`. Users manage their own private exits and scans. Admins also manage users, shared exits, all scans and the audit log. Authorisation is enforced server-side on every route; the tests walk every route as each role.
- **Passwords:** Argon2id hashes, a minimum length (`PASSWORD_MIN_LENGTH`, 12 by default) and a check against a common-password list.
- **TOTP 2FA** is mandatory. New users must enrol before they can do anything else, using a QR code or the secret shown for manual entry.
  - The TOTP secret is encrypted at rest.
  - Codes are single use: the last accepted time step is stored, and a replay is rejected even within the same 30 seconds.
  - 10 recovery codes are shown once, stored as HMAC hashes, and each works once. They can be regenerated from **Account**.
- **Login** goes password, then TOTP, then a session. A password alone gives a 5-minute "pending 2FA" state, not a session. Failed attempts are counted per account and per client IP, with exponential backoff up to `LOCKOUT_CAP_SECONDS`.
- **Passkeys** log you in in one step, with no username, password or TOTP code. Add one under **Account → Passkeys** (your current password is asked again), then click **Log in with a passkey** on the login page, or pick the passkey from the username field's autofill.
  - A passkey login always needs user verification (fingerprint, face or device PIN) on top of holding the key, so it counts as a full two-factor login.
  - Only the public key is stored. Challenges are single use, expire after 5 minutes and are bound to the browser that asked for them.
  - Passkeys are tied to the site's hostname (the WebAuthn RP ID), which is taken from the `Host` header. If the proxy rewrites `Host`, set `WEBAUTHN_ORIGIN` (for example `https://scan.example.com`). Moving the app to a new hostname makes existing passkeys stop working there; add new ones.
  - Browsers only allow passkeys over HTTPS, or on plain `http://localhost`.
  - **Behind Cloudflare (tunnel or proxy):** turn off **Rocket Loader**, and any other Cloudflare feature that injects scripts, for this hostname. The app's Content-Security-Policy blocks injected scripts, which stops the page's JavaScript and with it passkeys. If cloudflared rewrites `Host` (an `httpHostHeader` setting), also set `WEBAUTHN_ORIGIN=https://<your public hostname>`.
  - The password and TOTP login keeps working, so a lost device does not lock you out. An admin's **Reset 2FA** also removes the user's passkeys.
- **Sessions:**
  - Stored server-side (only a SHA-256 of the token is in the database), with idle and absolute timeouts.
  - Cookies are `HttpOnly`, `SameSite=Lax`, `Secure` and use the `__Host-` prefix.
  - **Account** lists your active sessions and has **Log out everywhere**.
- **CSRF:** every state-changing request needs a per-session token and a same-origin `Origin`/`Referer` header.
- **Admin pages:** create, disable and delete users, reset a password (which forces a change at next login), reset 2FA (forces re-enrolment and removes passkeys), and view the **audit log**. The audit log records logins, failures, lockouts, 2FA changes, exit and user changes, and scan start, cancel and delete. An admin cannot remove or demote the last active admin.

## Limits and caveats

- **UDP is off by default.** If enabled, only the top 100 UDP ports are scanned, and only through VPN exits. UDP through a VPN is slow, and "open|filtered" is the usual and mostly meaningless answer.
- **Proxy exits are connect-only.** nmap's `--proxies` option does not apply to port scanning (raw SYN packets cannot go through a SOCKS/HTTP proxy), so proxy exits use a built-in scanner instead.
  - That scanner asks the proxy to `CONNECT` to each port: success means open; refused or unreachable means closed or filtered, depending on the reply.
  - No SYN scan, no `-sV` and no UDP.
  - Many HTTP proxies only allow CONNECT to port 443, and most commercial proxies rate-limit heavily, so a full 65535-port scan through a proxy can be slow or incomplete. Use top 1000 or a custom list for proxy exits.
- **VPN providers interfere.** Many VPNs block or throttle port scans, drop SYNs to unusual ports, or block whole port ranges outbound (25 is very common). A difference between exits can therefore be the VPN's doing, not the target's.
- **Some VPNs answer for every port.** Proton's "VPN Accelerator" and similar TCP proxies complete every TCP handshake on the VPN server itself, so a SYN scan through them shows (nearly) every port open. The app detects this (at least 20 ports and 90% of those scanned open). It marks that exit's column "unreliable", hides its ports and leaves it out of the comparison. For Proton, download the WireGuard config again with **VPN Accelerator** switched off.
- **"Filtered everywhere" may mean the VPN is blocking.** If a port you know is open shows `not open` from every VPN exit, test it from a different provider or a proxy exit before blaming the target.
- **One target per scan**, by design. No hostnames (DNS answers would differ per exit and muddy the comparison), no ranges.
- **Speed and VPN connection limits.** Every probe through a VPN creates a connection-tracking entry on the VPN server. For a filtered port it lingers for about 2 minutes. Past the provider's per-client limit, the server drops *all* new traffic from you, and the tunnel looks dead. VPN exits therefore run nmap with `--max-rate 100 --max-retries 2` (`TUNNEL_NMAP_MAX_RATE`, `TUNNEL_NMAP_MAX_RETRIES`). That keeps about 12k entries in flight: a full `-p-` takes about 11 minutes per exit, and top 1000 about 10 seconds. If tunnels still die mid-scan, lower the rate. Repeated large scans can also get a key blocked; you'll see the handshake fail, and need a fresh config. Two-stage scans (the default) avoid this by sending only a few probes through each VPN. Direct scans aren't tuned. The default per-exit timeout is 60 minutes (`SCAN_TIMEOUT_S`, capped by `SCAN_TIMEOUT_MAX_S`).
- **Tunnels that die mid-scan.** VPN providers often cut off a session that sends tens of thousands of connection attempts. Through a dead tunnel nmap would "finish" with every port filtered, so during VPN scans the worker checks every 45 seconds that the tunnel still carries traffic (`TUNNEL_WATCHDOG_S`). After 3 failures in a row it stops nmap and fails the job, saying when the tunnel died. A tunnel that fails the IP check right after the scan also fails the job instead of reporting "done". Either way, ports found open before then are kept as partial results. If it keeps happening, lower `TUNNEL_NMAP_MAX_RATE` or scan fewer ports through that exit.
- **Partial results.** If a scan times out or is cancelled, the open ports found so far are kept. In the matrix that column says "stopped early", other ports show "unknown" rather than "not open", and the column is left out of the comparison. Progress, with nmap's ETA, appears in the job log every 10%.
- **Exit IP check.** The exit's public IP is checked through an external service (`IP_ECHO_URL`, ipify by default). That service sees each exit IP and, once per cache period, the host's IP. If the host cannot reach it, set `HOST_PUBLIC_IP`.
- **Single worker container.** The SQLite queue supports one worker container; concurrency comes from `MAX_PARALLEL_EXITS` inside it.

## Threat model

**What we protect**

| Asset | Protection |
|---|---|
| Exit credentials (WireGuard keys, OpenVPN certs/keys/passwords, proxy passwords) | Fernet-encrypted at rest (`APP_ENCRYPTION_KEY`, which lives in `.env`, not in the database); never sent back to the browser; redacted from logs; written to the worker's tmpfs only as 0600 files that are deleted once the tunnel is up |
| The host's real IP (scans must never come from it) | **Fail-closed design** (below) |
| Accounts | Argon2id, mandatory TOTP with replay protection, rate limiting and lockout, server-side sessions, CSRF tokens + Origin checks, security headers (strict CSP, no inline scripts, `frame-ancestors 'none'`, HSTS) |
| Accountability | Permission acknowledgement stored per scan; audit log of security-relevant actions |
| The host | Worker blast radius limited (see the next section); web container has no privileges |

**Fail-closed scanning.** Apart from the built-in Direct exit, which is meant to use the host's IP, a scan job may only run nmap if every one of these holds:

1. The job has its own network namespace whose only non-loopback interface is the tunnel. There is no veth pair, bridge or route to the host network, so if the tunnel dies, packets have nowhere to go.
2. The host's public IP is known, either detected via `IP_ECHO_URL` or set in `HOST_PUBLIC_IP`. If it cannot be determined, the job fails.
3. The public IP seen from **inside** the namespace was fetched successfully and differs from every host IP.
4. For proxy exits, the exit IP is fetched *through the proxy* and must also differ. The scanner then only ever sends CONNECT requests to the proxy and never opens a socket to the target itself.

After nmap finishes, the exit IP is checked again, and a change is shown as a warning. On
success, failure, timeout, cancel or worker restart, the namespace, its processes and the tunnel
interface are destroyed. On startup the worker's janitor removes anything left over and marks
jobs that were interrupted as failed.

**Input handling**

- Exit configs go through allow-list parsers, never deny-lists. They are rebuilt from parsed values, not passed through, and re-checked by the worker before use, in case someone writes to the database directly.
- Targets are validated as bare IP addresses on both sides.
- Every command is an argv list and nothing goes through a shell.
- nmap XML is parsed with `defusedxml`.

**Out of scope and assumptions**

- Anyone with root on the host, or access to `.env`, can read everything.
- The VPN or proxy provider sees your scan traffic.
- Admins are trusted. They can see all scans and manage shared exits, but they cannot read any exit's secrets.
- A malicious VPN *server* could send hostile traffic into the job's namespace. Because the namespace contains only the tunnel and nmap, the worst it can do is falsify that job's results.
- This tool can't tell whether you actually own the target. That's what the acknowledgement and audit trail are for.

## Why the worker needs NET_ADMIN / NET_RAW / SETFCAP

The worker runs with `cap_drop: ALL` and adds back exactly three capabilities:

| Capability | Why |
|---|---|
| `NET_ADMIN` | Create WireGuard interfaces and configure them (`ip link add … type wireguard`, `wg setconf`), let OpenVPN open `/dev/net/tun`, move the tunnel interface into the job namespace, and set its addresses and routes. |
| `NET_RAW` | nmap's SYN scan (`-sS`) sends raw packets. |
| `SETFCAP` | Since Linux 5.12, writing a uid map that maps uid 0 into a new user namespace requires `CAP_SETFCAP` in the parent. Each job gets `unshare --user --map-root-user --net`, which is root *only inside its own user namespace*. |

**What limits the blast radius**

- **Not privileged, and no Docker socket.** The worker cannot start containers or reach the Docker API.
- **No `SYS_ADMIN`.** The worker cannot mount filesystems, and the user namespaces it creates give no capabilities over anything outside that namespace.
- **Custom seccomp profile** ([seccomp/worker.json](seccomp/worker.json)): Docker's default profile, plus `unshare` and `setns` only for the `CLONE_NEWUSER` and `CLONE_NEWNET` flags. Mount, PID, IPC and other namespace types are still blocked. The profile is generated from Docker's default by [seccomp/make_worker_profile.py](seccomp/make_worker_profile.py).
- `no-new-privileges`, a read-only root filesystem, a size-limited tmpfs for `/work`, and a non-default uid/gid layout. It shares the database volume with web through group 10001.
- **Network capabilities stay in the worker's own network namespace.** `NET_ADMIN` there cannot touch the host's interfaces, routes or firewall. The worker is on its own `egress` Docker network, separate from the web container's network.
- **Each scan's packets leave only through that job's tunnel**, inside a namespace that has no other interface.

So the realistic worst case if the worker were fully compromised: it could make outbound
connections from the host's IP (as any container with network access can), sniff or spoof
traffic on its own Docker network, and read the database. Those secrets stay encrypted, but
the worker holds the key, because it must decrypt exit configs. It could not take over the
host.

## Troubleshooting

### Exits, scans or recovery codes disappeared after upgrading to the passkey release

The first release with passkeys had a database migration (0004) that, on SQLite, deleted every
user's exits, scans, IP lookups and recovery codes. User accounts survived. Later releases fix the
migration, and SQLite usually leaves deleted rows in the file until the space is reused, so most
exits can be recovered. **Stop the app first**: every write can overwrite deleted data.

1. Stop writes and take a byte-for-byte copy inside the data volume, plus an off-volume backup:

   ```bash
   docker compose stop web worker
   docker compose run --rm --no-deps --entrypoint sh web -c 'mkdir -p /data/rescue && cp -p /data/app.db* /data/rescue/'
   docker compose run --rm --no-deps -T --entrypoint tar web -C /data -cf - . > data-backup.tar
   ```

2. Pull a fixed release, then do a dry run. It lists what it found; `Config ok` means the encrypted config decrypted and its integrity check passed:

   ```bash
   docker compose pull
   docker compose run --rm --no-deps web python -m app.cli recover-exits --snapshot /data/rescue/app.db
   ```

3. Restore. `--include-unverified` also brings back exits whose config was overwritten (name,
   type and notes only); edit those and paste the config again:

   ```bash
   docker compose run --rm --no-deps web python -m app.cli recover-exits --snapshot /data/rescue/app.db --apply --include-unverified
   docker compose up -d
   ```

4. Regenerate your recovery codes under **Account**, check the exits, then delete the copy
   (`docker compose run --rm --no-deps --entrypoint rm web -rf /data/rescue`) and keep `data-backup.tar` somewhere safe.

**`unshare: … Operation not permitted` or `write failed /proc/self/uid_map`**

- The custom seccomp profile is not applied: check `security_opt` in `docker-compose.yml`.
- `SETFCAP` is missing.
- Unprivileged user namespaces are disabled on the host:
  - Debian/Ubuntu: `sysctl kernel.unprivileged_userns_clone` must be `1`.
  - Some hardened kernels use `user.max_user_namespaces`, which must be greater than 0.
  - **Ubuntu 23.10+ / 24.04:** AppArmor restricts unprivileged user namespaces. Either set `sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, or give the worker an AppArmor profile that allows `userns`. Docker's default container profile usually suffices; check `dmesg` for `apparmor="DENIED" … userns_create`.

**`Error: Unknown device type` / `RTNETLINK answers: Operation not supported` when adding a WireGuard interface**

The host kernel lacks the `wireguard` module. Run `modprobe wireguard` on the host. Containers cannot load kernel modules.

**OpenVPN: `Cannot open TUN/TAP dev /dev/net/tun`**

The device is not passed through. Check `devices:` in `docker-compose.yml` and that `/dev/net/tun` exists on the host (`modprobe tun`).

**"could not determine the host's own public IP; refusing to scan"**

This is working as intended. The host cannot reach `IP_ECHO_URL`, so the worker refuses to run any job. Allow that egress, point `IP_ECHO_URL` at a service you can reach, or set `HOST_PUBLIC_IP`.

**"exit IP is the same as the host IP"**

The tunnel came up but traffic is not routed through it, or the exit really is the host's own network, for example a WireGuard server on the same machine. Check `AllowedIPs`, and use **Test exit**.

**Login fails with "Cross-origin request blocked"**

The reverse proxy rewrites `Host`, or serves the app on another origin. Pass `Host` through unchanged, or add the public origin to `ALLOWED_ORIGINS`. If passkeys fail with "could not be verified" for the same reason, set `WEBAUTHN_ORIGIN` to the public origin.

**`opening seccomp profile (./seccomp/worker.json) failed: no such file or directory`**

Only `docker-compose.yml` was copied to the server. Run the stack from a full clone of the
repository, or at least put `seccomp/worker.json` next to the compose file.

**`The requested image's platform (linux/amd64) does not match the detected host platform`**

The images were built before arm64 support was added. Run `make pull && make up` to fetch the
multi-arch images.

**Live progress never updates behind a proxy**

Disable response buffering for SSE (`flush_interval -1` in Caddy, `proxy_buffering off` in nginx).

## Development and tests

```bash
make test           # full suite in a container, no network
```

```bash
make test-live      # real namespaces + nmap, under the worker's exact restrictions
```

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements/web.txt -r requirements/worker.txt -r requirements/test.txt
```

```bash
.venv/bin/python -m pytest
```

The suite covers:

- **Target validation:** private, reserved, mapped and tunnelled addresses; garbage input.
- **Config sanitiser:** every forbidden directive, inline blocks, round trips.
- **nmap XML parsing:** including malformed input and XXE attempts.
- **Diff and matrix logic.**
- **TOTP:** window, replay, recovery codes are single use.
- **Authorisation boundaries:** every route as anonymous, user, other user and admin; CSRF on every state-changing route.
- **The worker:** fail-closed paths, timeout, cancellation, tampered configs, proxy scanning against a fake SOCKS5 server, cleanup.
- **Live namespaces:** under `MES_LIVE_TESTS=1`, a veth stand-in tunnel plus real nmap inside the restricted container.

Project layout:

```
common/scanner_common/   shared: settings, models, crypto, validators, config sanitisers, nmap XML, diff
web/app/                 FastAPI app: auth, account, admin, exits, scans, templates, static
web/alembic/             database migrations (run automatically on web start)
worker/scanworker/       job loop, namespaces, tunnels, nmap runner, proxy scanner, janitor
seccomp/                 worker seccomp profile + generator
tests/                   unit, API and integration tests
docs/                    reverse proxy example
```

Dependencies are pinned with hashes (`requirements/*.txt`, generated by `pip-compile
--generate-hashes` from `requirements/*.in`). Base images are pinned to specific tags.
