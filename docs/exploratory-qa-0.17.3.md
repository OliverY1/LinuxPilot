# LinuxPilot Exploratory QA & Usability Report (`0.17.3`)

**Date:** 2026-12-18  
**Target Version:** LinuxPilot `0.17.3` (isolated live instances on `127.0.0.1:18081`–`18084` backed by `linuxpilot-helper`, real PAM Linux accounts `lp-qa-admin` in `sudo` and `lp-qa-user` non-`sudo`, headless Brave/Chromium via Playwright, CLI, and HTTP/WebSocket API)

---

## 1. Real-User Experience Summary

Overall, LinuxPilot `0.17.3` behaves as a fast, cohesive, security-conscious server administration suite:

- **What worked particularly well in real-user hands:**
  - **Authentication, elevation, and 2FA:** PAM sign-in returns consistent anti-enumeration messages (`"Wrong user name or password"`), `sudo` vs. non-`sudo` elevation boundaries hold against both UI flows and crafted API requests with valid CSRF tokens, and the RFC 6238 TOTP workflow (SVG QR code, replay protection, single-use `XXXX-XXXX` recovery codes, clean disable) works smoothly end-to-end.
  - **File Manager & Revisions:** Keyboard navigation (`Alt+1/2/3`, `/`, `Ctrl+H`, `Ctrl+S`, `?`), drag-and-drop move/upload, binary overwrite protection (`readOnly` lock + disabled Save), SHA-256 external conflict detection, symlink traversal blocking, and `managed`-scope `History` / `Folder revisions` (including restoring deleted files) feel responsive and power-user-ready.
  - **Live telemetry, logs, jobs, and terminal:** WebSockets (`/ws/metrics`, `/ws/logs`, `/ws/jobs`, `/ws/terminal`) stream cleanly without React/Recharts console warnings; journal cursor pagination returned zero duplicates across 600 entries; `@xterm/xterm` drops privileges to the signed-in non-root account (`uid=1001`) and enforces the 4-session cap; `linuxpilot backup` / `restore` verifies checksums and clears stale sessions.
  - **Safe degradation & guardrails:** Missing host tools (`openssh-server`, `smartmontools`, `unattended-upgrades`) and opt-in protections (`docker_management = false`, protected `/` and `/boot/efi` mounts, protected `sudo` package removal) surface clear unavailable or guarded states.
- **Where real-user friction appeared:**
  - **SPA routing & browser console cleanliness:** Direct URL visits or browser refreshes on sub-routes return `HTTP 404` alongside `index.html`, and every page load logs a missing `/favicon.ico` `404`.
  - **Primary user (`UID 1000`) process signaling:** On Debian/Ubuntu/Linux Mint hosts where the primary user is `UID 1000`, terminating their process via `/processes` fails with `403 helper_denied` after completing the confirmation modal.
  - **Client-side validation & wide-table clipping:** Network (`Add IP`, `Add route`) and Firewall (`Add rule`) let invalid inputs reach the confirmation modal; File Manager (`List` / `Columns`) and wide tables (`APT repositories`, `Scheduled Tasks`) clip columns or action buttons at `1440×900`; `/packages` local search misses installed packages past row 500; and `/logs` presents two differently scoped search boxes stacked together.

---

## 2. Verified Failures & Bugs

### High Severity

#### BUG-1: Process signaling refuses `UID 1000` processes even when elevated as server administrator
- **Area:** Processes (`/processes` → `POST /api/v1/operations`, verified on both `linuxpilot-helper` `0.15.0` debug build and installed `0.17.3` `/usr/libexec/linuxpilot/linuxpilot-helper`)
- **Steps & Inputs:**
  1. Spawn a user process owned by `uid=1000` (`UID_MIN=1000` in `/etc/login.defs`): `sleep 300 >/dev/null 2>&1 &` (PIDs `152866`, `154863`, `172472`).
  2. Sign in as `lp-qa-admin` (`uid=1001`, `sudo`) with **Administrative access** enabled.
  3. On `/processes`, search the `sleep` PID, click **Terminate**, type the PID to confirm, and click **Confirm change** (or call `POST /api/v1/operations` with `{"operation":{"operation":"signal","pid":172472,"start_time":1556804,"signal":"terminate"},"confirmed":true}`).
- **Expected:** `SIGTERM` is sent to the regular user (`uid=1000`) process, or protected processes explain the restriction before confirmation.
- **Observed:** `POST /api/v1/operations` returns **HTTP 403** `{"error":{"code":"helper_denied","message":"Only regular user processes can receive signals"}}`, and the process stays alive. By contrast, signaling `lp-qa-admin` (`uid=1001`, `sudo`) and `lp-qa-user` (`uid=1002`, non-`sudo`) both succeeded with **HTTP 200** `{"result":{"code":"completed","ok":true}}` — confirming an off-by-one UID threshold (`uid <= 1000` instead of `uid < 1000`) that breaks signaling for the default first user (`UID 1000`).

### Medium Severity

#### BUG-2: Valid SPA sub-routes return `HTTP/1.1 404 Not Found` on direct navigation or browser refresh
- **Area:** HTTP SPA fallback routing
- **Steps & Inputs:** Request `curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:18081/settings` (tested across `/settings`, `/security`, `/monitoring`, `/processes`, `/services`, `/logs`, `/users`, `/groups`, `/files`, `/permissions`, `/terminal`, `/network`, `/firewall`, `/storage`, `/packages`, `/ssh`, `/docker`, `/scheduler`), or run `page.reload()` in Brave on any sub-route.
- **Expected:** Known frontend routes return `HTTP 200 OK` serving `index.html`; unknown routes (`/nonexistent-route`) return `HTTP 404`.
- **Observed:** `/` returns `200`, `/nonexistent-route` returns `404`, and **every valid SPA sub-route returns `HTTP/1.1 404 Not Found`** while serving `index.html` in the body, causing browser console `404` errors on every direct visit or reload.

#### BUG-3: `linuxpilot --print-openapi` panics with `Broken pipe` when piped
- **Area:** CLI (`linuxpilot --print-openapi`)
- **Steps & Inputs:** Run `linuxpilot --print-openapi | head -n 30`.
- **Expected:** Clean exit (`0`) or quiet `EPIPE` handling when stdout closes early.
- **Observed:** Exits `101` with panic: `failed printing to stdout: Broken pipe (os error 32)`. Unpiped redirection exits `0` (`93,227` bytes).

#### BUG-4: Packages `"Search installed packages…"` silently misses installed packages beyond the first 500 alphabetically (e.g., `sudo`)
- **Area:** Packages (`/packages` — Installed packages table vs `"Search the package database"`)
- **Steps & Inputs:** On a host with `2,888` installed packages (`/api/v1/packages` initial fetch `limit: 500`, ending alphabetically at `laptop-detect`), type `sudo` into `"Search installed packages…"`. Note `/api/v1/packages?search=sudo` also ignores `search` and returns the unfiltered 500-item slice.
- **Expected:** Finds `sudo` in installed packages or clearly indicates the filter only covers the loaded 500-row slice.
- **Observed:** Displays `0` rows (`curl` and `7zip` return `1` row); users must use `"Search the package database"` + `"Search"` (`GET /api/v1/packages?q=sudo`) to find `sudo`.

#### BUG-5: Network `"Add IP"` client validation accepts loopback (`127.0.0.1/8`) and link-local (`fe80::1/64`) CIDRs
- **Area:** Network (`/network` → interface → `Add IP` modal)
- **Steps & Inputs:** Open `Add IP` on `enp2s0` (modal states `"Loopback and fe80:: link-local ranges are refused."`), enter `127.0.0.1/8` or `fe80::1/64`, and click `Review change`.
- **Expected:** Inline validation rejects loopback and `fe80::` link-local CIDRs (consistent with `"Author persistent profile"`).
- **Observed:** Advances to `"Apply with rollback"` (`"Assign 127.0.0.1/8 to interface enp2s0 via iproute2"`). (Not applied.)

#### BUG-6: Network `"Add static route"` client validation accepts malformed CIDRs and invalid gateway IPs
- **Area:** Network (`/network` → `Add route` modal)
- **Steps & Inputs:** Enter destination `"not-a-cidr"` or `"10.20.0.0/16"` with gateway `"999.999.1.1"`, then click `Review change`.
- **Expected:** Inline validation rejects invalid CIDRs and gateway IPs.
- **Observed:** Empty destination and negative metric (`-5`) are caught inline, but invalid CIDRs and gateway IPs advance to `"Apply with rollback"`. (Not applied.)

#### BUG-7: Firewall `"Add rule"` lacks client-side port, inverted-range, and CIDR validation
- **Area:** Firewall (`/firewall` → `Add rule` form)
- **Steps & Inputs:** Enter `Port or range` = `"99999"`, `"0"`, `"abc"`, or `"8100:8000"`, or `Source IP or CIDR` = `"bad-cidr"` / `"10.0.0.1/99"`, then click `Add rule…`.
- **Expected:** Inline validation rejects invalid ports (`1–65535`), inverted ranges, and invalid CIDRs before confirmation.
- **Observed:** Only empty port is rejected inline (`"Enter a port..."`); all invalid values open `"Apply with rollback"`. (Not applied.)

#### BUG-8: File Manager List view and Miller Columns view clip content at `1440×900`
- **Area:** File Manager (`/files` — `List` and `Columns` views)
- **Steps & Inputs:** Open `/files` at `1440×900` with `Places` and `Preview` open in `List` view; switch to `Columns` view (`Alt+1`), open `t2`, and select `alpha`.
- **Expected:** Columns and parent Miller column names remain readable or indicate scroll cleanly.
- **Observed:** `List` view overflows horizontally (`.fm-list-body` `clientWidth: 652` vs `scrollWidth: 744`), pushing the `Owner` column off-screen; `Columns` view shifts parent column names left (`t1` at `x: 420` behind `~449`), leaving only `>` chevrons visible.

#### BUG-9: File Manager `Ctrl+V` paste silently fails after double-clicking into a subfolder
- **Area:** File Manager (`/files` — keyboard clipboard)
- **Steps & Inputs:** Right-click `notes.txt` → `Copy`, double-click a subfolder to enter it, and immediately press `Ctrl+V`.
- **Expected:** `notes.txt` pastes into the opened folder (or a visible toolbar `Paste` button exists).
- **Observed:** Nothing happens (`Paste` toolbar button count is `0`) because double-clicking leaves keyboard focus outside `.fm-list-body`; clicking inside the list first restores `Ctrl+V`, or using right-click → `Paste` works.

#### BUG-10: File Manager `Home` scope is blocked for non-`sudo` users and `Limited access` admins
- **Area:** File Manager (`/files`, `/api/v1/files?scope=home`)
- **Steps & Inputs:** Sign in as `lp-qa-user` (non-`sudo`) or `lp-qa-admin` in `Limited access` and open `/files` or `GET /api/v1/files?scope=home`.
- **Expected:** Either authenticated Linux users can browse their own home directory, or non-`sudo` users see a clear explanation that File Manager requires admin rights.
- **Observed:** Returns `403 administrative_access_required`, hides `Places`, and displays `"Turn on administrative access to do this"` + `"Try again"` even though `lp-qa-user` cannot elevate.

### Low Severity

#### BUG-11: Missing `/favicon.ico` returns HTTP `404` HTML on every page load
- **Steps & Inputs:** `curl -i http://127.0.0.1:18081/favicon.ico` or load any route in Brave.
- **Expected:** `200 OK` icon asset or embedded `<link rel="icon">` in `index.html`.
- **Observed:** `GET /favicon.ico` returns `404 Not Found` (`content-type: text/html`), logging a console `404` error on page loads.

#### BUG-12: Mobile (`375×812`) right-edge clipping of `Syslog (/dev/log): off` badge on `/security`
- **Steps & Inputs:** Open `/security` at `375×812` and inspect `Audit chain integrity & external sink`.
- **Expected:** Status badges wrap cleanly inside the card.
- **Observed:** `Syslog (/dev/log): off` badge clips at the right edge (`Syslog (/dev/lo`).

#### BUG-13: `cdrom:[...]` APT source line with spaces is misparsed in `/api/v1/packages/sources`
- **Steps & Inputs:** View `/packages` → `APT repositories` (or `GET /api/v1/packages/sources`) on a host with `cdrom:[Linux Mint 22.2 _Zara_ - Release amd64 20250828]/ noble contrib main` in `/etc/apt/sources.list`.
- **Expected:** Bracketed `cdrom:[...]` URI stays a single URI token.
- **Observed:** Splits on whitespace inside `[...]`, producing `"uris": ["cdrom:[Linux"]`, `"suites": ["Mint"]`, and extra tokens inside `"components"`.

---

## 3. General Usability Observations (Non-Failure UX & Polish)

1. **Per-session inventory & revocation (`/settings`):** `GET /api/v1/sessions` returns session timestamps without IDs and has no `DELETE /api/v1/sessions/{id}`; `/settings` only shows a session count and `"Sign out everywhere"` (which ends the caller's own session too).
2. **2FA login alert styling & `429` rate limits:** The initial `"Enter the 6-digit authenticator code or a recovery code"` prompt renders inside a red error alert before a bad code is entered; login rate-limits at 5 attempts (`429`) without a `Retry-After` header, and the initial `401 totp_required` counts toward those 5 attempts.
3. **CLI `--help` ergonomics & minor auth wording:** `linuxpilot --help` exits `1` (`Error: Usage: ...`) and omits `backup` / `restore`; `linuxpilot backup --help` / `restore --help` exit `1`; `linuxpilot-helper --help` treats `--help` as a policy file path (`No such file or directory`, exit `1`). `403 invalid_origin` omits security headers (`x-content-type-options`, `cache-control`). Elevation and 2FA-disable wrong-password modals show `"Wrong user name or password"` instead of `"Wrong password"`.
4. **Logs (`/logs`) search box redundancy:** `"Search the loaded messages…"` (message text only) sits directly above `"Search log entries…"` (table-wide search including unit name), producing different match counts with unclear scoping.
5. **Wide-table clipping at `1440×900` (`/packages`, `/scheduler`):** `APT repositories` (`scrollWidth: 1359` vs `clientWidth: 1128`) clips `State` and `Enable…`/`Disable…` buttons off the right edge; `Held packages` truncates its placeholder; `/scheduler` clips the `Delete` trash button off the right edge of `Actions`.
6. **Services (`/services`):** `GET /api/v1/services` returns `.timer` units (`208` total), while `/services` shows only `.service` (`196`); action buttons on non-allowlisted services stay enabled until typed confirmation returns `403 helper_denied`.
7. **Monitoring (`/monitoring`):** `disks` and `swap_total`/`swap_used` returned by `/api/v1/metrics` are not charted; `Temperatures` (`9` sensors) clips items (`pch_skylake temp1` on desktop, 3 on tablet/mobile) without a count badge; `537.1 KiB/s` Y-axis label wraps onto two lines.
8. **Processes (`/processes`):** Inspect drawer renders raw byte counts, raw Unix epochs, and redundant `uid`/`user`/`username`; typed confirmation wraps `Type / <target> / to confirm` across 3 lines.
9. **Users & Groups (`/users`, `/groups`):** No System vs. Regular account filter toggle; Create modals rely on native HTML5 `pattern` tooltips without inline syntax hints.
10. **Non-`sudo` notices (`/terminal`, `/docker`):** Tell `lp-qa-user` to `"Turn on administrative access"` (and `/terminal` references `/etc/linuxpilot/helper.toml`; `/docker` shows `"Try again"`) without explaining that non-`sudo` accounts cannot elevate.
11. **File Manager minor polish:** Non-empty directory delete returns generic `409 os_error` instead of `"Directory is not empty"`; bottom-right status bar displays scope root rather than current folder and gets overlapped by bottom-right toast notifications; directory `Edit permissions`/`Change owner`/`Edit ACL` modals pre-check `Apply recursively...` by default; recursive `set_acl` copied directory `user::rwx` onto contained regular file `file.txt`.
12. **Network & Scheduler polish:** `Author persistent profile` `<select>` includes virtual/ephemeral interfaces (`veth*`, `docker0`, `tailscale0`), and `POST /network/profiles/preview` accepts nonexistent `eth99` (`200 OK`) with no warning; `Listening sockets` is unsearchable `<pre>` text; invalid `on_calendar` in `scheduler_upsert` returns `403 helper_denied` instead of `400 invalid_input`.

---

## 4. Exploratory Coverage Matrix

| Area Tested | Key Live Workflows Exercised | Outcome |
|---|---|---|
| **Auth, Elevation & 2FA** | PAM login anti-enumeration, `sudo` vs. non-`sudo` boundaries, elevate/limit toggle, TOTP enroll + QR + replay refusal + recovery code sign-in + disable | **PASS** (UX #2) |
| **Settings & Security** | Intervals persistence, config export v2 / validate / diff restore, `"Sign out everywhere"`, `/audit/verify` (49 entries), NDJSON export, JSONL external sink | **PASS** (BUG-12; UX #1) |
| **Shell, Headers & CLI** | Dark/Light themes, mobile `375×812` nav, CSRF/Origin `403`s, `/healthz`, OpenAPI, `linuxpilot backup` / `restore --verify-only` & `--apply`, `linuxpilot-helper --check-policy` | **PASS** (BUG-2, BUG-3, BUG-11; UX #3) |
| **Overview & Monitoring** | Filtered filesystems, `/ws/metrics` 2s updates, `60`/`180`/`360` windows, tooltips, responsive layouts | **PASS** (UX #7) |
| **Processes** | Search, sort, inspect modal, non-`sudo` & Limited gating, terminating `uid=1001`/`1002` vs. `uid=1000` | **PARTIAL FAIL** (**BUG-1**; UX #8) |
| **Services & Logs** | 196 services, dependency modal, `/logs?unit=` deep-link, 600-entry cursor pagination (0 dupes), live `/ws/logs` via `logger` | **PASS** (UX #4, UX #6) |
| **Users & Groups** | Protected `root`/`sudo` guards, invalid-name `400`, full create → inspect → delete lifecycle (`lp-qa-tmpuser`, `lp-qa-tmpgroup`) | **PASS** (UX #9) |
| **File Manager, Revisions & Permissions** | `Columns`/`Icons`/`List` views, keyboard shortcuts, pins, SHA-256 conflict reload, binary `.bin` read-only guard, copy/cut/paste, drag-drop, `History` & deleted-file `Folder revisions` restore, recursive `chmod`/`chown`/`set_acl`, symlink traversal `403` | **PASS** (BUG-8, BUG-9, BUG-10; UX #11) |
| **Browser Terminal** | Restricted non-root PTY (`uid=1001`), ANSI colors, `143×40`→`80×30` resize, Disconnect/Reconnect, clean exit `0`, 4-session cap | **PASS** (UX #10) |
| **Network & Firewall** | Live interfaces/routes/DNS/sockets, Netplan detection, `POST /network/profiles/preview`, UFW status & validation probes | **PARTIAL** (BUG-5, BUG-6, BUG-7; UX #12) |
| **Storage, Packages, SSH & Docker** | `lsblk`, `/etc/fstab` & Protected `/` guards, absent `smartmontools`/`openssh-server`/`unattended-upgrades` notices, `apt-get -s` previews & `sudo` protection, Docker `29.1.3` inventory & bounded logs | **PARTIAL** (BUG-4, BUG-13; UX #5, UX #10) |
| **Scheduled Tasks & `/ws/jobs`** | 12 system timers, create → disable → enable → `run_now` with live `/ws/jobs` frames → `/logs` deep-link → delete (`0` leftover unit files) | **PASS** (UX #5, UX #12) |
