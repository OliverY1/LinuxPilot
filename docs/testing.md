# Testing

The unit and API suites are safe for a development host and never invoke privileged
mutations. App fixtures use fresh temporary SQLite databases and isolated file
roots. The browser suite is different: it signs in with real Linux accounts, so it
creates two test accounts and runs the helper as root (see below).

- `cargo test --workspace`: sign-in through the helper protocol, limited and
  administrative access, migrations from 0.1 through 0007, CSRF/Origin,
  expiry/revocation, sign-in rate limits, forged and stale administrative tokens,
  the PAM conversation and child exit codes, NSS lookups, shared real collector,
  audit hash-chain verification & redaction, durable `operation_jobs` recording,
  traversal/symlink/FIFO handling, file conflict detection/copy/move/delete/upload/download,
  `managed`-scope file revision capture/pruning/restore & directory `getfacl` parsing,
  step-by-step `O_NOFOLLOW` recursive `chmod`/`chown`/`set_acl` bounds and batching,
  `apt-mark` hold commands & `unattended-upgrades` drop-in rendering/parsing/`apt-config` validation,
  persistent network profile rendering/parsing/preview/rollback (`netplan`, `systemd-networkd`, `ifupdown`),
  helper policy/argument validation, and Unix socket IPC round-trips.
- `python3 -m unittest discover -s tests -p 'test_*.py'`: contract checks between
  the Rust operations, OpenAPI `operation_names`, TypeScript types, the limited/administrative
  permission split, and the documented API routes; and the licence check of
  `scripts/generate-third-party-notices.py` (SPDX `AND`/`OR`/`WITH` handling and
  refusal of unreviewed licences).
- `npm run lint --prefix frontend`: strict TypeScript (`tsc --noEmit`) and ESLint
  with `typescript-eslint` and the React Hooks rules (`rules-of-hooks`,
  `exhaustive-deps`) as errors, with `--max-warnings 0`.
- `npm test --prefix frontend`: API error/security contract, navigation, table
  search/sort, form constraints, permission-aware rendering, and the file
  manager: paths, kinds, sorting, copy names, the editor showing the most recently
  opened file when an earlier load finishes last, fuzzy ranking, keyboard movement,
  copy/paste, delete confirmation, context menus, revision history/restore,
  recursive mode/owner/ACL dialogs, and read-only mode; the Network page:
  runtime changes, persistent profile preview/authoring/deletion, and read-only mode;
  and the Packages page: read-only mode, preview, confirming exactly the previewed
  removals, refusing protected removals, live job output, dpkg repair, package
  holds, and unattended-upgrades configuration.
- `LINUXPILOT_E2E_SYSTEM=1 npm run test:e2e --prefix frontend`: real-server
  Chromium workflows covering refused sign-ins (wrong password for regular and
  root accounts), limited vs administrative access, real `gpasswd` administrator
  toggling, WebSocket metrics, OS inventory, confined files and permissions,
  settings, the access switch, remembered sign-in choice, mobile layout, full
  TOTP 2FA setup/recovery-code sign-in/disable, managed file revisions &
  recursive permission dialogs, binary editor overwrite protection, package
  holds/unattended-upgrades, persistent network profile previews
  (`00-linuxpilot-*.network` & `.nmconnection`), `/ws/jobs` realtime snapshots,
  and browser Terminal reconnect.
- `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --all --check`.
- `npm run build --prefix frontend`: strict TypeScript plus optimized Vite build.

Build debug binaries and frontend assets before browser tests. Install the locked
Playwright browser (`cd frontend && npx playwright install chromium`). The test
server binds only `127.0.0.1:8085`; that port must be free.

The browser suite needs passwordless `sudo` (as on CI runners) and refuses to
start without `LINUXPILOT_E2E_SYSTEM=1`. It creates the accounts `lp-e2e-admin`
(in `sudo`) and `lp-e2e-user` with random passwords, installs
`/etc/pam.d/linuxpilot` if it is missing, runs `target/debug/linuxpilot-helper`
as root with a policy in `/run/linuxpilot-e2e`, uses `/srv/linuxpilot-e2e/files`,
and removes all of it again when the run ends. Run it in a VM or on CI, not on a
machine you care about. Browser traces contain the test passwords; treat artifacts
as sensitive.
Screenshots contain real host identifiers/metrics. Review them before sharing.

### Against an installed server

`npm run test:e2e:remote --prefix frontend` runs the same workflow against a
LinuxPilot that is already installed, without starting a server or creating
accounts. Use it only with two throwaway accounts on a server you are allowed to
change: the test makes and removes a server administrator, writes, copies and
deletes files in the managed file root, and changes their mode and ACL.

1. Create a regular account in `sudo` and one that is not, with random passwords.
2. Write them to `var/e2e/accounts.json` (ignored by git):
   `{"admin":{"username":"…","password":"…"},"user":{"username":"…","password":"…"}}`.
3. Make the API reachable, for example `ssh -N -L 8080:127.0.0.1:8080 host`.
   `LINUXPILOT_E2E_BASE_URL` overrides `http://127.0.0.1:8080`.
4. Start with an empty file root; the test expects to create `check.txt`.
5. Set `LINUXPILOT_E2E_SCREENSHOTS` to a scratch directory unless you mean to
   replace `docs/screenshots`.

Sign-in is limited to 8 attempts a minute per address, so wait a minute between
runs. Delete the accounts and the files afterwards. The workflow saves a
sampling interval of 4 seconds in Settings; set it back if that matters.

Set `LINUXPILOT_E2E_PACKAGE` to the name of a small package that is not
installed and that the server does not need (for example `hello`) to also install
and remove it through the Packages page. That is a real APT transaction on the
server: it downloads from the configured sources and runs maintainer scripts.
Without the variable the workflow only reads the package state.

## Privileged coverage still required

Policy/command-spec tests do not prove useradd, PAM, systemd or chmod behavior in
an installed deployment. The following are release blockers, not passing tests:

1. Create fresh disposable Debian/Ubuntu VMs with a console/recovery snapshot.
2. Install the built package; verify uid, permissions, sandbox, PAM service and
   that both services start.
3. Confirm a regular account gets limited access and every privileged request
   fails without administrative access.
4. Allow an explicit disposable service unit and use a disposable file root.
5. Create only fixture users/groups, exercise lock/unlock/password/membership;
   verify privileged-group/account protections and command failure behavior.
6. Control only a fixture service, signal only fixture processes, test single-file
   and recursive mode/owner/ACL changes against owned files and symlink/hardlink
   replacement races, and exercise `apt-mark` holds, `unattended-upgrades`, and
   persistent network profile `systemd-run` apply/rollback in disposable snapshots.
7. Remove the account from `sudo`, end sessions and restart the helper
   separately; confirm administrative access ends each time.
8. Test fresh install, restart, upgrade, backup/restore, removal and purge on amd64
   and arm64, including Raspberry Pi OS where system services are compatible.

Do not run these against a real host or existing OS identities. Only
`LINUXPILOT_E2E_SYSTEM=1` lets the browser suite change accounts.
`scripts/disposable-privileged-test.sh` (helper protocol & privileged OS operations,
including recursive permissions, `user_fs`/`root_fs` boundaries, and network profile
previews) and `scripts/test-deb-lifecycle.sh` (fresh `.deb` install, `Type=notify`
service/socket checks, `linuxpilot backup`/`restore`, reinstall/upgrade, and
`remove`/`purge` data preservation) both enforce explicit opt-in root execution
inside a disposable VM with `LINUXPILOT_DISPOSABLE_VM_TEST=YES_DISPOSABLE` and
`--confirm-disposable-host`.
