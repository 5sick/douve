# Changelog

## Unreleased

## v0.4.0

Not yet tried on real servers: remote desktop through a root agent or on SELinux servers (off by
default), the `douve` command-line tool on macOS and Windows (built and tested on Linux only), and a
fresh install on a clean server. Agents of this version ran on the author's servers for less than the
usual seven days before release.

- **Screens reorganized** around five menus: Home, Servers, Apps, People, Settings (Account at the bottom).
  Related pages are tabs inside each menu (Servers: list, security; Apps: apps, services, backups;
  People: users, access log, terminal recordings).
  - Home shows "To check" (open alerts, security issues, agent updates waiting for approval) and the
    apps you can open. The link collection is gone; the `links` table is kept but no longer shown.
  - Invites and users moved from Settings to People; the access log moved out of the security page.
  - Settings holds only Douve itself. Remote desktop, `douve ssh` and automatic router ports are
    under "Optional features".
  - **Upgrade note:** `douve ssh` is now off by default. Turn it on in Settings → Optional features
    if you use it.
- **App page**: each app has one page with its containers, services (those whose upstream is one
  of the app's host ports), secrets, backups, and the commands to read logs or restart it in a terminal
  on that server. Douve does not copy logs to the Hub. Account (rootless Podman) apps are listed like
  any other app, with the account shown.
- Stopped Quadlet apps stay in the list (marked stopped) instead of disappearing with their `--rm`
  container; the agent reads the systemd generator folders. "Deploy and start" brings them back.
  The agent now reports the Quadlet unit of each container (`unit`).
- Each server's page shows its security checkup (and, for admins, its open security issues).
- Automatic router port opening (UPnP / NAT-PMP) is now under Settings → Optional features, off by
  default; it still has to be turned on per entry on the server page. Turning the feature off closes the
  ports the agents opened. Hubs where a server already had it on keep it on after the upgrade. The
  installer turns it on when you say yes to opening the router's ports.
- Entry (reverse proxy) fixes, measured 12-11:
  - While an app restarts (connection refused), requests wait up to 8 s for it instead of getting 502.
    Nothing has been sent yet when a connection is refused, so this is safe for POST too. An app that
    has refused for over 30 s gets an immediate 502.
  - `auto` connection mode: a refused connection no longer counts as "direct path failed", and when no
    tunnel is up the entry retries the direct path. Before, an app on a server without a tunnel could
    answer 502 for a minute after it came back.
  - Connections to apps are reused (64 idle per app instead of Go's default 2): 50 concurrent clients
    making 2,000 requests opened 903 new app connections before.
  - WebSockets copy with small buffers (heap per connection about halved), and bytes a client sends
    right after the upgrade request are no longer lost. At most 1,500 upgraded connections per entry;
    past that new ones get 503 and existing ones are kept.
  - The agent unit's memory limit is 256 MB (was 96 MB, about 300 WebSockets on a busy entry; past the
    limit the agent is pushed to swap and every service through that entry slows down). The new limit
    applies after the agent service restarts.
  - The agent reports its entry connections; the leak alert allows for them (2 open files, 4 goroutines,
    128 KB per connection). A real connection leak raises the count too, so this alert won't see it;
    the 1,500 limit still bounds it.
  - Not fixed: the entry runs inside the agent, so updating the agent drops open WebSockets.

- Several entry servers: tested end to end (`tests/e2e/multi_edge_flow.sh`). Every entry gets the full
  route table; services with a direct upstream (mesh or LAN address) work through any entry, but a
  `127.0.0.1` upstream only works through an entry that has a path to that server (the server itself,
  or the one entry that tunnels connect to). Other entries answer 502. See docs/architecture.md.

- `douve ssh` is not supported yet on servers with SELinux enforcing (Rocky, RHEL, Fedora): the
  per-connection sshd cannot use the agent's sockets there. The agent now refuses with a clear error
  instead of the client seeing a bare EOF. The web terminal works on those servers. The sshd unit now
  runs sshd directly (config written by `ExecStartPre`) instead of through a shell.

- Vault values can be copied to a new name (signed by an admin passkey; the server decrypts and
  re-seals under the new name, since names are bound into the ciphertext). Used to move an app to an
  account, whose apps may only use `<account>.…` names.

- **Quadlet apps**: containers started from Podman `.container` files are apps too (root or per
  account). Importing moves plain `Environment=`/`EnvironmentFile=` values into the vault and into
  Podman secrets, replacing them with `Secret=douve-<name>,type=env,target=<VAR>` lines; redeploying
  refreshes the secrets and restarts the unit. Values no longer appear in `podman inspect`.

- The agent reports its own memory (RSS and swap), open files and goroutines with its metrics; the
  server page shows them and an alert fires when they pass a limit (a leak like the 11-29 one —
  20,000 unclosed Docker connections over two weeks — would now be noticed within hours).

- **Podman support** (rootful): containers from Podman's Docker-compatible socket
  (`podman.socket`) are listed next to Docker's, and app scanning, vault import, redeploy, backup and
  restore run with `podman` / `podman compose` for those containers. `podman compose` needs the
  docker-compose provider (podman-compose cannot output its config as JSON). Rootless Podman
  containers (per account) are listed with their account, and their apps can be scanned, imported
  and redeployed: commands and file edits run as that account (`systemd-run --machine=<account>@
  --user`), and an account's app may only use vault values named `<account>.…`. Rootless apps can be
  backed up and restored too (app services only, no server paths); Podman containers are stopped and
  started through the Podman API socket. See docs/podman.md.

Upgrading: the database migrates by itself (schema v20 → v25); agents update themselves.

- **Members with a server account**: a user with the role *Member* (formerly "Apps only") can be given
  one Linux account on a server. They can open a terminal, remote desktop or `douve ssh` as that
  account only, and see none of the server management screens. The agent itself checks the account
  against the admin-signed trust list and refuses accounts that have sudo. File transfer in the web
  terminal is not available to members. See docs/members.md for what this does not protect against.
- The `douve` command-line tool is part of the release (Linux, macOS, Windows) and can be downloaded
  from your own Hub on the Account page.
- Account changes (useradd, groupadd, …) now show which systemd unit ran them. Changes made by
  automatic package updates are reported as a warning instead of critical, one issue per name.
- File uploads no longer write to disk on the agent's message loop: a stuck disk stops that upload
  instead of dropping the agent's connection (terminals, metrics).
- Apps page: each app shows its backup status (last success, failed, overdue, off) and links to
  "add backup" prefilled for that app when it has none.
- Security page: issues first; the checkup shows only items that need attention.

**The Hub is now written in Go** (it was C++/Drogon). Same database, config, cookies, agent protocol,
backup format and commands, so upgrading is replacing the binary. Going back to the C++ Hub is not
possible once the database is v23 (app and server data backups); keep a `douve-hub backup` from before
upgrading if you may need to.
- One static binary per CPU (amd64/arm64), no system libraries; built without Docker.
- `.deb` packages for Debian/Ubuntu (`douve-hub_<version>_<arch>.deb`) — see docs/deploy.md.
- Passkey verification is one shared Go implementation for the Hub's login and the agent's own check
  of terminal, file and server-action signatures.
- **SSH access** (security checkup, per server): *internal network only* or *from anywhere*. Internal
  only adds a Douve nftables rule that drops SSH from outside the WireGuard/Tailscale networks
  (sshd's own config is untouched, so it can't fail to start at boot) and a small unit reapplies it
  at boot. Switching either way needs a passkey signature the server verifies; it refuses when the
  server has no internal network. The Douve web terminal keeps working either way.
- The entry no longer writes a line for every failed TLS handshake (internet scanners probing the
  IP); it logs a summary every 10 minutes (count, reasons, top IPs). `DOUVE_EDGE_TLS_LOG=all` on the
  agent shows each one.
- Redirect services now validate their home-screen icon name and reject control characters in the
  target URL (found by fuzzing); proxy-only fields are cleared on redirects.

**Web terminal**
- **Survives dropped connections**: if the connection drops (laptop sleep, Wi-Fi) the shell keeps
  running for 10 minutes and the page reconnects by itself, with whatever was printed meanwhile.
  Reloading the page reattaches too and redraws the recent screen. *Close* ends the shell on the
  server. Resuming needs the same tab and sign-in, not a new passkey touch (see SECURITY.md).
- **Terminal view settings** (*View* button): color themes (follow the app, Douve light/dark, black,
  paper, GitHub Light, Solarized Light/Dark, Dracula, Nord, Gruvbox Dark, One Dark, Tokyo Night),
  font (any font installed on the device), size, line spacing and cursor style — saved in the browser.
- **Several terminals** (`/terminals`, *Tabs* on a terminal or *Several terminals* on the Servers
  page): tabs, side by side, a status dot per tab; each tab still needs its own passkey signature,
  closing a tab ends that shell, and reloading reattaches every tab. *Tabs* moves the open session
  into the first tab without a new passkey touch.
- **Terminal recordings page** (`/recordings`): who opened each session, server, account, duration,
  output size and how it ended, filters, and the related audit and security events. The player has
  play/pause, 0.5–8× speed, a time slider, idle-time shortening, and search across the whole
  recording that jumps to that moment. **Operators can now watch their own recordings** (on servers
  they can access); deleting stays admin-only.
- **Drag files onto the terminal** to upload them (up to 20 at a time, 100 MB each, one passkey
  approval per file, checked by the server as before). The target folder, and the default in the
  *Files* dialog, is the folder the shell is currently in.
- **`douve ssh` (new command-line tool):** `douve login https://your-douve`, then
  `douve ssh account@server` from your own computer — no port 22, works for servers behind NAT.
  Each connection uses a throwaway key that you approve with a passkey in the browser; the server
  checks the signature itself and starts an `sshd` just for that connection. The host key is pinned
  on your computer, so after the first connection the Hub cannot read or alter the session (and
  there is no recording). Build it with `make cli`; it is not in the release downloads yet.
  Checked by hand on Ubuntu; not yet on SELinux systems. See docs/douve-ssh.md.
- **Remote desktop (off by default, Linux):** open a server's graphical desktop in the browser.
  Turn it on in *Settings → Features*; the server needs Xvnc (`tigervnc-server`) and a desktop.
  Each account gets its own virtual display that keeps running when you close the page. Every open
  needs a passkey signature that the server checks itself; no VNC port or VNC password exists.
  While a desktop is open its screen and input pass through the Hub (as with the web terminal), and
  there is no recording. Not yet checked on a real server with SELinux — see docs/desktop.md.
- **Terminal clipboard:** *Ctrl+Shift+C* copies the selection; *Ctrl+C* copies when something is
  selected (and interrupts as usual when nothing is); *Copy on select* in the view settings.
  Programs on the server (tmux, vim, …) can put text on your clipboard with OSC 52 — write only,
  the server cannot read your clipboard; it can replace what is on it, so there is a switch to
  turn this off.
- Closing a terminal, reconnecting to the Hub and agent updates no longer wait up to 90 seconds for
  an open terminal's shell to exit.
- While typing Korean (or any IME input) in the terminal, the character being composed is shown in
  the terminal's colors with an underline, instead of xterm's black box that covered the text.
  The default cursor is now a thin bar, so it doesn't cover the character under it (block and
  underline are still in *View*).
- **Find in output** (*Find* or Ctrl+Shift+F), **confirmation before pasting several lines** (paste as
  is, as one line, or cancel), an **extra key row** on touch screens (Esc, Tab, one-shot Ctrl, arrows,
  common symbols), and the last account per server is remembered; recent terminals appear on the
  Servers page.

**Display settings** (Account page): theme — match device, light, dark, black (OLED) or paper —,
accent color, text size, and the UI and monospace fonts. Saved per browser and applied before the
page is drawn.

**App and server data backups** (admin, new *Backups* page — see docs/backup.md)
- An admin picks the server, compose services (as their `douve.backup.*` labels say, or chosen
  volumes and paths), server paths, how often (15 minutes to 7 days) and which node keeps the copies.
  *Back up now* runs one at once.
- Copies are encrypted on the app server to that server's vault key and a backup recovery key; the
  Hub and the node keeping them can't read them. The recovery key is made in the browser, shown
  once, and its public half is added to the trust list with an admin passkey.
- The keeping node prunes by itself (hourly for a day, daily for a week, weekly for four weeks) and
  refuses when its disk gets low. An alert fires when a backup hasn't succeeded for twice its
  interval plus an hour.
- **Restore from the Backups page**: pick a copy, choose which services and server paths to put back,
  and sign with a passkey. By default the current state is backed up first (and the restore stops if
  that fails); both copies are kept for 7 days. The app server checks your signature, the copy's
  SHA-256 and creation time, and a mark only that server can make, so the Hub or the storage node
  can't swap in another copy. Containers that need it are stopped while data goes in and always
  started again; label copies run the app's `douve.backup.restore` command. Copies made before this
  release have no mark and are restored by hand with `douve-agent backup-open`.
- Fixed: two copies finishing in the same second on the storage node overwrote each other.
- Fixed: redeploying an app that was deployed by Douve failed with "no such file".
- A new agent file on the Hub is now pushed to connected agents within a minute, without
  restarting the Hub.

**Apps and the secret vault** (admin, new *Apps* page)
- Finds docker compose apps on each server and the passwords and API keys written in plain text in
  their compose files, `.env` and `env_file`s (masked preview only), plus leftover plain copies
  such as `.bak` files.
- *Move to vault*: the value is encrypted to that server's vault key (the Hub can't decrypt it) and
  replaced in the file with `douve:<name>`; compose re-reads the result and the change is undone
  if it doesn't match.
- *Redeploy*: fills in vault values and runs `docker compose up -d`. *View* a value or *add / change*
  one in the browser (encrypted there). Moving, deploying and viewing need a passkey signature the
  server verifies itself. See SECURITY.md — this keeps secrets out of files, Git, notes and backups;
  it does not protect against root on the server.
- Alert when a container runs with `douve:<name>` instead of the value (docker compose up was run
  without Douve); the Apps page shows which variables. `sudo douve-agent deploy <app>` deploys
  from the server's terminal.
- References inside a value: `{{douve:<name>}}`, e.g. `postgres://app:{{douve:app.db_password}}@db/app`.
  Scanning finds passwords inside URLs, and moving replaces only that part (sharing the name when
  another variable has the same value).
- Alerts for things you did on purpose: *Silence…* on an alert — "stopped on purpose" (lifts by
  itself once healthy again), 24 hours, or until turned back on; silenced alerts are listed on the
  Servers page. Containers stopped with SIGTERM/SIGINT (exit 143/130, e.g. `docker compose stop`)
  no longer alert, and timer units alert after two failed runs in a row (agents report each run)
  instead of after a fixed time.
- `sudo douve-agent uninstall [--hub] [--keep-data]` removes Douve from a server (a final Hub
  backup is kept in /root first; SSH settings changed by checkup fixes are left in place). Deleting
  a connected server in the web UI can also remove its agent, after a passkey signature the agent
  verifies itself.
- Previews never keep part of a password: values found by name show only their length; key and
  token shapes show their first 4 characters.

## v0.3.1

Security update — upgrade recommended for every install (the entry serves HTTP/2 to the internet).

- Agents are built with Go 1.26.10, fixing Go standard library vulnerabilities reachable from
  Douve code: HTTP/2 server memory exhaustion and crash, HTTP/1 connection desynchronization,
  MIME header memory limit bypass, and others (GO-2026-6603, 6605, 6607, 6608, 6610, 6611, 6612,
  6613, 6617, 6809).
- Threat model: a compromised Hub can expose, through the agent tunnel, ports that listen only on
  127.0.0.1 of a managed server.

## v0.3.0

Upgrading from v0.2.0: replace `douve-hub` and restart (take a `douve-hub backup` first); the
database migrates by itself (schema v14 → v20) and agents update themselves. Existing services stay
public exactly as before; the internal path is off until you turn it on.

**Trust: the Hub is no longer all-powerful**
- Signed releases: `SHA256SUMS` is signed with the release key, and agents only replace themselves
  with a signed, not-older release — a compromised Hub can't push its own agent binary.
- Opening a terminal requires a passkey signature for *that server, that account, now*. The agent
  verifies it against its own terminal trust list; changes to the list need an admin passkey
  signature (approve on the Servers page). `douve-agent terminal-trust show|reset`.
- Roles: admin / operator (granted servers only) / app (granted apps only). Every API is checked on
  the Hub, unlisted APIs are admin-only, and the entry asks the Hub per app.
- Audit log hash chain with daily verification (`douve-hub audit-verify`) and signed export to a
  webhook.
- Fuzzing for the WebAuthn/CBOR/JWT/config parsers (Hub: libFuzzer + ASan/UBSan) and agent parsers
  (Go); fixes for what it found, including a pre-auth Hub crash on malformed JSON.
- `SECURITY.md` now has a threat model: what each kind of attacker can and can't do.

**Two paths per app: internal and public**
- Each service can be internal (only from your registered devices), public (the entry's domain), or
  both. Internal-only services don't exist on the public entry.
- Internal path = WireGuard run by the entry agent itself (userspace WireGuard + netstack; no kernel
  interface, forwarding or firewall changes). Add a phone or PC on the Account page (QR or config
  file). While connected, apps open at their usual address with no sign-in page, by that person's
  permissions. Needs one UDP port (default 51821).

**Servers**
- Security checklist (Security page): SSH password and root login, `Match` blocks re-enabling
  passwords, automatic security updates, time sync, pending reboot, internet-facing ports. "Fix" is
  signed with a passkey and verified by the agent like the terminal; SSH changes are checked with
  `sshd -t`/`sshd -T` and rolled back on failure.
- File upload/download from the terminal page (100 MB), as the terminal account, each transfer
  signed; uploads are moved into place only if size and SHA-256 match what was signed.
- Connection check (server page): public IP, NAT type (STUN), CGNAT / double router, which path
  Douve uses (entry / direct / tunnel), and a test from another server whether 22/80/443 are
  reachable from outside. Hourly, with alerts when SSH becomes reachable or the entry stops
  answering on 443.

**Smaller**
- `douve-hub service-add --redirect` for old addresses after a move.
- Failing systemd units started by a timer (e.g. `dnf-makecache`) alert only after 2 hours.
- Phones: the Account page is in the bottom menu.
- SELinux servers: commands run outside the agent sandbox use socket pairs instead of pipes
  (`systemd-run --pipe` with pipes is refused).
