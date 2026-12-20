# Douve

**A secure front door for your small servers.**

Install Douve on a fresh Linux server and you get: a passkey-protected login in front of every app you
self-host, HTTPS with automatic certificates, a web terminal that lets you close SSH, security
monitoring that tells you *who did what* (and stops nagging once you've checked), resource and
service monitoring, and a home dashboard — for one server or a handful of them.

*Douve is French for "moat". The project was called Moat up to v0.1.0.*

[한국어 README](README.ko.md)

<p align="center"><img src="docs/images/home.png" alt="Douve home dashboard" width="760"></p>

> **Status: v0.3 — early.** Douve runs the author's own servers every day, but it is young, has a
> single maintainer and has **not had an external security audit**. Read [SECURITY.md](SECURITY.md)
> before putting it in front of anything important.

## Why Douve

Small self-hosters usually end up stitching together a reverse proxy, an auth proxy, a monitoring
dashboard, an uptime checker, a start page and an SSH setup — each with its own config and login.
Douve is one install that covers the *front door* part of that, with secure defaults:

- **Passkey login gateway** for all your apps — even apps with no login of their own. No passwords
  anywhere. Optional Google sign-in.
- **Close port 22.** Every browser terminal is opened with a passkey signature that the server
  itself verifies (a compromised Hub can't open one on its own), records sessions,
  and works on SELinux systems (Rocky/RHEL) as well as Ubuntu/Debian.
- **Security monitoring that knows it was you.** SSH logins and failures, `sudo` by non-admin
  accounts, account and important-file changes (`authorized_keys`, `sudoers`, `sshd_config`, …),
  newly opened ports. Things you do in the Douve terminal are attributed to you and not alerted.
  Mark an issue *Acknowledged* (quiet for 24 h) or *Not a problem* (ignored from now on).
- **Updates you approve.** Agents update one server at a time, the entry last, and go back to
  the previous version by themselves if the new one can't start or connect. A build that isn't
  signed with the release key waits for an admin's passkey approval, which each server checks itself.
- **Emergency exit.** One-time recovery codes, daily automatic backups, `douve-hub backup/restore`,
  and a [recovery guide](docs/recovery.md) — because closing SSH only makes sense if you can always
  get back in.

And the everyday parts:

- **Running apps → publish.** Douve lists the containers and open ports on all your servers; click
  *Publish* and it becomes `https://app.your-domain` behind your login.
- **Servers behind NAT, no port forwarding.** Every server's agent dials out to the entry over 443,
  so only the one server with a public IP needs ports 80/443 open. On a home server Douve can open
  80/443 on your router for you (UPnP / NAT-PMP, an optional feature), tells you when you're behind
  carrier NAT, and on cloud VMs shows where to open the provider's firewall.
- **Monitoring:** CPU, memory, disk, network, failed systemd units, containers, WireGuard peers,
  service health checks, Telegram alerts.
- **App and server data backups** to another of your servers, encrypted so the server that stores
  them (and the Hub) can't read them, with restore from the web UI behind a passkey signature.
- **Terminal extras:** tabs and side-by-side, reconnect after a dropped connection, search,
  clipboard (including copy from tmux/vim), drag-and-drop file upload, session recordings.
- **`douve ssh` from your own terminal (off by default, new):** `douve ssh account@server` without opening port 22,
  approved per connection with a passkey in the browser; the host key is pinned on your computer.
- **Remote desktop (off by default, new):** a per-account virtual desktop (Xvnc) in the browser for
  servers that run graphical programs — no VNC port or password, opened with a passkey like the
  terminal. VNC-level quality; see [docs/desktop.md](docs/desktop.md) for what it does and doesn't do.
- **One page per app:** its containers, services, secrets, backups, and the commands to read its logs
  or restart it on the server. Docker compose, Podman compose and Podman Quadlet (root or per account).
- **Home** shows what needs a look (alerts, security issues, updates to approve) and the apps you can open.
- **No domain? Tailscale mode:** zero public ports, sign-in with your Tailscale identity.
- **Internal or public, per app.** Register your phone and laptop with a QR code (WireGuard, run by
  Douve itself): while connected, apps marked *internal* open at their usual address with no sign-in
  page, and they don't exist on the internet. Flip one switch to publish an app when it's ready.
- **Small:** two static binaries (Hub ≈ 15 MB, Agent ≈ 13 MB), SQLite, no Docker required.
  Runs on a 1 GB VM. English and Korean UI.

<p align="center">
  <img src="docs/images/services.png" alt="Running apps and published services" width="49%">
  <img src="docs/images/security.png" alt="Security issues with acknowledge / ignore" width="49%">
</p>

## Install

On a fresh Linux server with systemd (Ubuntu, Debian, Rocky/RHEL; x86_64 or ARM64):

```sh
curl -fsSL https://github.com/5sick/douve/releases/latest/download/install.sh | sudo sh
```

The release is signed; the installer verifies the signature and checksums before installing
anything ([how to verify by hand](SECURITY.md#verifying-releases)).

The installer asks a few questions (press Enter for the recommended answer):

1. **How will you reach Douve?**
   - *Inside Tailscale only* — no domain, no public ports. Needs [Tailscale](https://tailscale.com)
     installed and logged in on the server.
   - *Public on the internet* — your domain (point `douve.example.com` and `*.example.com` at the
     server) and ports 80/443 open.
2. **Recommended setup or choose features** (monitoring, service checks, web terminal, security
   monitoring).

It then installs the Hub and this server's agent, checks access, and prints an invitation link
(create your passkey there) and your **recovery codes — write them down off the server**.

Add more servers from **Servers → Add server**: you get a one-line command; the new server asks
nothing and takes its settings from the Hub. Non-interactive install:
`sudo sh -s -- --mode public --domain douve.example.com --email you@example.com --yes`.

**Updating:** `sudo douve-hub update` on the Hub server (or the same install command again). It checks the
release signature, backs up the database, and goes back to the previous version by itself if the new one
doesn't start. Your servers' agents then update from the Hub one at a time. `sudo douve-hub update --check`
only tells you whether there is a newer version. Details in [docs/deploy.md](docs/deploy.md#upgrades).

## How it works

```
             Internet
                │ 80/443
        ┌───────▼────────┐   Entry (edge): the agent on a server with a public IP
        │  TLS + ACME    │   reverse proxy, automatic certificates,
        │  reverse proxy │── login check against the Hub (forward auth)
        └───┬────────┬───┘
            │        │ agent tunnel (outbound wss from each server)
            ▼        ▼
   ┌───────────┐  ┌───────────┐   ┌───────────┐
   │  Hub      │  │  Agent    │   │  Agent    │   (home server behind NAT,
   │  web UI   │  │  metrics  │   │  apps     │    cloud VM, Raspberry Pi…)
   │  login    │  │  terminal │   │  terminal │
   │  SQLite   │◄─┤  security │   │  security │
   └───────────┘  └───────────┘   └───────────┘
        ▲ every agent keeps one outbound WebSocket to the Hub (Ed25519 identity)
```

- **Hub** (Go, one static binary): web UI, API, passkey/WebAuthn login, sessions, audit log, alerts.
- **Agent** (Go): runs on each server; collects metrics and security events, runs the web terminal,
  and on the entry server acts as the HTTPS reverse proxy. Updates itself from the Hub.
- If the Hub goes down, public apps keep working from the entry's saved routing table;
  login-protected apps fail closed. See [docs/recovery.md](docs/recovery.md).

## How it compares

| | Douve | Pangolin | Nginx Proxy Manager + Authelia | Coolify / Dokploy | Beszel / Uptime Kuma |
|---|---|---|---|---|---|
| Reverse proxy + automatic HTTPS | ✓ | ✓ | ✓ | ✓ | – |
| Login in front of any app | ✓ passkeys | ✓ | ✓ | – | – |
| Servers behind NAT without port forwarding | ✓ | ✓ | – | – | – |
| Web terminal to replace SSH (re-auth, recording) | ✓ | – | – | partial | – |
| Security monitoring with acknowledge/ignore | ✓ | – | – | – | – |
| Resource / service monitoring | ✓ basic | – | – | partial | ✓ deeper |
| Deploy apps (build, Git, compose) | – | – | – | ✓ | – |

Douve doesn't deploy your apps — use Docker Compose, Coolify or anything else, then publish them
through Douve. If you need deep metrics, keep your monitoring stack; Douve aims for "enough".

## Advanced

- `douve-agent expose 3000 [--public]` on a server publishes a local port in one line (like
  `tailscale serve`); allowed only for the server's own ports and names under your base domain.
- Services support path-prefix routing, redirects, HTTPS upstreams (including self-signed), custom
  Host header and timeouts.
- `douve-hub recovery-codes`, `douve-hub invite`, `douve-hub backup`, `douve-hub restore`, `douve-hub update` for the
  command line. Every command has `--help`.

## Building from source

Requirements: Go (see `go.mod`). Everything builds with `CGO_ENABLED=0`; the binaries are static
and run on any Linux (amd64/arm64).

```sh
make test        # unit tests (Hub, agent, shared packages)
make e2e         # end-to-end tests (fake Google, real Chromium passkeys, agents, edge, tunnel)
make hub         # build/douve-hub
make agent       # dist/douve-agent-linux-{amd64,arm64}
make package     # release binaries + .deb packages (dist/, dist/pkg/)
make fuzz        # Go fuzzing (FUZZTIME=60 seconds per target)
```

Layout: `cmd/` programs (`douve-hub`, `douve-agent`, `douve-sign`) · `internal/hub/` Hub ·
`internal/agent/` agent · `internal/{webauthn,termauth,vault,sign,actions}` shared by both ·
`web/` web UI (embedded in the Hub) · `deploy/` install scripts · `docs/` design notes ·
`tests/e2e/` end-to-end tests.

## License

[AGPL-3.0](LICENSE). Third-party components are listed in
[web/THIRD_PARTY_LICENSES.md](web/THIRD_PARTY_LICENSES.md) and in the `THIRD_PARTY_LICENSES-*.txt`
files attached to each release.
