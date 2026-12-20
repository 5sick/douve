# Manual install, upgrades and configuration

Most people should use the installer from the [README](../README.md#install). This page is for
manual installs, upgrades and the config file.

## Manual install (Hub)

```sh
# binaries from a release (or build them: make hub-release agent)
sudo install -m 755 douve-hub-linux-$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/') /usr/local/bin/douve-hub
sudo douve-hub init --public-url https://douve.example.com --email you@example.com
sudo douve-hub install-service
sudo systemctl daemon-reload && sudo systemctl enable --now douve-hub
sudo douve-hub invite --email you@example.com          # open the link, create your passkey
sudo douve-hub recovery-codes --email you@example.com  # keep these off the server
```

Put the agent binaries (`douve-agent-linux-amd64`, `douve-agent-linux-arm64`, `SHA256SUMS`,
`VERSION`) in `/usr/local/share/douve/agent/` so that **Servers → Add server** can hand them to new
servers. `deploy/install-hub.sh <douve-hub binary> [init options]` does all of the above from a
source checkout.

**Debian/Ubuntu package:** each release also has `douve-hub_<version>_<arch>.deb`
(`sudo apt install ./douve-hub_*.deb`). It installs `/usr/bin/douve-hub`, the systemd unit and the
agent binaries (`/usr/share/douve/agent/`); create the config with `douve-hub init` and then
`systemctl enable --now douve-hub`. Upgrade with a newer `.deb`; removing the package keeps
`/var/lib/douve` and `/etc/douve`.

The Hub listens on `127.0.0.1:8700` by default. Make one server the entry (Servers → Make entry)
so its agent serves the Hub and your apps on 80/443, or put your own reverse proxy in front.

## Internal path (device WireGuard)

Settings → Internal path: turn it on and open the UDP port (default 51821) to the entry server in
your cloud firewall. Then each person adds devices on the Account page (QR for the WireGuard app,
or a config file). Mark services *internal*, *public* or both in the service dialog. Changing the
port or the address devices connect to means registering devices again.

## Upgrades

- **From a release:** `sudo douve-hub update` downloads the latest release, checks its signature with the
  official release key (and `release_keys`, or `--trusted-key <file>` for your own builds), and refuses an
  older version. It backs up the database to `/var/lib/douve/backups/pre-update-<version>-<time>.backup`, keeps
  the previous version as `/usr/local/bin/douve-hub.prev` and `/usr/local/share/douve/agent.prev`, replaces
  the Hub, the agent files and the systemd unit, and restarts the Hub. If the new version does not answer
  within a minute, it puts the previous Hub, agent files, unit and database backup back and starts it again.
  `--check` only tells you whether a newer version exists; `--from <folder>` uses release files you copied to a
  server without internet (`douve-hub-linux-*`, `douve-agent-linux-*`, `SHA256SUMS`, `SHA256SUMS.minisig`,
  `VERSION`). Running the install command again on a Hub server does the same. A Hub installed from the
  `.deb` is upgraded with a newer `.deb`.
- **From a source checkout:** `make upgrade` builds the Hub and agents, then runs
  `deploy/install-hub.sh`. It backs up the database to `/var/lib/douve/backups/`, keeps the previous
  version as `/usr/local/bin/douve-hub.prev` and `/usr/local/share/douve/agent.prev`, keeps the
  existing config, and restarts the Hub. Migrations run automatically. Local builds are not
  signed, so an admin approves the agent update with a passkey on the Servers page (below). To sign
  with your own key instead, pass `SIGNING_KEY=<secret key file>`.
- **Agents:** update themselves when the Hub has a newer agent in
  `/usr/local/share/douve/agent/`, after the files have stayed unchanged for about a minute (or at
  once when the Hub restarts with them already in place). The Hub updates one server at a time,
  entry servers last, and moves on after the updated server has stayed connected for two minutes.
  If a server is not on the new version within six minutes, the Hub stops and alerts you; a Hub
  restart does not resume it, but installing a new build (`make upgrade` signs a new one) does. An
  agent that cannot stay connected, or crashes at start, goes back to its previous version
  (`douve-agent.prev`). A build that never connects, keeps crashing, or can't hold the entry ports
  is not taken again. This catches builds that fail to start or connect, not a build that connects
  but has a broken feature.
- **Approving your own builds:** a build that isn't signed with the official release key (or a key
  in `release_keys`) waits until an admin approves it with a passkey on the Servers page. One
  approval covers every registered server and lasts 24 hours. Agents accept it only if they trust that passkey.
  A server added later, or one that comes back after the approval has expired, waits for a new approval
  (the Hub alerts you) instead of stopping the rollout.
- **Roll back the Hub:** a database migrated by a newer Hub may not open with the older binary. If
  the upgrade included a migration, restore the backup as well.

## `/etc/douve/hub.json`

Created by `douve-hub init`; mode 600. The service reads it through systemd credentials.

| Key | Meaning |
|---|---|
| `release_keys` | Signing keys (minisign public keys) whose agent builds go out without passkey approval, besides the official key. Agents still check their own `trusted-keys`. |
| `public_url` | Address users open (`https://douve.example.com`). Used for origin checks and links. |
| `cookie_domain` | Domain the sign-in cookie covers (default: parent of `public_url`). Apps must be under it. |
| `rp_id`, `rp_name` | WebAuthn relying party (default: `cookie_domain`, "Douve"). Changing `rp_id` invalidates passkeys. |
| `allowed_emails` | Accounts allowed to sign in (people you invite are added in the database). |
| `listen_address`, `listen_port` | Where the Hub listens (default `127.0.0.1:8700`). |
| `trusted_proxies` | Proxies whose `X-Forwarded-For` is trusted (default loopback). |
| `internal_url` | Address agents use to reach the Hub, if different from `public_url`. |
| `tunnel_url` | Address agents use for the entry tunnel, if the default doesn't fit. |
| `tailscale_auth` | `true` in Tailscale-only mode: trust `tailscale serve` identity headers from loopback. |
| `language` | Default alert language, `ko` or `en` (Settings → Alert language overrides it). |
| `privacy_contact` | Contact shown on the `/privacy` page (e.g. an email). Empty hides it. |
| `google.client_id`, `google.client_secret` | Optional Google sign-in (also settable in the web UI). |
| `telegram.bot_token`, `telegram.chat_id` | Telegram alerts (also settable in the web UI). |
| `database_path` | SQLite file (default `/var/lib/douve/hub.db`). |
| `session_idle_days`, `session_max_days` | Session lifetime (default 30 / 90). |
| `metrics_retention_days` | How long minute metrics are kept. |

## Using Douve login with your own nginx

If you keep nginx in front of some apps, protect them with Douve via `auth_request`. See
[`deploy/nginx/protect-snippet.conf`](../deploy/nginx/protect-snippet.conf): include it in a
`server` block, point `proxy_pass` of `/_douve_auth` at the Hub's `/auth/verify`, and add the Hub's
address to `trusted_proxies` if nginx runs on another machine. A `200` from `/auth/verify` means
signed in (the user is in the `X-Douve-User` response header); `401` means redirect to
`https://douve.example.com/login?rd=<original URL>`.
