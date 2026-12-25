# Monitor NAS

Self-hosted monitoring panel for Docker and TrueNAS. Each install is a full host of itself: web UI, LAN scan, local agent endpoints, and optional mesh push to other Monitor NAS servers.

Default UI language is **English** (`en`). Portuguese (`pt-BR`) and Spanish (`es`) are also available.

All mutable data lives in `/data`: `config/`, `plugins/`, `history/` and `telegram.json`.

## Docker

```yaml
services:
  monitor-nas:
    image: ghcr.io/nebriongames/monitor-nas:latest
    container_name: nas-monitor-app
    network_mode: host
    restart: unless-stopped
    environment:
      PORT: "30085"
      TZ: UTC  # e.g. America/Sao_Paulo
      ADMIN_USER: admin
      ADMIN_PASS: "password"
      PUID: "568"
      PGID: "568"
    volumes:
      - ./data:/data
      - /sys:/sys:ro
      - /proc:/host/proc:ro
      - /var/run/docker.sock:/var/run/docker.sock:ro
```

```bash
docker compose up -d
```

`network_mode: host` lets the panel scan the LAN and reach TrueNAS at `https://127.0.0.1`. Mount `/sys:/sys:ro` to read sensors, disks and interfaces.

On first boot the panel detects the host LAN IP, registers this machine as **Server** with no ports yet, and creates a single user from `ADMIN_USER` / `ADMIN_PASS`. `ADMIN_PASSWORD` is still accepted. If the password is omitted, an initial password is written to the container log. Username and password changed in Settings persist across container restarts. Editing `ADMIN_PASS` or `ADMIN_USER` in the YAML and restarting applies the new credentials.

Add servers one by one in **Settings** (name, IP, and **Ports** such as `9700-9799, 11500, 10450, 21000-21010`). Device discovery also lives in Settings.

Automatic checks default to every **1** minute (minimum 1, maximum 120). The main grid can show **1**, **2** or **3** servers per row and **1** to **6** network devices per row.

## Mesh push

Every server generates an **Incoming Agent Key**. In **Settings → Send this server's data to…**, add a destination as IP, IP:port, domain, WireGuard IP or full URL, plus the Agent Key copied from the destination. `/api/remote/push` is appended automatically. Saving a destination pushes immediately so the peer card appears without a restart. Removing a destination unregisters the peer on the other side.

## TrueNAS

1. Copy `truenas/` into a custom catalog, or use **Apps → Discover → Custom App** with the generated Compose file.
2. Mount a dataset at `/data`. Files are created as `PUID:PGID` (default `568:568`) so you can edit or delete the folder from TrueNAS.
3. Optional **Local TrueNAS API Key** in Settings connects to `https://127.0.0.1` for ZFS health, the TrueNAS app list, and local reboot/upgrade. Create the key in **Credentials → API Keys** (or **My API Keys**).
4. TrueNAS 26 removed REST `/api/v2.0`. The client tries WebSocket JSON-RPC at `/api/current` (`auth.login_with_api_key`) and falls back to REST on older releases. `TRUENAS_VERIFY_SSL` stays internal with default `false` and is only applied when set explicitly, which accepts a local self-signed certificate.

The default YAML only needs `PORT`, `TZ`, `ADMIN_USER`, `ADMIN_PASS`, `PUID`, `PGID`, host networking and the volumes (`/data`, `/sys:ro`, `/proc:/host/proc:ro`, `/var/run/docker.sock:ro`). Internal defaults cover `/data`, auto LAN IP, server name `Server`, language `en` and `https://127.0.0.1`. Legacy variables such as `ROLE`, `MODE`, `NODE_IP`, `DATA_DIR`, `DEFAULT_LANGUAGE` and `ADMIN_PASSWORD` are still honoured if you set them.

## Temperature and alerts

CPU temperature is the average of the cores. The host stores one sample per minute and sends Telegram after **3 consecutive readings above 59 °C**. Telegram Bot Token, Chat ID(s), enable toggle and test message are configured in Settings and stored in `/data/telegram.json`. Cards show daily min/max and a version badge (`v1.4.2`).

NAS cards use 10 unified palettes (indexes 0–9): white/gray, rose/pink, red, orange/amber, lime, green, teal, blue, indigo and purple. A numbered NAS uses `(n - 1) % 10`. Every palette can be edited in Settings, with restore-to-defaults.

## Plugins and language

Plugins are Title + File pairs loaded from `/data/plugins/`. Accepted files: a self-contained `.html`, or `.py` plus an optional sibling `.html`. At most **5** plugins can be registered. On first boot the panel writes `/data/plugins/README.md` if it does not exist. See [docs/PLUGINS.md](docs/PLUGINS.md).

The interface includes `en`, `pt-BR` and `es`. The internal default is `en`. `DEFAULT_LANGUAGE` is still honoured if you set it. The PDF diagnostics report follows the language currently selected in the UI.

Settings can export and import `config.json` (without `auth.json` / `telegram.json` credentials).

## Image

Tags on `ghcr.io/nebriongames/monitor-nas` are published by the workflow on `main` and on `v*.*.*` tags.
