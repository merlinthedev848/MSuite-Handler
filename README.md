# MSuite Handler (CKM Handler)

Unified VoIP provisioning gateway, firmware repository and GDPR data vault for the MSuite communications stack.

## What it is

MSuite Handler (historically deployed as `ckm-handler`) is an enterprise communications and device provisioning server built on Node.js/TypeScript with SQLite in WAL mode. It auto-provisions softphones, physical IP deskphones and VoIP routers, serves model-specific firmware, streams live device telemetry, and keeps personal data in an isolated, encrypted vault for GDPR compliance.

```
               ┌────────────────────────────────────────────────────────┐
               │         CKM Handler Gateway (Express + SSE)            │
               │            https://handler.domain.tld                  │
               └───────────┬────────────────────────────┬───────────────┘
                           │                            │
      ┌────────────────────┴───────────┐   ┌────────────┴───────────────────┐
      │  Public Device Endpoints       │   │  Authenticated Admin Portal    │
      │  - /provision/:mac.cfg/.xml    │   │  - /admin (Dashboard UI)       │
      │  - /firmware/:brand/:model/bin │   │  - /api/admin/shell/stream     │
      │  - /provision/router/:id.rsc   │   │  - /api/admin/firmware/*       │
      │  - /phonebook/yealink.xml      │   │  - /api/admin/extensions       │
      │  - /sip/provision/:pin         │   │  - /api/admin/gdpr/policy      │
      └────────────────┬───────────────┘   └────────────┬───────────────────┘
                       │                                │
      ┌────────────────┴───────────────┐   ┌────────────┴───────────────────┐
      │  Internal Storage              │   │  Dual Database Architecture    │
      │  data/firmware/{brand}/{model} │   │  - system.db (Zero PII, WAL)   │
      │  data/vault/uploads/           │   │  - comms_vault.db (PII Vault)  │
      └────────────────────────────────┘   └────────────────────────────────┘
```

## What it does

- **Dual-database isolation**: zero personal data in `system.db` (device MACs, network subnets, API keys, firmware metadata). All user chat messages, contacts and media live in the encrypted `vault/comms_vault.db` and `vault/uploads/` stores.
- **Top-priority handset support**: manufacturer-compliant configuration engines for **Yealink** (including T7X and T8X), **Snom**, **Grandstream**, **Poly**, **Fanvil**, **Gigaset** and **Cisco**.
- **Internal firmware repository**: binaries are organised per model (`data/firmware/{brand}/{model}/{filename}`) and streamed over HTTP with byte ranges (`Accept-Ranges: bytes`) for Option 66 boot downloads.
- **VoIP router profiles**: pre-compiled mitigation scripts for **TP-Link** (Aginet VZ230v, EX220v, VX220-G2v, Archer AX1800, Omada SDN), **MikroTik RouterOS**, **Technicolor**, **Cisco IOS**, **DrayTek**, **Ubiquiti EdgeOS**, **pfSense/OPNsense** and **SonicWall**.
- **Live SSE connectivity shell**: real-time server-sent events for every device boot request, authentication event, Option 66 query and security warning, rendered in an embedded web terminal.
- **Admin dashboard**: extension and softphone management, 8-digit PIN provisioning, handset registry, router profiles, branding, PBX integration, RBAC and GDPR controls.
- **Presence and webhooks**: Socket.IO presence updates for softphones and signed outbound `presence.changed` webhooks for other applications.

## How it's used

### Prerequisites

- Debian 12 or Ubuntu 22.04+ for the native installer (Node.js 20+ with PM2), or Docker with the bundled `Dockerfile`/`docker-compose.yml`.
- A domain name and TLS termination — the supplied installer configures Nginx and Certbot; `docker-compose.yml` expects a TLS-terminating reverse proxy in front of port 3000.
- A SIP PBX reachable from the server (Asterisk, Yeastar and compatible AMI endpoints are supported).

### One-click installer (Debian 12 / Ubuntu 22.04+)

The installer sets up Node.js 20, native build tools, PM2, Nginx, UFW and Certbot, then installs and starts the application in `/var/www/ckm-handler`:

```bash
sudo SERVER_DOMAIN=handler.yourdomain.com \
     ADMIN_USER=admin \
     ADMIN_PASS='YourStrongSecurePassword2026!' \
     PBX_SERVER=pbx.yourdomain.com \
     bash install-merlinsip-backend.sh
```

`install-ckm-handler.sh` is an alias for the same script. Review the script before running it and set your own domain, credentials and PBX values — the defaults in the repository are examples only.

### Manual install (Debian 12 / Ubuntu 22.04+)

```bash
# 1. Clone repository
git clone https://github.com/merlinthedev848/MSuite-Handler.git /root/MSuite-Handler
cd /root/MSuite-Handler

# 2. Copy files to the production web directory
mkdir -p /var/www/ckm-handler
cp -r /root/MSuite-Handler/* /var/www/ckm-handler/

# 3. Install dependencies and build TypeScript
cd /var/www/ckm-handler
npm install
npm run build

# 4. Launch with PM2
pm2 start dist/server.js --name "ckm-handler"
pm2 save
pm2 startup
```

For development, run `npm run dev` (ts-node) or `npm start` after building. `npm test` runs the Node test suite and `npm run lint` checks `public/admin/app.js` and `src`.

### Docker

```bash
docker compose up -d --build
```

The container listens on port 3000, persists `/data` in the named `handler_data` volume and exposes a `/api/health` healthcheck. On first boot the app generates a unique admin password in `/data/.admin_initial_pass` (and an app secret in `/data/.app_secret_key`):

```bash
docker compose exec handler cat /data/.admin_initial_pass
```

Override the example `environment` values in `docker-compose.yml` (domain, PBX, etc.) before deploying. Because the container runs as the non-root `node` user, using the named volume avoids permission failures that can occur with a freshly created host bind mount.

### Configuration

Copy `.env.example` to `.env` and adjust it. Key variables:

```ini
NODE_ENV=production
PORT=3000
SERVER_DOMAIN=handler.example.com
PUBLIC_BASE_URL=https://handler.example.com
ADMIN_USER=admin
ADMIN_PASS=
APP_SECRET_KEY=
DATA_ENCRYPTION_KEY=
DATA_DIR=./data
FIRMWARE_DIR=./firmware
PBX_SERVER=pbx.example.com
PBX_PORT=5060
PBX_TRANSPORT=udp
LICENSE_KEY=
ALLOWED_ORIGINS=
TRUST_PROXY=1
CENTRAL_HANDLER_HOST=
SMTP_ALLOW_SELF_SIGNED=false
```

- Fresh installs automatically generate a random initial admin password, write it to `.env`, and print it at the end of installation. Change it after first login from the admin dashboard.
- For manual deployments, leave `ADMIN_PASS` and `APP_SECRET_KEY` blank to let the app generate unique values and persist them under `DATA_DIR` (`.admin_initial_pass` / `.app_secret_key`).
- `ALLOWED_ORIGINS` is a comma-separated allowlist for cross-origin browser requests; leave it blank to deny them (same-origin admin UI still works).
- Set `TRUST_PROXY=1` when running behind a single Nginx/Caddy/Cloudflare hop so client IP rate limits work.
- Provisioning responses include the plaintext `sip` object MSuite SIP expects, plus a `CKM-ENC-V1` `encrypted_sip` envelope. Clients that only want the envelope send `X-CKM-Encryption: CKM-ENC-V1` on the provisioning request.
- Stock MSuite SIP builds authenticate Socket.IO chat and `/files/upload` with their built-in client token. The handler accepts that token only for active-extension chat/media access (binding the extension from the client's `sender_id`/registration fields), accepts the client's snake_case message payloads, and keeps admin auth, API keys and at-rest encryption on unique deployment secrets. Set `MSUITE_CLIENT_TOKEN` only to override the token expected from stock clients.
- The PBX is the source of truth for users, extensions and directory contacts. PBX sync is strictly read-only: it pulls extension details, directory contacts and any SIP secrets exposed by the PBX API/AMI, and never creates, rotates or overwrites accounts or secrets on the PBX.

### Nginx reverse proxy

```nginx
server {
    server_name handler.yourdomain.com;

    client_max_body_size 350M;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 86400s;
        proxy_buffering off;
    }
}
```

### Admin dashboard walkthrough

Access the dashboard at `https://handler.yourdomain.com/admin`:

1. **System overview**: live PBX socket connectivity, uptime, SQLite WAL health, enrolled extensions and real-time connectivity statistics.
2. **SIP extensions & softphones**: create extensions in one click, generate temporary **8-digit PINs** (for example `48291044`) for zero-touch softphone login, and produce customer welcome cards with deep-link setup URLs (`merlinsip://provision?code=...`).
3. **Physical IP handsets**: search and manage enrolled MAC addresses, test links and per-device profile overrides; use the Universal Profile & Firmware Explorer to compile profiles for 60+ models and download firmwares into internal storage.
4. **VoIP routers & network gateways**: track deployed sites, voice VLAN IDs and subnets, and generate router scripts for MikroTik, TP-Link, Technicolor, Cisco, DrayTek and others.
5. **Live connectivity shell**: SSE stream of device requests, registration events and firmware downloads, filterable by `SYSTEM`, `DESKPHONE`, `SOFTPHONE`, `ROUTER`, `FIRMWARE` and `SECURITY`.
6. **Softphone branding**: theme colour picker, organisation name and logo upload synchronised to all softphones.
7. **PBX & integration gateways**: PBX address, SIP transport, API key generation and Asterisk AMI extension import.
8. **GDPR retention vault**: configure retention (for example 90 days), enable automated pruning and execute Article 17 erasure with SHA-256 audit certificates.
9. **Administrator users & RBAC**: granular permissions (`manage_extensions`, `manage_handsets`, `manage_routers`, `view_shell`, `manage_branding`, `gdpr_admin`).

### Handset auto-provisioning

1. **Configure DHCP Option 66** on the office router's voice DHCP server:

   ```text
   https://handler.domain.tld/provision/
   ```

2. **Register the handset MAC** under **Physical IP Handsets** → **`+ Register Physical Handset`**: MAC address (12 hex digits), extension, brand (`yealink`, `snom`, `grandstream`, `poly`, `fanvil`, `gigaset` or `cisco`) and an optional line label.
3. **Boot or reboot the handset**. It requests its configuration from the matching endpoint:

   - **Yealink**: `GET /provision/001565a1b2c3.cfg`
   - **Snom**: `GET /provision/snom000413112233.xml`
   - **Grandstream**: `GET /provision/cfg000b82f1e2d3.xml`
   - **Poly**: `GET /provision/0004f2112233-phone.cfg`
   - **Fanvil**: `GET /provision/00a0bcf1e2d3.xml`
   - **Gigaset**: `GET /provision/0001e3112233.xml`
   - **Cisco**: `GET /provision/spa001565a1b2c3.cfg`

The server renders manufacturer-compliant configuration, applies VLAN 20 and DSCP 46 QoS, configures BLF keys, sets the phonebook URL and tells the phone to fetch firmware when required.

### Router & gateway configuration

MSuite Handler generates deployment scripts that prevent VoIP packet corruption:

- **TP-Link**: Aginet VZ230v, EX220v, VX220-G2v, Archer AX1800 (AX20/AX21/AX23), Omada SDN (ER605, ER7206, ER8411).
- **MikroTik**: RouterOS v6/v7 (`.rsc`) with FastTrack bypass and SIP helper kill.
- **Technicolor / Thomson**: Homeware 17/18/19 and OpenWrt (`.sh` UCI scripts).
- **Cisco**: IOS XE ISR 1000/4000, Small Business RV-series and Catalyst 8000 (`.cfg` MQC QoS scripts).
- **DrayTek**: Vigor 2865, 2866 and 2927 series text configs.
- **Ubiquiti**: EdgeRouter / UniFi Gateway shell commands.
- **pfSense / OPNsense**: packet filter and dnsmasq Option 66 settings.

Generate a profile under **VoIP Routers** → **`+ New Router Profile`** with site name, brand, model, voice VLAN (for example `20`) and subnet (for example `10.20.0.1/24`). The profile can be edited, downloaded or fetched on boot:

```bash
curl -sSL https://handler.domain.tld/provision/router/{id}.rsc | rsc
```

### Firmware repository

```text
/data/firmware/
├── yealink/
│   ├── T73U/
│   │   └── T73U-183.86.0.15.rom
│   ├── T74W/
│   │   └── T74W-184.86.0.15.rom
│   ├── T85W/
│   │   └── T85W-195.86.0.10.rom
│   └── T46U/
│       └── T46U-108.86.0.70.rom
├── grandstream/
│   ├── GXP2170/
│   │   └── gxp2100fw.bin
│   └── GRP2615/
│       └── grp2610fw.bin
├── snom/
│   └── D785/
│       └── snomD785-10.1.127.10-SIP-r.bin
├── tplink/
│   ├── VZ230V/
│   │   └── VZ230vv1_un_1.1.0.bin
│   └── VX220-G2V/
│       └── VX220-G2vv2.1.0.bin
└── mikrotik/
    └── HEX/
        └── routeros-7.16.1-mmips.npk
```

- **Auto-download to server**: in the Handset or Router Explorer, select a model and click **`⚡ Auto-Download to Server`**. The server fetches the stable release from the vendor, validates integrity, computes SHA-256 and stores it in the model directory.
- **Batch sync**: click **`⚡ Auto-Download All Stable Firmwares`** to queue background synchronisation across all brands.
- **Manual upload**: for vendors that require portal credentials (for example Cisco Smart Account), click **`⬆️ Upload File`** to upload a binary (up to 350 MB) directly into the model directory.
- **Device streaming**: devices fetch firmware with HTTP byte ranges (`206 Partial Content`):

  ```text
  https://handler.domain.tld/firmware/{brand}/{model}/{filename}
  https://handler.domain.tld/firmware/{brand}/{filename}
  ```

### Live connectivity shell

Open the **Device Connectivity Shell** tab, or click **`>_ Shell`** in the navigation bar to open the bottom drawer.

- **Real-time SSE stream** from `/api/admin/shell/stream`.
- **Filters**: `ALL`, `DESKPHONE`, `SOFTPHONE`, `ROUTER`, `FIRMWARE`, `SECURITY`.
- **Grep search** by IP, extension, MAC or status.
- **Export** the buffer to a `.log` file in one click.

### GDPR privacy & retention vault

| Component | Scope | Contains PII? | Retention rules |
|---|---|---|---|
| `data/system.db` | Operational hardware | **NO** | Device MACs, voice subnets, SIP usernames, hashed admin logins. |
| `data/vault/comms_vault.db` | Communications | **YES** | Encrypted chat messages, recipient IDs, address book entries. |
| `data/vault/uploads/` | Media vault | **YES** | Voice notes, attachments and call logs with UUID filenames. |

**Right to erasure (Article 17)**

1. In Admin Portal → **GDPR Vault**, enter the target extension (for example `101`).
2. Click **Execute Right to Erasure**.
3. All chat messages, contacts and media files associated with that extension are deleted.
4. A tamper-proof **SHA-256 cryptographic audit certificate** is stored in the audit trail.

### REST API reference

| Endpoint | Method | Auth | Description |
|---|---|---|---|
| `/api/health` | GET | None | Server health and uptime probe |
| `/provision/:filename` | GET | None | Hardware deskphone dynamic configuration boot |
| `/firmware/:brand/:model/:filename` | GET | None | Internal model firmware binary download (supports byte ranges) |
| `/provision/router/:identifier` | GET | None | Router deployment script bootstrap fetch |
| `/phonebook/yealink.xml` | GET | None | Yealink XML corporate phonebook |
| `/phonebook/grandstream.xml` | GET | None | Grandstream XML corporate phonebook |
| `/phonebook/fanvil.xml` | GET | None | Fanvil XML corporate phonebook |
| `/api/v1/contacts` | GET | None | JSON corporate directory for softphones |
| `/sip/provision/:code` | POST | None | Softphone 8-digit PIN provisioning |
| `/api/v1/config/sync` | GET | None | 10-minute softphone dynamic config sync |
| `/api/admin/catalogs` | GET | None | Metadata catalog of supported handsets and routers |
| `/api/admin/catalogs/preview` | POST | None | Dynamic profile and firmware preview compiler |
| `/api/admin/firmware/status` | GET | Admin | Status of the internal firmware model directory cache |
| `/api/admin/firmware/download` | POST | Admin | Trigger auto-download for a specific model |
| `/api/admin/firmware/sync-all` | POST | Admin | Batch auto-download all stable vendor firmwares |
| `/api/admin/firmware/upload` | POST | Admin | Upload a firmware binary into the model directory |
| `/api/admin/firmware/:brand/:model` | DELETE | Admin | Purge a local firmware binary from disk |
| `/api/admin/shell/stream` | GET | Admin | Live Server-Sent Events (SSE) telemetry stream |
| `/api/admin/shell/history` | GET | Admin | Retrieve recent in-memory connectivity log history |
| `/api/admin/handsets` | GET | Admin | List registered physical handsets |
| `/api/admin/routers` | GET | Admin | List site routers and gateways |
| `/api/v1/gdpr/user/:ext` | DELETE | Admin | GDPR Article 17 right-to-erasure execution |

### Maintenance & update commands

Update the VPS installation from the repository, rebuild and restart PM2:

### Updating with `ckm-update` (MSuite Nexus)
`MSuite-Handler` ships with [`bin/ckm-update`](bin/ckm-update) (wired via `package.json` `"bin": { "ckm-update": "./bin/ckm-update" }` and symlinked to `/usr/local/bin/ckm-update` by [`update.sh`](update.sh) and [`install-merlinsip-backend.sh`](install-merlinsip-backend.sh)). It downloads release archives from MSuite Nexus, verifies `tar -tzf` integrity and optional SHA-256 checksums, creates a rollback backup, preserves `.env`, `data/`, `uploads/`, `*.db`, `*.sqlite`, `*.log`, and `node_modules/`, pauses the service, installs dependencies only when `package-lock.json` changes (low-RAM, timeout protected), builds TypeScript, and restarts active `pm2` (using `ecosystem.config.js` memory limits), `systemd`, or `docker compose` services. A failed build, restart, or health check restores the previous files and service automatically.

```bash
# Using MSUITE_NEXUS_KEY from .env or environment
ckm-update

# Preview planned update steps without modifying files
./bin/ckm-update --dry-run

# Override ref, app directory, or Nexus token
./bin/ckm-update --app-dir /var/www/ckm-handler --ref main --nexus-key <token>
```

| Variable / Flag | Default | Description |
| --- | --- | --- |
| `MSUITE_NEXUS_URL` / `--nexus-url` | *(required)* | MSuite Nexus base URL. Set `MSUITE_NEXUS_URL` in `.env`, export it, or pass `--nexus-url`. |
| `MSUITE_NEXUS_KEY` / `--nexus-key` | *(required)* | Bearer token for MSuite Nexus (read from `.env`, env var, or CLI flag). |
| `MSUITE_NEXUS_REF` / `--ref` / `--branch` | `main` | Git branch, tag, or commit ref to download. |
| `MSUITE_APP_DIR` / `--app-dir` | Repo root or `/var/www/ckm-handler` | Target application directory. |
| `MSUITE_NEXUS_CHECKSUM` / `--checksum` | `X-MSuite-Checksum` header | Optional SHA-256 hex digest to verify the downloaded archive. |
| `MSUITE_HEALTH_URL` / `--health-url` | `http://127.0.0.1:${PORT}/api/health` after restart | Post-restart health check URL. If unset, the local health endpoint is checked; failure triggers rollback. |

`update-ckm` and `update-ckm-handler` are aliases. The script pulls the latest archive, preserves `data/` and `.env`, pauses the service before syncing/building, runs dependency install only when the lockfile changes, builds TypeScript, restarts the PM2 process with memory limits, and verifies `/api/health`.

```bash
# Check status and logs
pm2 status ckm-handler
pm2 logs ckm-handler --lines 100

# SQLite WAL-safe online backup
sqlite3 /var/www/ckm-handler/data/system.db ".backup '/var/backups/system_$(date +%F).db'"
sqlite3 /var/www/ckm-handler/data/vault/comms_vault.db ".backup '/var/backups/vault_$(date +%F).db'"
```

### Softphone presence integrations

MSuite SIP can publish a user's presence over the authenticated Socket.IO connection. Connect with the user's `extension` and either valid SIP `password` credentials or the configured shared app `token`, then emit:

```js
socket.emit('presence_update', { status: 'busy', note: 'On a call' }, (result) => {
  console.log(result); // { success: true }
});
```

Supported states are `available`, `busy`, `away`, `dnd` and `offline`. The server stores the latest state in `extension_presence` and broadcasts `presence_changed` to connected Socket.IO clients. When the last authenticated SIP connection for an extension disconnects, the server publishes `offline`.

To notify other applications, create an outbound webhook subscription for the `presence.changed` event in the admin portal. Each signed webhook contains the extension, status, optional note and update time in its `data` object. Subscribers can match the extension against the users they list. Presence events are sent only when the state or note changes.

## Tech stack

- **Runtime**: Node.js 20+ (Node 22 in the container), TypeScript, Express 5.
- **Data**: SQLite via `better-sqlite3` — `system.db` and `vault/comms_vault.db` in WAL mode.
- **Realtime**: Socket.IO and Server-Sent Events.
- **Files**: Multer uploads and a model-structured firmware store.
- **Deployment**: PM2 + Nginx/Certbot installer, or Docker Compose.

## Project structure

```text
src/                TypeScript server, provisioning engines and API routes
public/admin/       Admin dashboard (index.html, app.js, style.css)
public/pin/         Softphone PIN provisioning UI
test/               Node test suite
docs/               Encryption specification
data/               Runtime databases, firmware and vault uploads (created at runtime)
Dockerfile          Multi-stage production image
docker-compose.yml  Single-service deployment with a persistent data volume
install-merlinsip-backend.sh  Debian/Ubuntu one-click installer
update.sh           In-place updater (also installed as ckm-update)
```
