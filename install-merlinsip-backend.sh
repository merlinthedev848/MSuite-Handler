#!/usr/bin/env bash
# ==============================================================================
# CKM Handler & MerlinSIP Unified Backend: Clean-Slate One-Click Installer
# Supported OS: Debian 12 (Bookworm) / Ubuntu 22.04+
# Sets up:
#  - Node.js 20 LTS & native build tools for SQLite
#  - CKM Handler (Express, Socket.IO, dual SQLite WAL databases, Admin Portal)
#  - PM2 daemon with systemd persistent service
#  - Nginx reverse proxy with WebSocket support & 50MB uploads
#  - UFW firewall rules & Certbot SSL setup
# ==============================================================================

set -euo pipefail

# Ensure running as root
if [ "$(id -u)" -ne 0 ]; then
  echo "[-] This installer must be run as root (or via sudo)." >&2
  exit 1
fi

APP_DIR="/var/www/ckm-handler"
LEGACY_DIR="/var/www/merlinsip-backend"
APP_USER="root"
APP_PORT=3000
SERVER_DOMAIN="${SERVER_DOMAIN:-}"
PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-}"
ADMIN_USER="${ADMIN_USER:-admin}"
# Leave blank to let the app generate and persist unique secrets under DATA_DIR.
ADMIN_PASS="${ADMIN_PASS:-}"
APP_SECRET="${APP_SECRET:-}"
DATA_ENCRYPTION_KEY="${DATA_ENCRYPTION_KEY:-}"
ALLOWED_ORIGINS="${ALLOWED_ORIGINS:-}"
TRUST_PROXY="${TRUST_PROXY:-1}"
PBX_SERVER="${PBX_SERVER:-}"
PBX_PORT="${PBX_PORT:-5060}"
PBX_TRANSPORT="${PBX_TRANSPORT:-UDP}"
LICENSE_KEY="${LICENSE_KEY:-}"
SMTP_ALLOW_SELF_SIGNED="${SMTP_ALLOW_SELF_SIGNED:-false}"
ALLOW_PLAINTEXT_PIN_RESPONSE="${ALLOW_PLAINTEXT_PIN_RESPONSE:-false}"
ALLOW_INSECURE_PIN_HTTP="${ALLOW_INSECURE_PIN_HTTP:-false}"
GIT_BRANCH="${GIT_BRANCH:-main}"
MSUITE_NEXUS_URL="${MSUITE_NEXUS_URL:-}"
MSUITE_NEXUS_KEY="${MSUITE_NEXUS_KEY:-}"
MSUITE_HEALTH_URL="${MSUITE_HEALTH_URL:-}"
NEXUS_REPO="merlinthedev848/MSuite-Handler"

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --nexus-url) MSUITE_NEXUS_URL="$2"; shift 2 ;;
    --nexus-key) MSUITE_NEXUS_KEY="$2"; shift 2 ;;
    --branch|--ref) GIT_BRANCH="$2"; shift 2 ;;
    *) shift ;;
  esac
done
MSUITE_NEXUS_URL="${MSUITE_NEXUS_URL%/}"

# The public domain is required (Nginx server_name and TLS). Ask for it when
# it was not supplied. /dev/tty is used so a piped script is never consumed as input.
if [ -z "${SERVER_DOMAIN}" ]; then
  read -r -p "Public domain for the handler (e.g. handler.example.com): " SERVER_DOMAIN </dev/tty || SERVER_DOMAIN=""
fi
if [ -z "${SERVER_DOMAIN}" ]; then
  echo "[-] SERVER_DOMAIN is required. Export it before running the installer (SERVER_DOMAIN=handler.example.com bash $0)." >&2
  exit 1
fi
PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-https://${SERVER_DOMAIN}}"

echo "=============================================================================="
echo "🚀 Starting CKM Handler One-Click Installation on Debian 12"
echo "   Domain:       ${SERVER_DOMAIN}"
echo "   Port:         ${APP_PORT}"
echo "   Admin User:   ${ADMIN_USER}"
echo "   Git Branch:   ${GIT_BRANCH}"
echo "=============================================================================="

echo "[*] Step 1: Updating system packages and installing prerequisites..."
apt-get update -y
apt-get install -y curl git gnupg build-essential python3 make g++ nginx certbot python3-certbot-nginx ufw sqlite3

# Install Node.js 20 LTS via NodeSource if not already present or if version < 20
NEED_NODE=false
if ! command -v node >/dev/null 2>&1; then
  NEED_NODE=true
else
  CURRENT_NODE_VER=$(node -v | cut -d'.' -f1 | tr -d 'v')
  if [ "$CURRENT_NODE_VER" -lt 20 ]; then
    NEED_NODE=true
  fi
fi

if [ "$NEED_NODE" = true ]; then
  echo "[*] Installing Node.js 20 LTS from NodeSource..."
  curl -fsSL https://deb.nodesource.com/setup_20.x | bash -
  apt-get install -y nodejs
fi

echo "[*] Node.js version: $(node -v)"
echo "[*] npm version: $(npm -v)"

# Install PM2 globally if missing
if ! command -v pm2 >/dev/null 2>&1; then
  echo "[*] Installing PM2 process manager globally..."
  npm install -g pm2
fi

echo "[*] Step 2: Preparing application files..."
# Stop existing PM2 instances if running (including legacy names)
for pm2_name in ckm-handler MSuite-Handler msuite-handler merlinsip-backend; do
  pm2 delete "${pm2_name}" >/dev/null 2>&1 || true
done

mkdir -p "${APP_DIR}"

# Check if we are running inside the repository directory containing ckm-handler/
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
fi
if [ -n "${SCRIPT_DIR}" ] && [ -d "${SCRIPT_DIR}/src" ]; then
  echo "[*] Found local MSuite-Handler source at ${SCRIPT_DIR}. Copying..."
  cp -r "${SCRIPT_DIR}/src" "${SCRIPT_DIR}/public" "${APP_DIR}/"
  cp -r "${SCRIPT_DIR}/bin" "${APP_DIR}/" 2>/dev/null || true
  cp -r "${SCRIPT_DIR}/test" "${APP_DIR}/" 2>/dev/null || true
  cp "${SCRIPT_DIR}/package.json" "${SCRIPT_DIR}/tsconfig.json" "${APP_DIR}/"
  cp "${SCRIPT_DIR}/package-lock.json" "${APP_DIR}/" 2>/dev/null || true
  cp "${SCRIPT_DIR}/ecosystem.config.js" "${APP_DIR}/" 2>/dev/null || true
  cp "${SCRIPT_DIR}/update.sh" "${APP_DIR}/update.sh" 2>/dev/null || true
else
  if [ -z "${MSUITE_NEXUS_KEY}" ]; then
    echo "[-] MSUITE_NEXUS_KEY is required to download MSuite-Handler from MSuite Nexus (${MSUITE_NEXUS_URL:-not set})." >&2
    echo "    Set MSUITE_NEXUS_KEY or pass --nexus-key <key>." >&2
    exit 1
  fi
  if [ -z "${MSUITE_NEXUS_URL}" ]; then
    echo "[-] MSUITE_NEXUS_URL is required to download MSuite-Handler from MSuite Nexus." >&2
    echo "    Export MSUITE_NEXUS_URL or pass --nexus-url <url>." >&2
    exit 1
  fi
  echo "[*] Downloading latest MSuite-Handler (${GIT_BRANCH}) from MSuite Nexus (${MSUITE_NEXUS_URL})..."
  TEMP_REPO=$(mktemp -d)
  TEMP_ARCHIVE=$(mktemp /tmp/msuite-handler-install-XXXXXX.tar.gz)
  curl -fsSL \
    -H "Authorization: Bearer ${MSUITE_NEXUS_KEY}" \
    -H "User-Agent: MSuite-Handler-Installer/1.0" \
    -H "X-MSuite-Service: MSuite-Handler" \
    -H "X-MSuite-Host: $(hostname 2>/dev/null || echo unknown)" \
    -H "X-MSuite-Version: ${GIT_BRANCH}" \
    "${MSUITE_NEXUS_URL}/v1/repos/${NEXUS_REPO}/archive?ref=${GIT_BRANCH}&format=tar" \
    -o "${TEMP_ARCHIVE}"
  tar -xzf "${TEMP_ARCHIVE}" --strip-components=1 -C "${TEMP_REPO}"
  rm -f "${TEMP_ARCHIVE}"
  cp -r "${TEMP_REPO}/src" "${TEMP_REPO}/public" "${APP_DIR}/"
  cp -r "${TEMP_REPO}/bin" "${APP_DIR}/" 2>/dev/null || true
  cp -r "${TEMP_REPO}/test" "${APP_DIR}/" 2>/dev/null || true
  cp "${TEMP_REPO}/package.json" "${TEMP_REPO}/tsconfig.json" "${APP_DIR}/"
  cp "${TEMP_REPO}/package-lock.json" "${APP_DIR}/" 2>/dev/null || true
  cp "${TEMP_REPO}/ecosystem.config.js" "${APP_DIR}/" 2>/dev/null || true
  cp "${TEMP_REPO}/update.sh" "${APP_DIR}/update.sh" 2>/dev/null || true
  rm -rf "${TEMP_REPO}"
fi

# Set executable permission and install global update commands
chmod +x "${APP_DIR}/update.sh" "${APP_DIR}/bin/ckm-update" 2>/dev/null || true
ln -sfn "${APP_DIR}/bin/ckm-update" /usr/local/bin/ckm-update 2>/dev/null || true
ln -sfn "${APP_DIR}/update.sh" /usr/local/bin/update-ckm 2>/dev/null || true
ln -sfn "${APP_DIR}/update.sh" /usr/local/bin/update-ckm-handler 2>/dev/null || true

# Create backwards compatibility symlink for legacy paths
mkdir -p "$(dirname "${LEGACY_DIR}")"
ln -sfn "${APP_DIR}" "${LEGACY_DIR}"

# Ensure data directories exist
mkdir -p "${APP_DIR}/data/vault/uploads"

# Create / update .env
ENV_FILE="${APP_DIR}/.env"
ENV_CREATED=false
ADMIN_PASS_GENERATED=false
set_env_if_missing() {
  local key="$1" value="$2"
  if ! grep -q "^${key}=" "${ENV_FILE}"; then
    if [ -s "${ENV_FILE}" ] && [ -n "$(tail -c 1 "${ENV_FILE}" 2>/dev/null || true)" ]; then
      printf '\n' >> "${ENV_FILE}"
    fi
    printf '%s=%s\n' "${key}" "${value}" >> "${ENV_FILE}"
  fi
}
if [ ! -f "${ENV_FILE}" ]; then
  ENV_CREATED=true
  if [ -z "${ADMIN_PASS}" ]; then
    # Generate an unambiguous alphanumeric password safe for .env and easy to copy.
    ADMIN_PASS="$(node -e "const crypto=require('crypto');const chars='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';const bytes=crypto.randomBytes(20);let out='';for(const b of bytes)out+=chars[b%chars.length];process.stdout.write(out);")"
    if [ -z "${ADMIN_PASS}" ]; then
      echo "[-] Failed to generate an initial admin password." >&2
      exit 1
    fi
    ADMIN_PASS_GENERATED=true
  fi
  echo "[*] Generating production .env file (unique app secret will be created on first boot)..."
  cat << EOF > "${ENV_FILE}"
NODE_ENV=production
PORT=${APP_PORT}
SERVER_DOMAIN=${SERVER_DOMAIN}
PUBLIC_BASE_URL=${PUBLIC_BASE_URL}
ADMIN_USER=${ADMIN_USER}
ADMIN_PASS=${ADMIN_PASS}
APP_SECRET_KEY=${APP_SECRET}
DATA_ENCRYPTION_KEY=${DATA_ENCRYPTION_KEY}
ALLOWED_ORIGINS=${ALLOWED_ORIGINS}
TRUST_PROXY=${TRUST_PROXY}
DATA_DIR=${APP_DIR}/data
FIRMWARE_DIR=${APP_DIR}/data/firmware
LICENSE_KEY=${LICENSE_KEY}
PBX_SERVER=${PBX_SERVER}
PBX_PORT=${PBX_PORT}
PBX_TRANSPORT=${PBX_TRANSPORT}
SMTP_ALLOW_SELF_SIGNED=${SMTP_ALLOW_SELF_SIGNED}
ALLOW_PLAINTEXT_PIN_RESPONSE=${ALLOW_PLAINTEXT_PIN_RESPONSE}
ALLOW_INSECURE_PIN_HTTP=${ALLOW_INSECURE_PIN_HTTP}
MSUITE_NEXUS_URL=${MSUITE_NEXUS_URL}
MSUITE_NEXUS_KEY=${MSUITE_NEXUS_KEY}
MSUITE_NEXUS_REF=${GIT_BRANCH}
MSUITE_HEALTH_URL=${MSUITE_HEALTH_URL}
EOF
else
  # Ensure PORT in existing .env strictly matches APP_PORT for Nginx upstream
  if grep -q "^PORT=" "${ENV_FILE}"; then
    sed -i "s/^PORT=.*/PORT=${APP_PORT}/" "${ENV_FILE}"
  else
    echo "PORT=${APP_PORT}" >> "${ENV_FILE}"
  fi
  # Add newer safe defaults only when missing; never overwrite operator settings.
  set_env_if_missing TRUST_PROXY "${TRUST_PROXY}"
  set_env_if_missing SMTP_ALLOW_SELF_SIGNED "${SMTP_ALLOW_SELF_SIGNED}"
  set_env_if_missing ALLOW_PLAINTEXT_PIN_RESPONSE "${ALLOW_PLAINTEXT_PIN_RESPONSE}"
  set_env_if_missing ALLOW_INSECURE_PIN_HTTP "${ALLOW_INSECURE_PIN_HTTP}"
  if [ -n "${MSUITE_NEXUS_URL}" ]; then
    set_env_if_missing MSUITE_NEXUS_URL "${MSUITE_NEXUS_URL}"
  fi
  if [ -n "${MSUITE_NEXUS_KEY}" ]; then
    set_env_if_missing MSUITE_NEXUS_KEY "${MSUITE_NEXUS_KEY}"
  fi
  if [ -n "${GIT_BRANCH}" ]; then
    set_env_if_missing MSUITE_NEXUS_REF "${GIT_BRANCH}"
  fi
fi
chmod 600 "${ENV_FILE}" 2>/dev/null || true

echo "[*] Step 3: Installing npm dependencies & compiling TypeScript..."
cd "${APP_DIR}"
export NODE_OPTIONS="--max-old-space-size=384"
export MAKEFLAGS="-j1"
export UV_THREADPOOL_SIZE=1
if [ -f "${APP_DIR}/package-lock.json" ]; then
  npm ci --include=dev --no-audit --no-fund --prefer-offline --maxsockets=2
else
  npm install --include=dev --no-audit --no-fund --prefer-offline --maxsockets=2
fi
npm run build
unset NODE_OPTIONS MAKEFLAGS UV_THREADPOOL_SIZE

echo "[*] Step 4: Configuring PM2 auto-restart and systemd daemon..."
fuser -k "${APP_PORT}/tcp" >/dev/null 2>&1 || true
if [ -f "${APP_DIR}/ecosystem.config.js" ]; then
  pm2 start "${APP_DIR}/ecosystem.config.js" --update-env
else
  pm2 start dist/server.js --name ckm-handler --cwd "${APP_DIR}" --max-memory-restart 384M --node-args="--max-old-space-size=320"
fi
pm2 save
pm2 startup systemd -u "${APP_USER}" --hp "/root" >/dev/null 2>&1 || true

echo "[*] Step 5: Configuring Nginx reverse proxy with WebSocket & SSL support..."
cat << 'EOF' > /etc/nginx/conf.d/websocket_map.conf
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
EOF

SSL_EXISTS=false
if [ -f "/etc/letsencrypt/live/${SERVER_DOMAIN}/fullchain.pem" ]; then
  SSL_EXISTS=true
fi

if [ "${SSL_EXISTS}" = true ]; then
  echo "[*] Existing SSL certificate found for ${SERVER_DOMAIN}. Configuring HTTPS/WSS block..."
  cat << EOF > "/etc/nginx/sites-available/${SERVER_DOMAIN}"
server {
    listen 80;
    listen [::]:80;
    server_name ${SERVER_DOMAIN};
    return 301 https://\$host\$request_uri;
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name ${SERVER_DOMAIN};

    ssl_certificate /etc/letsencrypt/live/${SERVER_DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${SERVER_DOMAIN}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;

    client_max_body_size 50M;

    location / {
        proxy_pass http://127.0.0.1:${APP_PORT};
        proxy_http_version 1.1;

        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;

        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
        proxy_buffering off;
    }
}
EOF
else
  echo "[*] Configuring HTTP block for ${SERVER_DOMAIN}..."
  cat << EOF > "/etc/nginx/sites-available/${SERVER_DOMAIN}"
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name ${SERVER_DOMAIN} _;

    client_max_body_size 50M;

    location / {
        proxy_pass http://127.0.0.1:${APP_PORT};
        proxy_http_version 1.1;

        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;

        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;

        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
        proxy_buffering off;
    }
}
EOF
fi

ln -sf "/etc/nginx/sites-available/${SERVER_DOMAIN}" "/etc/nginx/sites-enabled/"
rm -f /etc/nginx/sites-enabled/default || true

nginx -t
systemctl reload nginx

echo "[*] Step 6: Configuring UFW firewall rules..."
if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp || true
  ufw allow 80/tcp || true
  ufw allow 443/tcp || true
  echo "y" | ufw enable || true
fi

echo "[*] Step 7: Verifying service health..."
HEALTH_STATUS="FAIL"
for i in {1..15}; do
  HEALTH_STATUS=$(curl -s --max-time 2 "http://127.0.0.1:${APP_PORT}/api/health" || echo "FAIL")
  if [[ "$HEALTH_STATUS" == *"ok"* ]]; then
    break
  fi
  sleep 1
done
if [[ "$HEALTH_STATUS" != *"ok"* ]]; then
  echo "[-] Local service health check failed." >&2
  echo "[-] Showing recent logs from PM2:" >&2
  pm2 logs ckm-handler --lines 25 --nostream >&2 || true
  exit 1
fi

DISPLAY_ADMIN_PASS="${ADMIN_PASS}"
if [ -z "${DISPLAY_ADMIN_PASS}" ] && [ -f "${APP_DIR}/data/.admin_initial_pass" ]; then
  DISPLAY_ADMIN_PASS="$(cat "${APP_DIR}/data/.admin_initial_pass" 2>/dev/null || true)"
fi

echo ""
echo "=============================================================================="
echo "✅ CKM Handler Successfully Installed & Active on Debian 12!"
echo "   - Status: Active on 127.0.0.1:${APP_PORT} (PM2: 'ckm-handler')"
echo "   - Admin Portal: http://${SERVER_DOMAIN}/admin (or http://<SERVER_IP>/admin)"
echo "   - Admin Username: ${ADMIN_USER}"
if [ "${ADMIN_PASS_GENERATED}" = true ]; then
  echo "   - Admin Password (generated): ${DISPLAY_ADMIN_PASS}"
  echo "     Change this after first login from the admin dashboard."
elif [ -n "${DISPLAY_ADMIN_PASS}" ]; then
  echo "   - Admin Password: ${DISPLAY_ADMIN_PASS}"
elif [ "${ENV_CREATED}" = true ]; then
  echo "   - Admin Password: see ${APP_DIR}/data/.admin_initial_pass"
else
  echo "   - Admin Password: see existing ADMIN_PASS in ${ENV_FILE} or ${APP_DIR}/data/.admin_initial_pass"
fi
echo "   - Operational DB: ${APP_DIR}/data/system.db (WAL mode)"
echo "   - GDPR Vault DB:  ${APP_DIR}/data/vault/comms_vault.db (WAL mode)"
echo "   - Storage Vault:  ${APP_DIR}/data/vault/uploads"
if [ "${SSL_EXISTS}" = false ]; then
  echo ""
  echo "💡 To obtain free SSL with Let's Encrypt, run:"
  echo "   certbot --nginx -d ${SERVER_DOMAIN}"
fi
echo "=============================================================================="
