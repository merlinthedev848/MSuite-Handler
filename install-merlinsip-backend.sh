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
SERVER_DOMAIN="${SERVER_DOMAIN:-handler.chriskendall.media}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-ChangeMeImmediately123!}"
APP_SECRET="${APP_SECRET:-UClDFZpFu1gj7I8oGmKVsOvzGTqSFwq3jpcgLoC2ApmkyZTjpq1ftIZmJ5EMoshE}"
PBX_SERVER="${PBX_SERVER:-pbx.chriskendall.media}"
PBX_PORT="${PBX_PORT:-5060}"
PBX_TRANSPORT="${PBX_TRANSPORT:-UDP}"
LICENSE_KEY="${LICENSE_KEY:-MANAGED-STANDARD}"
GIT_BRANCH="${GIT_BRANCH:-main}"
MSUITE_NEXUS_URL="${MSUITE_NEXUS_URL:-https://nexus.chriskendall.media}"
MSUITE_NEXUS_KEY="${MSUITE_NEXUS_KEY:-}"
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
# Stop existing PM2 instance if running
pm2 delete ckm-handler >/dev/null 2>&1 || true
pm2 delete merlinsip-backend >/dev/null 2>&1 || true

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
  cp "${SCRIPT_DIR}/update.sh" "${APP_DIR}/update.sh" 2>/dev/null || true
else
  if [ -z "${MSUITE_NEXUS_KEY}" ]; then
    echo "[-] MSUITE_NEXUS_KEY is required to download MSuite-Handler from MSuite Nexus (${MSUITE_NEXUS_URL})." >&2
    echo "    Set MSUITE_NEXUS_KEY or pass --nexus-key <key>." >&2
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
if [ ! -f "${ENV_FILE}" ]; then
  echo "[*] Generating production .env file..."
  cat << EOF > "${ENV_FILE}"
NODE_ENV=production
PORT=${APP_PORT}
SERVER_DOMAIN=${SERVER_DOMAIN}
ADMIN_USER=${ADMIN_USER}
ADMIN_PASS=${ADMIN_PASS}
APP_SECRET_KEY=${APP_SECRET}
PBX_SERVER=${PBX_SERVER}
PBX_PORT=${PBX_PORT}
PBX_TRANSPORT=${PBX_TRANSPORT}
LICENSE_KEY=${LICENSE_KEY}
DATA_DIR=${APP_DIR}/data
MSUITE_NEXUS_URL=${MSUITE_NEXUS_URL}
MSUITE_NEXUS_KEY=${MSUITE_NEXUS_KEY}
EOF
else
  # Ensure PORT in existing .env strictly matches APP_PORT for Nginx upstream
  if grep -q "^PORT=" "${ENV_FILE}"; then
    sed -i "s/^PORT=.*/PORT=${APP_PORT}/" "${ENV_FILE}"
  else
    echo "PORT=${APP_PORT}" >> "${ENV_FILE}"
  fi
fi

echo "[*] Step 3: Installing npm dependencies & compiling TypeScript..."
cd "${APP_DIR}"
npm install
npm run build

echo "[*] Step 4: Configuring PM2 auto-restart and systemd daemon..."
fuser -k "${APP_PORT}/tcp" >/dev/null 2>&1 || true
if pm2 describe ckm-handler >/dev/null 2>&1; then
  pm2 restart ckm-handler --update-env
else
  pm2 start dist/server.js --name ckm-handler --cwd "${APP_DIR}"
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

echo ""
echo "=============================================================================="
echo "✅ CKM Handler Successfully Installed & Active on Debian 12!"
echo "   - Status: Active on 127.0.0.1:${APP_PORT} (PM2: 'ckm-handler')"
echo "   - Admin Portal: http://${SERVER_DOMAIN}/admin (or http://<SERVER_IP>/admin)"
echo "   - Admin Username: ${ADMIN_USER}"
echo "   - Admin Password: ${ADMIN_PASS}"
echo "   - Operational DB: ${APP_DIR}/data/system.db (WAL mode)"
echo "   - GDPR Vault DB:  ${APP_DIR}/data/vault/comms_vault.db (WAL mode)"
echo "   - Storage Vault:  ${APP_DIR}/data/vault/uploads"
if [ "${SSL_EXISTS}" = false ]; then
  echo ""
  echo "💡 To obtain free SSL with Let's Encrypt, run:"
  echo "   certbot --nginx -d ${SERVER_DOMAIN}"
fi
echo "=============================================================================="
