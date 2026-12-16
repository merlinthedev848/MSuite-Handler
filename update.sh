#!/usr/bin/env bash
# ==============================================================================
# CKM Handler Quick-Updater for Debian 12 / Ubuntu VPS
# Downloads latest code from MSuite Nexus, builds TypeScript, and restarts PM2.
# Preserves /var/www/ckm-handler/data/ (SQLite databases) and .env.
# ==============================================================================

set -euo pipefail

REPO_DIR="/root/MSuite-Handler"
APP_DIR="/var/www/ckm-handler"
BRANCH="${GIT_BRANCH:-main}"
NEXUS_REPO="merlinthedev848/MSuite-Handler"

# Load Nexus settings from existing .env if not already in environment
if [ -f "${APP_DIR}/.env" ]; then
  if [ -z "${MSUITE_NEXUS_URL:-}" ]; then
    MSUITE_NEXUS_URL=$(grep -E '^MSUITE_NEXUS_URL=' "${APP_DIR}/.env" | tail -n 1 | cut -d= -f2- | tr -d ' "' || true)
  fi
  if [ -z "${MSUITE_NEXUS_KEY:-}" ]; then
    MSUITE_NEXUS_KEY=$(grep -E '^MSUITE_NEXUS_KEY=' "${APP_DIR}/.env" | tail -n 1 | cut -d= -f2- | tr -d ' "' || true)
  fi
fi

MSUITE_NEXUS_URL="${MSUITE_NEXUS_URL:-https://nexus.chriskendall.media}"
MSUITE_NEXUS_KEY="${MSUITE_NEXUS_KEY:-}"

while [[ "$#" -gt 0 ]]; do
  case "$1" in
    --nexus-url) MSUITE_NEXUS_URL="$2"; shift 2 ;;
    --nexus-key) MSUITE_NEXUS_KEY="$2"; shift 2 ;;
    --branch|--ref) BRANCH="$2"; shift 2 ;;
    *) shift ;;
  esac
done
MSUITE_NEXUS_URL="${MSUITE_NEXUS_URL%/}"

if [ -z "${MSUITE_NEXUS_KEY}" ]; then
  echo "[-] MSUITE_NEXUS_KEY is required to download MSuite-Handler from MSuite Nexus (${MSUITE_NEXUS_URL})." >&2
  echo "    Set MSUITE_NEXUS_KEY in ${APP_DIR}/.env, export it, or pass --nexus-key <key>." >&2
  exit 1
fi

echo "=============================================================================="
echo "[*] Updating CKM Handler from MSuite Nexus (${MSUITE_NEXUS_URL}, Branch: ${BRANCH})..."
echo "=============================================================================="

TMP_ARCHIVE=$(mktemp /tmp/msuite-handler-XXXXXX.tar.gz)
trap 'rm -f "${TMP_ARCHIVE}"' EXIT

echo "[*] Downloading MSuite-Handler (${BRANCH}) archive from MSuite Nexus..."
curl -fsSL \
  -H "Authorization: Bearer ${MSUITE_NEXUS_KEY}" \
  -H "User-Agent: MSuite-Handler-Updater/1.0" \
  -H "X-MSuite-Service: MSuite-Handler" \
  -H "X-MSuite-Host: $(hostname 2>/dev/null || echo unknown)" \
  -H "X-MSuite-Version: $(node -p "require('${APP_DIR}/package.json').version" 2>/dev/null || echo "${BRANCH}")" \
  "${MSUITE_NEXUS_URL}/v1/repos/${NEXUS_REPO}/archive?ref=${BRANCH}&format=tar" \
  -o "${TMP_ARCHIVE}"

echo "[*] Verifying tar archive integrity..."
tar -tzf "${TMP_ARCHIVE}" >/dev/null

rm -rf "${REPO_DIR}"
mkdir -p "${REPO_DIR}"
tar -xzf "${TMP_ARCHIVE}" --strip-components=1 -C "${REPO_DIR}"

echo "[*] Syncing updated source files, templates, and admin dashboard..."
mkdir -p "${APP_DIR}"
rm -rf "${APP_DIR}/src" "${APP_DIR}/public"
cp -r "${REPO_DIR}/src" "${APP_DIR}/"
cp -r "${REPO_DIR}/public" "${APP_DIR}/"
cp -r "${REPO_DIR}/bin" "${APP_DIR}/" 2>/dev/null || true
cp -r "${REPO_DIR}/test" "${APP_DIR}/" 2>/dev/null || true
cp "${REPO_DIR}/package.json" "${APP_DIR}/"
cp "${REPO_DIR}/package-lock.json" "${APP_DIR}/" 2>/dev/null || true
cp "${REPO_DIR}/tsconfig.json" "${APP_DIR}/"
cp "${REPO_DIR}/update.sh" "${APP_DIR}/update.sh"
chmod +x "${APP_DIR}/update.sh" "${APP_DIR}/bin/ckm-update" 2>/dev/null || true
ln -sfn "${APP_DIR}/bin/ckm-update" /usr/local/bin/ckm-update 2>/dev/null || true
ln -sfn "${APP_DIR}/update.sh" /usr/local/bin/update-ckm 2>/dev/null || true
ln -sfn "${APP_DIR}/update.sh" /usr/local/bin/update-ckm-handler 2>/dev/null || true

cd "${APP_DIR}"
echo "[*] Synchronizing dependencies..."
npm install --no-audit

echo "[*] Building application with TypeScript..."
npm run build

echo "[*] Restarting PM2 process..."
if command -v pm2 >/dev/null 2>&1; then
  pm2 restart ckm-handler --update-env 2>/dev/null || pm2 restart all 2>/dev/null || pm2 start dist/server.js --name ckm-handler --cwd "${APP_DIR}"
  pm2 save 2>/dev/null || true
elif systemctl is-active --quiet ckm-handler 2>/dev/null; then
  systemctl restart ckm-handler 2>/dev/null || true
fi

echo "=============================================================================="
echo "[+] CKM Handler successfully updated & restarted!"
echo "    Visit: https://handler.chriskendall.media/admin"
echo "    Future updates: run 'ckm-update' or 'update-ckm'"
echo "=============================================================================="
