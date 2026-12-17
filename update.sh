#!/usr/bin/env bash
# ==============================================================================
# CKM Handler Updater Wrapper
# Delegates to bin/ckm-update while preserving update.sh, update-ckm, and
# update-ckm-handler entrypoints and flags.
# ==============================================================================

set -euo pipefail

SCRIPT_SOURCE="${BASH_SOURCE[0]}"
SYMLINK_HOPS=0
while [ -L "${SCRIPT_SOURCE}" ] && [ "${SYMLINK_HOPS}" -lt 10 ]; do
  SYMLINK_HOPS=$((SYMLINK_HOPS + 1))
  SCRIPT_DIR="$(cd -P "$(dirname "${SCRIPT_SOURCE}")" && pwd)"
  NEXT_SOURCE="$(readlink "${SCRIPT_SOURCE}")"
  [[ "${NEXT_SOURCE}" != /* ]] && NEXT_SOURCE="${SCRIPT_DIR}/${NEXT_SOURCE}"
  if [ "${NEXT_SOURCE}" = "${SCRIPT_SOURCE}" ]; then
    break
  fi
  SCRIPT_SOURCE="${NEXT_SOURCE}"
done
if [ -L "${SCRIPT_SOURCE}" ]; then
  echo "[-] Refusing to follow circular or excessively deep symlink chain: ${BASH_SOURCE[0]}" >&2
  exit 1
fi
SCRIPT_DIR="$(cd -P "$(dirname "${SCRIPT_SOURCE}")" && pwd)"

if [ -x "${SCRIPT_DIR}/bin/ckm-update" ]; then
  exec "${SCRIPT_DIR}/bin/ckm-update" "$@"
elif [ -f "${SCRIPT_DIR}/bin/ckm-update" ]; then
  exec bash "${SCRIPT_DIR}/bin/ckm-update" "$@"
elif [ -x "/var/www/ckm-handler/bin/ckm-update" ]; then
  exec "/var/www/ckm-handler/bin/ckm-update" "$@"
elif command -v ckm-update >/dev/null 2>&1; then
  TARGET_BIN="$(command -v ckm-update)"
  if [ "$(readlink -f "${TARGET_BIN}" 2>/dev/null || echo "${TARGET_BIN}")" != "$(readlink -f "${SCRIPT_SOURCE}" 2>/dev/null || echo "${SCRIPT_SOURCE}")" ]; then
    exec "${TARGET_BIN}" "$@"
  fi
fi

echo "[-] Could not locate bin/ckm-update." >&2
exit 1
