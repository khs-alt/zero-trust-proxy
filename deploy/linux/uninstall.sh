#!/usr/bin/env bash
set -euo pipefail

PREFIX_BIN="${PREFIX_BIN:-/usr/local/bin}"
LIBEXEC_DIR="${LIBEXEC_DIR:-/usr/local/libexec}"
ETC_ZTPROXY_DIR="${ETC_ZTPROXY_DIR:-/etc/ztproxy}"
STATE_DIR="${STATE_DIR:-/var/lib/ztproxy}"
INSTALL_META_DIR="${INSTALL_META_DIR:-${STATE_DIR}/install-meta}"
WIREGUARD_DIR="${WIREGUARD_DIR:-/etc/wireguard}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
ROUTE_ENV_FILE="${ROUTE_ENV_FILE:-/etc/default/ztproxy-route}"
SYSCTL_DIR="${SYSCTL_DIR:-/etc/sysctl.d}"
WG_INTERFACE="${WG_INTERFACE:-wg0}"
WG_SERVICE="${WG_SERVICE:-wg-quick@${WG_INTERFACE}.service}"
ZTPROXY_SERVICE="${ZTPROXY_SERVICE:-ztproxy.service}"
ROUTE_SERVICE="${ROUTE_SERVICE:-ztproxy-route.service}"
STATE_FILE="${STATE_FILE:-${INSTALL_META_DIR}/install-state.env}"
BACKUP_DIR="${BACKUP_DIR:-}"
CREATED_PROXY_CONFIG="${CREATED_PROXY_CONFIG:-0}"
CREATED_POLICY_CONFIG="${CREATED_POLICY_CONFIG:-0}"
CREATED_ROUTE_ENV="${CREATED_ROUTE_ENV:-0}"
GENERATED_CA="${GENERATED_CA:-0}"
GENERATED_WG_KEYS="${GENERATED_WG_KEYS:-0}"
GENERATED_WG_CONFIG="${GENERATED_WG_CONFIG:-0}"

log() {
  printf '[uninstall] %s\n' "$*"
}

warn() {
  printf '[uninstall] WARN: %s\n' "$*" >&2
}

die() {
  printf '[uninstall] ERROR: %s\n' "$*" >&2
  exit 1
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "run this script as root: sudo $0"
  fi
}

require_linux() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    die "this uninstaller supports Linux hosts only"
  fi
}

load_state() {
  if [[ -f "${STATE_FILE}" ]]; then
    # shellcheck source=/dev/null
    . "${STATE_FILE}"
    log "loaded install state from ${STATE_FILE}"
  else
    warn "install state not found at ${STATE_FILE}; using defaults"
  fi
}

stop_services() {
  if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
    warn "systemd is not active; skipping service stop/disable"
    return
  fi

  systemctl disable --now "${ROUTE_SERVICE}" >/dev/null 2>&1 || true
  systemctl disable --now "${ZTPROXY_SERVICE}" >/dev/null 2>&1 || true
  systemctl disable --now "${WG_SERVICE}" >/dev/null 2>&1 || true
}

remove_or_restore_managed_file() {
  local path="$1"
  local backup_path=""

  if [[ -n "${BACKUP_DIR}" ]]; then
    backup_path="${BACKUP_DIR}${path}"
  fi

  if [[ -n "${backup_path}" && -e "${backup_path}" ]]; then
    log "restoring backup for ${path}"
    install -d -m 0755 "$(dirname "${path}")"
    cp -a "${backup_path}" "${path}"
  else
    if [[ -e "${path}" ]]; then
      log "removing ${path}"
      rm -f "${path}"
    fi
  fi
}

remove_if_flagged() {
  local flag="$1"
  local path="$2"

  if [[ "${flag}" == "1" && -e "${path}" ]]; then
    log "removing generated file ${path}"
    rm -f "${path}"
  fi
}

cleanup_route_state() {
  if [[ -x "${LIBEXEC_DIR}/ztproxy-route.sh" ]]; then
    "${LIBEXEC_DIR}/ztproxy-route.sh" stop >/dev/null 2>&1 || true
  fi
}

reload_system_state() {
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if command -v sysctl >/dev/null 2>&1; then
    sysctl --system >/dev/null 2>&1 || true
  fi
}

cleanup_empty_dirs() {
  rmdir --ignore-fail-on-non-empty "${ETC_ZTPROXY_DIR}/nftables" 2>/dev/null || true
  rmdir --ignore-fail-on-non-empty "${ETC_ZTPROXY_DIR}" 2>/dev/null || true
  rmdir --ignore-fail-on-non-empty "${INSTALL_META_DIR}/backups" 2>/dev/null || true
  rmdir --ignore-fail-on-non-empty "${INSTALL_META_DIR}" 2>/dev/null || true
  rmdir --ignore-fail-on-non-empty "${STATE_DIR}" 2>/dev/null || true
}

main() {
  require_root
  require_linux
  load_state
  stop_services
  cleanup_route_state

  remove_or_restore_managed_file "${SYSTEMD_DIR}/ztproxy.service"
  remove_or_restore_managed_file "${SYSTEMD_DIR}/ztproxy-route.service"
  remove_or_restore_managed_file "${LIBEXEC_DIR}/ztproxy-route.sh"
  remove_or_restore_managed_file "${PREFIX_BIN}/ztproxy"
  remove_or_restore_managed_file "${PREFIX_BIN}/ztproxy-check"
  remove_or_restore_managed_file "${PREFIX_BIN}/ztproxy-uninstall"
  remove_or_restore_managed_file "${SYSCTL_DIR}/99-ztproxy.conf"
  remove_or_restore_managed_file "${ETC_ZTPROXY_DIR}/nftables/ztproxy.nft.example"

  remove_if_flagged "${CREATED_PROXY_CONFIG}" "${ETC_ZTPROXY_DIR}/config.yaml"
  remove_if_flagged "${CREATED_POLICY_CONFIG}" "${ETC_ZTPROXY_DIR}/policies.yaml"
  remove_if_flagged "${CREATED_ROUTE_ENV}" "${ROUTE_ENV_FILE}"
  remove_if_flagged "${GENERATED_WG_CONFIG}" "${WIREGUARD_DIR}/${WG_INTERFACE}.conf"
  remove_if_flagged "${GENERATED_WG_KEYS}" "${WIREGUARD_DIR}/server.key"
  remove_if_flagged "${GENERATED_WG_KEYS}" "${WIREGUARD_DIR}/server.pub"
  remove_if_flagged "${GENERATED_CA}" "${STATE_DIR}/ca.key"
  remove_if_flagged "${GENERATED_CA}" "${STATE_DIR}/ca.crt"

  if [[ -f "${STATE_FILE}" ]]; then
    rm -f "${STATE_FILE}"
  fi
  if [[ -n "${BACKUP_DIR}" && -d "${BACKUP_DIR}" ]]; then
    rm -rf "${BACKUP_DIR}"
  fi

  reload_system_state
  cleanup_empty_dirs

  cat <<EOF

Uninstall complete.

What was done:
- services stopped and disabled where possible
- managed files removed or restored from backup
- generated config, keys, and CA material removed only if created by install.sh

What was intentionally left alone:
- installed OS packages
- any pre-existing configs or keys that install.sh preserved
- cloud firewall/security-group state
EOF
}

main "$@"
