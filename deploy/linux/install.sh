#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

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
WG_ADDRESS="${WG_ADDRESS:-10.20.0.1/24}"
WG_PORT="${WG_PORT:-51820}"
START_SERVICES="${START_SERVICES:-1}"
GOCACHE_DIR="${GOCACHE_DIR:-/tmp/ztproxy-go-build}"
STATE_FILE="${STATE_FILE:-${INSTALL_META_DIR}/install-state.env}"

CREATED_PROXY_CONFIG=0
CREATED_POLICY_CONFIG=0
CREATED_ROUTE_ENV=0
GENERATED_CA=0
GENERATED_WG_KEYS=0
GENERATED_WG_CONFIG=0
BACKUP_DIR=""

log() {
  printf '[install] %s\n' "$*"
}

warn() {
  printf '[install] WARN: %s\n' "$*" >&2
}

die() {
  printf '[install] ERROR: %s\n' "$*" >&2
  exit 1
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    die "run this script as root: sudo $0"
  fi
}

require_linux() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    die "this installer supports Linux hosts only"
  fi
}

detect_package_manager() {
  if command -v apt-get >/dev/null 2>&1; then
    echo "apt"
    return
  fi
  if command -v dnf >/dev/null 2>&1; then
    echo "dnf"
    return
  fi
  if command -v yum >/dev/null 2>&1; then
    echo "yum"
    return
  fi
  die "unsupported package manager; install dependencies manually"
}

install_packages() {
  local pm
  pm="$(detect_package_manager)"

  case "${pm}" in
    apt)
      log "installing packages with apt-get"
      apt-get update
      DEBIAN_FRONTEND=noninteractive apt-get install -y \
        git golang-go wireguard wireguard-tools iproute2 nftables openssl
      ;;
    dnf)
      log "installing packages with dnf"
      dnf install -y git golang wireguard-tools iproute nftables openssl
      ;;
    yum)
      log "installing packages with yum"
      yum install -y git golang wireguard-tools iproute nftables openssl
      ;;
  esac
}

ensure_directories() {
  install -d -m 0755 "${PREFIX_BIN}" "${LIBEXEC_DIR}" "${ETC_ZTPROXY_DIR}" "${SYSTEMD_DIR}" "${WIREGUARD_DIR}"
  install -d -m 0700 "${STATE_DIR}"
  install -d -m 0700 "${INSTALL_META_DIR}"
  install -d -m 0755 "${SYSCTL_DIR}" "${ETC_ZTPROXY_DIR}/nftables"
}

backup_existing_file() {
  local path="$1"

  if [[ ! -e "${path}" ]]; then
    return
  fi

  if [[ -z "${BACKUP_DIR}" ]]; then
    BACKUP_DIR="${INSTALL_META_DIR}/backups/$(date +%Y%m%d%H%M%S)"
  fi

  install -d -m 0700 "${BACKUP_DIR}$(dirname "${path}")"
  cp -a "${path}" "${BACKUP_DIR}${path}"
}

install_managed_file() {
  local src="$1"
  local dst="$2"
  local mode="$3"

  backup_existing_file "${dst}"
  install -m "${mode}" "${src}" "${dst}"
}

build_binary() {
  command -v go >/dev/null 2>&1 || die "go toolchain not found after package installation"
  local tmpdir
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "'"${tmpdir}"'"' EXIT

  log "building ztproxy"
  (
    cd "${REPO_ROOT}"
    GOCACHE="${GOCACHE_DIR}" go build -o "${tmpdir}/ztproxy" ./cmd/ztproxy
  )

  backup_existing_file "${PREFIX_BIN}/ztproxy"
  install -m 0755 "${tmpdir}/ztproxy" "${PREFIX_BIN}/ztproxy"
}

install_managed_files() {
  install_managed_file "${REPO_ROOT}/deploy/linux/systemd/ztproxy.service" "${SYSTEMD_DIR}/ztproxy.service" 0644
  install_managed_file "${REPO_ROOT}/deploy/linux/systemd/ztproxy-route.service" "${SYSTEMD_DIR}/ztproxy-route.service" 0644
  install_managed_file "${REPO_ROOT}/deploy/linux/scripts/ztproxy-route.sh" "${LIBEXEC_DIR}/ztproxy-route.sh" 0755
  install_managed_file "${REPO_ROOT}/deploy/linux/check.sh" "${PREFIX_BIN}/ztproxy-check" 0755
  install_managed_file "${REPO_ROOT}/deploy/linux/uninstall.sh" "${PREFIX_BIN}/ztproxy-uninstall" 0755
  install_managed_file "${REPO_ROOT}/deploy/linux/sysctl/99-ztproxy.conf" "${SYSCTL_DIR}/99-ztproxy.conf" 0644
  install_managed_file "${REPO_ROOT}/deploy/linux/nftables/ztproxy.nft" "${ETC_ZTPROXY_DIR}/nftables/ztproxy.nft.example" 0644
}

install_if_missing() {
  local src="$1"
  local dst="$2"
  local mode="$3"

  if [[ -e "${dst}" ]]; then
    log "keeping existing ${dst}"
    return 1
  fi

  install -m "${mode}" "${src}" "${dst}"
  return 0
}

install_configs() {
  if install_if_missing "${REPO_ROOT}/configs/config-linux-host.yaml" "${ETC_ZTPROXY_DIR}/config.yaml" 0644; then
    CREATED_PROXY_CONFIG=1
  fi
  if install_if_missing "${REPO_ROOT}/configs/policies.yaml" "${ETC_ZTPROXY_DIR}/policies.yaml" 0644; then
    CREATED_POLICY_CONFIG=1
  fi

  if [[ ! -e "${ROUTE_ENV_FILE}" ]]; then
    cat > "${ROUTE_ENV_FILE}" <<EOF
WG_INTERFACE=${WG_INTERFACE}
ZTPROXY_CONFIG=${ETC_ZTPROXY_DIR}/config.yaml
ROUTE_TABLE=100
RULE_PRIORITY=100
WAIT_SECS=30
EOF
    chmod 0644 "${ROUTE_ENV_FILE}"
    CREATED_ROUTE_ENV=1
  else
    log "keeping existing ${ROUTE_ENV_FILE}"
  fi
}

generate_ca_if_missing() {
  local key_path="${STATE_DIR}/ca.key"
  local cert_path="${STATE_DIR}/ca.crt"

  if [[ -s "${key_path}" && -s "${cert_path}" ]]; then
    log "keeping existing CA material in ${STATE_DIR}"
    return
  fi

  log "generating proxy CA"
  openssl ecparam -name prime256v1 -genkey -noout -out "${key_path}"
  openssl req -new -x509 -sha256 -key "${key_path}" -out "${cert_path}" -days 3650 \
    -subj "/O=Zero Trust Proxy/CN=Zero Trust Root CA"
  chmod 0600 "${key_path}"
  chmod 0644 "${cert_path}"
  GENERATED_CA=1
}

generate_wireguard_keys_if_missing() {
  local server_key="${WIREGUARD_DIR}/server.key"
  local server_pub="${WIREGUARD_DIR}/server.pub"

  if [[ -s "${server_key}" && -s "${server_pub}" ]]; then
    log "keeping existing WireGuard server keys"
    return
  fi

  log "generating WireGuard server keypair"
  umask 077
  wg genkey | tee "${server_key}" | wg pubkey > "${server_pub}"
  GENERATED_WG_KEYS=1
}

generate_wg_config_if_missing() {
  local server_key="${WIREGUARD_DIR}/server.key"
  local wg_conf="${WIREGUARD_DIR}/${WG_INTERFACE}.conf"

  if [[ -e "${wg_conf}" ]]; then
    log "keeping existing ${wg_conf}"
    return
  fi

  log "creating ${wg_conf}"
  cat > "${wg_conf}" <<EOF
[Interface]
Address = ${WG_ADDRESS}
ListenPort = ${WG_PORT}
PrivateKey = $(cat "${server_key}")

# Add one [Peer] section per client before first use.
# Example:
# [Peer]
# PublicKey = <client-public-key>
# AllowedIPs = 10.20.0.2/32
EOF
  chmod 0600 "${wg_conf}"
  GENERATED_WG_CONFIG=1
}

apply_sysctl() {
  log "applying sysctl settings"
  sysctl --system >/dev/null
}

write_state_file() {
  cat > "${STATE_FILE}" <<EOF
PREFIX_BIN=${PREFIX_BIN}
LIBEXEC_DIR=${LIBEXEC_DIR}
ETC_ZTPROXY_DIR=${ETC_ZTPROXY_DIR}
STATE_DIR=${STATE_DIR}
INSTALL_META_DIR=${INSTALL_META_DIR}
WIREGUARD_DIR=${WIREGUARD_DIR}
SYSTEMD_DIR=${SYSTEMD_DIR}
ROUTE_ENV_FILE=${ROUTE_ENV_FILE}
SYSCTL_DIR=${SYSCTL_DIR}
WG_INTERFACE=${WG_INTERFACE}
WG_ADDRESS=${WG_ADDRESS}
WG_PORT=${WG_PORT}
BACKUP_DIR=${BACKUP_DIR}
CREATED_PROXY_CONFIG=${CREATED_PROXY_CONFIG}
CREATED_POLICY_CONFIG=${CREATED_POLICY_CONFIG}
CREATED_ROUTE_ENV=${CREATED_ROUTE_ENV}
GENERATED_CA=${GENERATED_CA}
GENERATED_WG_KEYS=${GENERATED_WG_KEYS}
GENERATED_WG_CONFIG=${GENERATED_WG_CONFIG}
EOF
  chmod 0600 "${STATE_FILE}"
}

manage_services() {
  if ! command -v systemctl >/dev/null 2>&1 || [[ ! -d /run/systemd/system ]]; then
    warn "systemd is not active; skipping service enable/start"
    return
  fi

  log "reloading systemd units"
  systemctl daemon-reload
  systemctl enable "wg-quick@${WG_INTERFACE}.service" ztproxy.service ztproxy-route.service >/dev/null

  if [[ "${START_SERVICES}" == "1" ]]; then
    log "starting services"
    systemctl restart "wg-quick@${WG_INTERFACE}.service"
    systemctl restart ztproxy.service
    systemctl restart ztproxy-route.service
  else
    log "services enabled but not started (START_SERVICES=${START_SERVICES})"
  fi
}

print_summary() {
  local server_pub
  server_pub="$(cat "${WIREGUARD_DIR}/server.pub")"

  cat <<EOF

Install complete.

Server public key:
${server_pub}

Installed files:
- Binary: ${PREFIX_BIN}/ztproxy
- Check tool: ${PREFIX_BIN}/ztproxy-check
- Uninstall tool: ${PREFIX_BIN}/ztproxy-uninstall
- Proxy config: ${ETC_ZTPROXY_DIR}/config.yaml
- Policies: ${ETC_ZTPROXY_DIR}/policies.yaml
- CA cert/key: ${STATE_DIR}/ca.crt, ${STATE_DIR}/ca.key
- WireGuard config: ${WIREGUARD_DIR}/${WG_INTERFACE}.conf
- Route env: ${ROUTE_ENV_FILE}

Next steps:
1. Open UDP ${WG_PORT} on the host firewall and any cloud security group.
2. Add one [Peer] per client to ${WIREGUARD_DIR}/${WG_INTERFACE}.conf.
3. Generate client configs with the server public key above.
4. Distribute ${STATE_DIR}/ca.crt to clients that should trust HTTPS MITM.
5. Adjust ${ETC_ZTPROXY_DIR}/policies.yaml to match your allow/deny rules.
6. Run sudo ${PREFIX_BIN}/ztproxy-check after peer setup to verify host health.

Optional:
- Review ${ETC_ZTPROXY_DIR}/nftables/ztproxy.nft.example before enabling a host firewall policy.
EOF
}

main() {
  require_root
  require_linux
  install_packages
  ensure_directories
  build_binary
  install_managed_files
  install_configs
  generate_ca_if_missing
  generate_wireguard_keys_if_missing
  generate_wg_config_if_missing
  write_state_file
  apply_sysctl
  manage_services
  print_summary
}

main "$@"
