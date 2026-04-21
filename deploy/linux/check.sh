#!/usr/bin/env bash
set -euo pipefail

WG_INTERFACE="${WG_INTERFACE:-wg0}"
ZTPROXY_CONFIG="${ZTPROXY_CONFIG:-/etc/ztproxy/config.yaml}"
WG_CONFIG="${WG_CONFIG:-/etc/wireguard/${WG_INTERFACE}.conf}"
ROUTE_TABLE="${ROUTE_TABLE:-100}"
STATE_DIR="${STATE_DIR:-/var/lib/ztproxy}"
WG_SERVICE="${WG_SERVICE:-wg-quick@${WG_INTERFACE}.service}"
ZTPROXY_SERVICE="${ZTPROXY_SERVICE:-ztproxy.service}"
ROUTE_SERVICE="${ROUTE_SERVICE:-ztproxy-route.service}"

PASS_COUNT=0
WARN_COUNT=0
FAIL_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf 'PASS %s\n' "$*"
}

warn() {
  WARN_COUNT=$((WARN_COUNT + 1))
  printf 'WARN %s\n' "$*"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf 'FAIL %s\n' "$*"
}

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    printf 'FAIL run this check as root: sudo %s\n' "$0" >&2
    exit 1
  fi
}

get_config_value() {
  local key="$1"
  awk -F ': *' -v wanted="${key}" '$1 ~ ("^[[:space:]]*" wanted "$") {gsub(/"/, "", $2); print $2; exit}' "${ZTPROXY_CONFIG}" 2>/dev/null || true
}

check_file() {
  local path="$1"
  local label="$2"

  if [[ -s "${path}" ]]; then
    pass "${label}: ${path}"
  else
    fail "${label}: missing ${path}"
  fi
}

check_service() {
  local service="$1"
  local status

  status="$(systemctl is-active "${service}" 2>/dev/null || true)"
  if [[ "${status}" == "active" ]]; then
    pass "service active: ${service}"
  else
    fail "service not active: ${service} (${status:-unknown})"
  fi
}

check_interface() {
  local ifname="$1"

  if ip link show "${ifname}" >/dev/null 2>&1; then
    local details
    details="$(ip -o link show "${ifname}" | head -n1)"
    if [[ "${details}" == *"UP"* ]]; then
      pass "interface up: ${ifname}"
    else
      fail "interface exists but is not UP: ${ifname}"
    fi
  else
    fail "interface missing: ${ifname}"
  fi
}

check_route_rule() {
  if ip rule show | grep -Eq "[[:space:]]iif ${WG_INTERFACE}[[:space:]]+lookup ${ROUTE_TABLE}\$"; then
    pass "policy rule present: iif ${WG_INTERFACE} lookup ${ROUTE_TABLE}"
  else
    fail "policy rule missing: iif ${WG_INTERFACE} lookup ${ROUTE_TABLE}"
  fi
}

check_route_table() {
  local tun_name="$1"

  if ip route show table "${ROUTE_TABLE}" | awk -v tun="${tun_name}" '
    $1 == "default" {
      for (i = 1; i < NF; i++) {
        if ($i == "dev" && $(i + 1) == tun) {
          found = 1
        }
      }
    }
    END { exit(found ? 0 : 1) }
  '; then
    pass "route table ${ROUTE_TABLE} default via ${tun_name}"
  else
    fail "route table ${ROUTE_TABLE} missing default dev ${tun_name}"
  fi
}

check_wireguard() {
  local peer_count active_handshakes

  if ! wg show "${WG_INTERFACE}" >/dev/null 2>&1; then
    fail "wg show failed for ${WG_INTERFACE}"
    return
  fi

  pass "wireguard interface readable: ${WG_INTERFACE}"

  peer_count="$(wg show "${WG_INTERFACE}" peers | wc -w | tr -d ' ')"
  if [[ "${peer_count}" == "0" ]]; then
    warn "no WireGuard peers configured on ${WG_INTERFACE} yet"
    return
  fi

  pass "WireGuard peers configured: ${peer_count}"

  active_handshakes="$(
    wg show "${WG_INTERFACE}" latest-handshakes \
      | awk '$2 > 0 {count++} END {print count+0}'
  )"

  if [[ "${active_handshakes}" == "0" ]]; then
    warn "no recent WireGuard handshakes yet"
  else
    pass "WireGuard peers with handshakes: ${active_handshakes}"
  fi
}

main() {
  require_root

  local tun_name cert_path key_path policy_path
  tun_name="$(get_config_value "name")"
  cert_path="$(get_config_value "cert_path")"
  key_path="$(get_config_value "key_path")"
  policy_path="$(get_config_value "rules_path")"

  if [[ -z "${tun_name}" ]]; then
    fail "tun.name missing in ${ZTPROXY_CONFIG}"
    tun_name="UNKNOWN_TUN"
  else
    pass "config tun.name: ${tun_name}"
  fi

  check_file "${ZTPROXY_CONFIG}" "proxy config"
  check_file "${WG_CONFIG}" "wireguard config"

  if [[ -n "${cert_path}" ]]; then
    check_file "${cert_path}" "CA certificate"
  else
    fail "cert_path missing in ${ZTPROXY_CONFIG}"
  fi

  if [[ -n "${key_path}" ]]; then
    check_file "${key_path}" "CA private key"
  else
    fail "key_path missing in ${ZTPROXY_CONFIG}"
  fi

  if [[ -n "${policy_path}" ]]; then
    check_file "${policy_path}" "policy file"
  else
    fail "rules_path missing in ${ZTPROXY_CONFIG}"
  fi

  check_service "${WG_SERVICE}"
  check_service "${ZTPROXY_SERVICE}"
  check_service "${ROUTE_SERVICE}"

  check_interface "${WG_INTERFACE}"
  if [[ "${tun_name}" != "UNKNOWN_TUN" ]]; then
    check_interface "${tun_name}"
  fi

  check_route_rule
  if [[ "${tun_name}" != "UNKNOWN_TUN" ]]; then
    check_route_table "${tun_name}"
  fi

  check_wireguard

  printf '\nSummary: %d pass, %d warn, %d fail\n' "${PASS_COUNT}" "${WARN_COUNT}" "${FAIL_COUNT}"
  if [[ "${FAIL_COUNT}" -gt 0 ]]; then
    exit 1
  fi
}

main "$@"
