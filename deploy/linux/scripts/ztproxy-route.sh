#!/usr/bin/env bash
set -euo pipefail

WG_INTERFACE="${WG_INTERFACE:-wg0}"
ZTPROXY_CONFIG="${ZTPROXY_CONFIG:-/etc/ztproxy/config.yaml}"
ROUTE_TABLE="${ROUTE_TABLE:-100}"
RULE_PRIORITY="${RULE_PRIORITY:-100}"
WAIT_SECS="${WAIT_SECS:-30}"

get_tun_name() {
  local tun_name

  tun_name="$(awk -F ': *' '/^[[:space:]]*name:/ {gsub(/"/, "", $2); print $2; exit}' "${ZTPROXY_CONFIG}" 2>/dev/null || true)"
  if [[ -z "${tun_name}" ]]; then
    echo "tun.name is missing in ${ZTPROXY_CONFIG}" >&2
    return 1
  fi

  printf '%s\n' "${tun_name}"
}

wait_for_tun() {
  local tun_name="$1"
  local elapsed=0
  while ! ip link show "${tun_name}" >/dev/null 2>&1; do
    elapsed=$((elapsed + 1))
    if [ "${elapsed}" -ge "${WAIT_SECS}" ]; then
      echo "timed out waiting for ${tun_name}" >&2
      return 1
    fi
    sleep 1
  done
}

start_route() {
  local tun_name
  tun_name="$(get_tun_name)"
  wait_for_tun "${tun_name}"
  ip link set dev "${tun_name}" up
  ip rule del priority "${RULE_PRIORITY}" iif "${WG_INTERFACE}" table "${ROUTE_TABLE}" 2>/dev/null || true
  ip rule add priority "${RULE_PRIORITY}" iif "${WG_INTERFACE}" table "${ROUTE_TABLE}"
  ip route replace table "${ROUTE_TABLE}" default dev "${tun_name}"
}

stop_route() {
  local tun_name
  tun_name="$(get_tun_name)" || tun_name=""
  ip rule del priority "${RULE_PRIORITY}" iif "${WG_INTERFACE}" table "${ROUTE_TABLE}" 2>/dev/null || true
  if [[ -n "${tun_name}" ]]; then
    ip route del table "${ROUTE_TABLE}" default dev "${tun_name}" 2>/dev/null || true
  fi
}

case "${1:-start}" in
  start)
    start_route
    ;;
  stop)
    stop_route
    ;;
  *)
    echo "usage: $0 [start|stop]" >&2
    exit 1
    ;;
esac
