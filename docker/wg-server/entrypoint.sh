#!/bin/sh
# Server entrypoint: start WireGuard + Zero Trust Proxy
set -e

echo "[server] Installing WireGuard..."
apk add --no-cache wireguard-tools iptables >/dev/null 2>&1

echo "[server] Starting WireGuard..."
# wg-quick understands Address, but plain wg does not.
# Try wg-quick first; if it fails, do manual setup.
if wg-quick up /etc/wireguard/wg0.conf 2>&1; then
    echo "[server] wg-quick succeeded"
else
    echo "[server] wg-quick failed, manual setup..."
    ip link add dev wg0 type wireguard || true
    # Strip Address line for wg setconf (it only accepts WireGuard fields)
    grep -v '^Address' /etc/wireguard/wg0.conf > /tmp/wg0-stripped.conf
    wg setconf wg0 /tmp/wg0-stripped.conf
    ip addr add 10.0.0.1/24 dev wg0
    ip link set up dev wg0
fi

echo "[server] WireGuard interface:"
wg show wg0

# ip_forward is set via docker-compose sysctls, no need to write /proc

# iptables: redirect HTTP/HTTPS from wg0 to proxy port
iptables -t nat -A PREROUTING -i wg0 -p tcp --dport 80 -j REDIRECT --to-port 8080
iptables -t nat -A PREROUTING -i wg0 -p tcp --dport 443 -j REDIRECT --to-port 8080

echo "[server] iptables NAT rules set (wg0 :80,:443 -> :8080)"

echo "[server] Starting Zero Trust Proxy..."
exec ztproxy -config /etc/ztproxy/configs/config-docker.yaml
