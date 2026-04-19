#!/bin/sh
# Server entrypoint: start WireGuard + Zero Trust Proxy (TUN mode)
set -e

echo "[server] Installing dependencies..."
apk add --no-cache wireguard-tools iproute2 >/dev/null 2>&1

echo "[server] Starting WireGuard..."
if wg-quick up /etc/wireguard/wg0.conf 2>&1; then
    echo "[server] wg-quick succeeded"
else
    echo "[server] wg-quick failed, manual setup..."
    ip link add dev wg0 type wireguard || true
    grep -v '^Address' /etc/wireguard/wg0.conf > /tmp/wg0-stripped.conf
    wg setconf wg0 /tmp/wg0-stripped.conf
    ip addr add 10.0.0.1/24 dev wg0
    ip link set up dev wg0
fi

echo "[server] WireGuard interface:"
wg show wg0

# Start proxy in background (TUN mode creates TUN device)
echo "[server] Starting Zero Trust Proxy (TUN mode)..."
ztproxy -config /etc/ztproxy/configs/config-docker.yaml &
PROXY_PID=$!

# Wait for TUN device to appear
echo "[server] Waiting for TUN device..."
TUN_DEV=""
for i in $(seq 1 30); do
    TUN_DEV=$(ls /sys/class/net 2>/dev/null | grep -E '^tun[0-9]+$' | head -1)
    if [ -n "$TUN_DEV" ]; then
        break
    fi
    sleep 1
done

if [ -z "$TUN_DEV" ]; then
    echo "[server] ERROR: TUN device not found after 30s"
    exit 1
fi
echo "[server] TUN device found: $TUN_DEV"

# Bring up TUN interface
ip link set up dev "$TUN_DEV"
echo "[server] TUN interface $TUN_DEV is up"

# Policy routing: forward wg0 traffic through TUN device
# - Only traffic arriving on wg0 (from VPN client) goes to TUN
# - Proxy's own outbound traffic originates locally, uses default route (no loop)
ip rule add iif wg0 table 100
ip route add default dev "$TUN_DEV" table 100
echo "[server] Routing configured: wg0 -> $TUN_DEV (table 100)"

echo ""
echo "[server] ==================================="
echo "[server] TUN mode proxy ready!"
echo "[server] wg0 (VPN) -> $TUN_DEV (proxy) -> internet"
echo "[server] ==================================="

# Wait for proxy process
wait $PROXY_PID
