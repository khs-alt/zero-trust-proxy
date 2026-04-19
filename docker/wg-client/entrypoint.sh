#!/bin/sh
# Client entrypoint: start WireGuard and keep alive for testing
set -e

echo "[client] Installing tools..."
apk add --no-cache wireguard-tools curl >/dev/null 2>&1

echo "[client] Waiting for server..."
sleep 3

echo "[client] Starting WireGuard..."
if wg-quick up /etc/wireguard/wg0.conf 2>&1; then
    echo "[client] wg-quick succeeded"
else
    echo "[client] wg-quick failed, manual setup..."
    ip link add dev wg0 type wireguard || true
    # Strip Address/DNS lines for wg setconf
    grep -v '^Address\|^DNS' /etc/wireguard/wg0.conf > /tmp/wg0-stripped.conf
    wg setconf wg0 /tmp/wg0-stripped.conf
    ip addr add 10.0.0.2/24 dev wg0
    ip link set up dev wg0
    # Add route to reach server's WireGuard IP
    ip route add 10.0.0.0/24 dev wg0 || true
fi

echo "[client] WireGuard interface:"
wg show wg0

echo "[client] Testing VPN tunnel..."
ping -c 2 -W 3 10.0.0.1 && echo "[client] VPN tunnel OK!" || echo "[client] VPN tunnel FAILED (may still work)"

# Trust proxy CA certificate (wait for server to generate it)
echo "[client] Waiting for CA certificate..."
for i in $(seq 1 30); do
    if [ -f /certs/ca.crt ]; then
        break
    fi
    sleep 1
done
if [ -f /certs/ca.crt ]; then
    cp /certs/ca.crt /usr/local/share/ca-certificates/ztproxy-ca.crt
    update-ca-certificates 2>/dev/null || true
    echo "[client] CA certificate trusted"
else
    echo "[client] WARNING: CA certificate not found after 30s"
fi

echo ""
echo "============================================"
echo "[client] Ready for testing!"
echo ""
echo "Run tests with:"
echo "  docker exec -it zt-client /test.sh"
echo ""
echo "Or manually:"
echo "  docker exec -it zt-client curl -x http://10.0.0.1:8080 http://example.com"
echo "  docker exec -it zt-client curl -x http://10.0.0.1:8080 --cacert /certs/ca.crt https://example.com"
echo "============================================"
echo ""

# Keep container alive
exec tail -f /dev/null
