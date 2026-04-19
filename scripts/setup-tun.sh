#!/bin/bash
# Zero Trust Proxy - TUN interface setup script (macOS)
# Usage: sudo ./scripts/setup-tun.sh <interface_name> [tun_ip]
#
# This script:
#  1. Configures the TUN interface
#  2. Finds the default gateway (to avoid routing loops)
#  3. Adds host routes for test targets via the real gateway
#  4. Adds a subnet route via TUN so client traffic is intercepted
#  5. Trusts the CA certificate for HTTPS MITM

set -e

IFACE="${1:?Usage: $0 <interface_name> [tun_ip]}"
TUN_IP="${2:-10.0.0.1}"

# --- Detect default gateway ---
GATEWAY=$(netstat -rn -f inet | awk '/^default/ {print $2; exit}')
if [ -z "$GATEWAY" ]; then
    echo "[!] Could not detect default gateway. Aborting."
    exit 1
fi
echo "[*] Default gateway: $GATEWAY"

# --- Configure TUN ---
echo "[*] Configuring TUN interface: $IFACE"
ifconfig "$IFACE" "$TUN_IP" "$TUN_IP" up
echo "[+] Interface $IFACE is up with IP $TUN_IP"

# --- Routing (order matters!) ---
# Step 1: Host route for example.com via REAL gateway (so proxy's outbound bypasses TUN)
echo "[*] Adding host route for example.com (93.184.216.34) via real gateway..."
route delete -host 93.184.216.34 2>/dev/null || true
route add -host 93.184.216.34 "$GATEWAY"
echo "[+] 93.184.216.34 -> $GATEWAY (real network)"

# Step 2: Subnet route via TUN (for client traffic interception)
echo "[*] Adding subnet route via TUN..."
route delete -net 93.184.216.0/24 2>/dev/null || true
route add -net 93.184.216.0/24 -interface "$IFACE"
echo "[+] 93.184.216.0/24 -> $IFACE (TUN intercept)"

# The kernel picks the most specific route:
#   93.184.216.34/32 → real gateway (proxy outbound)
#   93.184.216.0/24  → TUN (client traffic)
# This breaks the routing loop.

echo ""
echo "[*] Route table for 93.184.216.x:"
netstat -rn -f inet | grep "93.184.216"

# --- Trust CA certificate ---
CA_CERT="./certs/ca.crt"
if [ -f "$CA_CERT" ]; then
    echo ""
    echo "[*] Trusting CA certificate: $CA_CERT"
    security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$CA_CERT"
    echo "[+] CA certificate trusted"
else
    echo "[!] CA certificate not found at $CA_CERT (will be auto-generated on first run)"
fi

echo ""
echo "========================================="
echo "[+] Setup complete!"
echo ""
echo "Test:"
echo "  curl -v http://93.184.216.34      # plain HTTP"
echo "  curl -v https://example.com        # HTTPS MITM"
echo ""
echo "Cleanup:"
echo "  sudo route delete -host 93.184.216.34"
echo "  sudo route delete -net 93.184.216.0/24"
echo "========================================="
