#!/bin/sh
# Generate WireGuard keys and config for both server and client.
# Run this ONCE before docker compose up.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SERVER_DIR="$SCRIPT_DIR/wg-server"
CLIENT_DIR="$SCRIPT_DIR/wg-client"

mkdir -p "$SERVER_DIR" "$CLIENT_DIR"

# Check if wg is available (use Docker if not installed locally)
if command -v wg >/dev/null 2>&1; then
    WG="wg"
else
    echo "[*] wg not found locally, using Docker..."
    WG="docker run --rm -i alpine:3.19 sh -c 'apk add -q wireguard-tools >/dev/null 2>&1 && wg'"
fi

echo "[*] Generating WireGuard keys..."

# Server keys
SERVER_PRIVKEY=$(eval $WG genkey)
SERVER_PUBKEY=$(echo "$SERVER_PRIVKEY" | eval $WG pubkey)

# Client keys
CLIENT_PRIVKEY=$(eval $WG genkey)
CLIENT_PUBKEY=$(echo "$CLIENT_PRIVKEY" | eval $WG pubkey)

echo "[+] Server pubkey: $SERVER_PUBKEY"
echo "[+] Client pubkey: $CLIENT_PUBKEY"

# Server config
cat > "$SERVER_DIR/wg0.conf" << EOF
[Interface]
PrivateKey = $SERVER_PRIVKEY
Address = 10.0.0.1/24
ListenPort = 51820

[Peer]
PublicKey = $CLIENT_PUBKEY
AllowedIPs = 10.0.0.2/32
EOF

# Client config
cat > "$CLIENT_DIR/wg0.conf" << EOF
[Interface]
PrivateKey = $CLIENT_PRIVKEY
Address = 10.0.0.2/24

[Peer]
PublicKey = $SERVER_PUBKEY
Endpoint = 172.30.0.10:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
EOF

echo "[+] WireGuard configs written:"
echo "    $SERVER_DIR/wg0.conf"
echo "    $CLIENT_DIR/wg0.conf"
echo ""
echo "[+] Done! Run: docker compose up --build"
