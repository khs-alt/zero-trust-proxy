#!/bin/sh
# End-to-end test script for zero trust proxy
# Run: docker exec -it zt-client /test.sh

set -e

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

pass() { echo "${GREEN}[PASS]${NC} $1"; }
fail() { echo "${RED}[FAIL]${NC} $1"; }
info() { echo "${YELLOW}[TEST]${NC} $1"; }

echo "==========================================="
echo "  Zero Trust Proxy - E2E Test Suite"
echo "==========================================="
echo ""

# Test 1: VPN Tunnel
info "1. WireGuard VPN tunnel"
if ping -c 1 -W 2 10.0.0.1 >/dev/null 2>&1; then
    pass "VPN tunnel to 10.0.0.1"
else
    fail "VPN tunnel to 10.0.0.1"
fi
echo ""

# Test 2: HTTP through proxy
info "2. HTTP request through proxy (example.com)"
HTTP_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -x http://10.0.0.1:8080 \
    http://example.com 2>/dev/null || echo "000")
if [ "$HTTP_STATUS" = "200" ]; then
    pass "HTTP proxy: status $HTTP_STATUS"
else
    fail "HTTP proxy: status $HTTP_STATUS"
fi
echo ""

# Test 3: HTTPS MITM through proxy
info "3. HTTPS MITM through proxy (example.com)"
HTTPS_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -x http://10.0.0.1:8080 \
    --cacert /certs/ca.crt \
    https://example.com 2>/dev/null || echo "000")
if [ "$HTTPS_STATUS" = "200" ]; then
    pass "HTTPS MITM proxy: status $HTTPS_STATUS"
else
    fail "HTTPS MITM proxy: status $HTTPS_STATUS"
fi
echo ""

# Test 4: HTTPS certificate check
info "4. TLS certificate issuer (should be Zero Trust Root CA)"
ISSUER=$(curl -s -x http://10.0.0.1:8080 --cacert /certs/ca.crt \
    -w "%{ssl_verify_result}" -o /dev/null \
    https://example.com 2>/dev/null || echo "error")
if [ "$ISSUER" = "0" ]; then
    pass "TLS verification passed (CA trusted)"
else
    fail "TLS verification failed: $ISSUER"
fi
echo ""

# Test 5: HTTP/2 detection
info "5. HTTP/2 support check"
H2_PROTO=$(curl -s -x http://10.0.0.1:8080 --cacert /certs/ca.crt \
    -w "%{http_version}" -o /dev/null \
    https://example.com 2>/dev/null || echo "unknown")
if [ "$H2_PROTO" = "2" ]; then
    pass "HTTP/2 negotiated"
else
    info "HTTP version: $H2_PROTO (may be 1.1 via proxy CONNECT)"
fi
echo ""

# Test 6: Multiple domains
info "6. Multiple domain support"
for domain in httpbin.org www.google.com; do
    STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
        -x http://10.0.0.1:8080 \
        --cacert /certs/ca.crt \
        "https://$domain" 2>/dev/null || echo "000")
    if [ "$STATUS" -ge 200 ] && [ "$STATUS" -lt 400 ]; then
        pass "$domain: status $STATUS"
    else
        fail "$domain: status $STATUS"
    fi
done
echo ""

echo "==========================================="
echo "  Test complete!"
echo "==========================================="
