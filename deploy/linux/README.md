# Linux Host Deployment

`tun` mode is intended to run on a Linux host with:

- WireGuard terminated by the host kernel via `wg-quick@wg0`
- `ztproxy` running as a separate `systemd` service
- policy routing that sends only `wg0` ingress traffic into the proxy TUN device

## Files

- `install.sh`: bootstrap a clean Linux host
- `INSTALL.md`: scope and expected behavior of the installer
- `../../configs/config-linux-host.yaml`: sample proxy config for host deployment
- `wireguard/wg0.conf.example`: WireGuard server example
- `systemd/ztproxy.service`: proxy service unit
- `systemd/ztproxy-route.service`: policy-routing unit for `wg0 -> ztun0`
- `env/ztproxy-route.env.example`: routing environment variables
- `scripts/ztproxy-route.sh`: idempotent routing helper
- `sysctl/99-ztproxy.conf`: forwarding sysctl example
- `nftables/ztproxy.nft`: minimal host firewall example

## Fastest path

```bash
sudo ./deploy/linux/install.sh
```

The installer bootstraps the host and leaves only client peer registration and cloud firewall updates as follow-up work.

## Recommended flow

1. Run `sudo ./deploy/linux/install.sh`.
2. Open the WireGuard UDP port in the host firewall and any cloud security group.
3. Add one `[Peer]` section per client to `/etc/wireguard/wg0.conf`.
4. Generate and distribute client configs using the server public key printed by the installer.
5. Distribute `/var/lib/ztproxy/ca.crt` to clients that should trust HTTPS MITM.
6. Adjust `/etc/ztproxy/policies.yaml` to match your allow/deny rules.

If you prefer manual setup instead of the installer, the old step-by-step flow is still:

```bash
sudo apt install -y wireguard wireguard-tools iproute2 nftables golang-go openssl
go build -o ztproxy ./cmd/ztproxy
sudo install -Dm755 ztproxy /usr/local/bin/ztproxy
sudo systemctl daemon-reload
sudo systemctl enable --now wg-quick@wg0
sudo systemctl enable --now ztproxy.service
sudo systemctl enable --now ztproxy-route.service
```

## Notes

- Keep `ca.key` on the server only. Distribute only `ca.crt` to clients.
- `proxy.mode` must stay `tun` for this layout.
- The sample config sets `default_action: deny` and `auto_generate: false` for safer host deployments.
- This layout is Linux-host oriented and keeps the Docker Compose setup as an E2E test environment only.
