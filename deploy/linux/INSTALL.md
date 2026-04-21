# install.sh scope

`install.sh` bootstraps a clean Linux host into a ready-to-configure WireGuard + `ztproxy` server.

It does all of the following:

- installs host dependencies (`wireguard`, `wireguard-tools`, `iproute2`, `nftables`, `openssl`, `go`)
- builds and installs `ztproxy` to `/usr/local/bin/ztproxy`
- installs `systemd` units and the routing helper
- copies host config and policy files if they do not already exist
- generates a proxy CA if one does not already exist
- generates a WireGuard server keypair if one does not already exist
- creates `/etc/wireguard/wg0.conf` if it does not already exist
- enables and starts services when `systemd` is active

It intentionally does **not** do the following:

- open cloud firewalls or security groups
- register client peers automatically
- generate client-side WireGuard configs
- apply the restrictive nftables example automatically

Run it with:

```bash
sudo ./deploy/linux/install.sh
```

Optional environment variables:

- `WG_INTERFACE` (default: `wg0`)
- `WG_ADDRESS` (default: `10.20.0.1/24`)
- `WG_PORT` (default: `51820`)
- `START_SERVICES` (default: `1`)
