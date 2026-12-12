# 📦 Installing RIN

[← Back to README](../README.md)

## Requirements

- Linux with systemd
- A C99 compiler and `make` (RIN needs only libc and pthreads)
- AdGuard Home, with its config at `/opt/AdGuardHome/AdGuardHome.yaml`
- NGINX acting as the open reverse proxy

## Build and install

```bash
git clone <this repository> /opt/rin-dns
cd /opt/rin-dns && make && make test
sudo make install-service
sudo systemctl enable --now rin
```

Cloned to `/opt/rin-dns`, `make` builds the binary and config straight into
place. Cloned somewhere else, `sudo make install` copies them to
`/opt/rin-dns/bin/` (or `PREFIX=...`) and keeps an existing `rin.conf`.

| File | Where it ends up |
|---|---|
| Binary | `/opt/rin-dns/bin/rin` |
| Config | `/opt/rin-dns/bin/rin.conf` |
| systemd unit | [`contrib/rin.service`](../contrib/rin.service), installed by `make install-service` |

> [!NOTE]
> RIN runs as root because AdGuard Home keeps `AdGuardHome.yaml` 0600 root.
> The unit takes away every capability, so root here only means "the owner
> of that file". See [`contrib/rin.service`](../contrib/rin.service).

## First run

1. Open `/opt/rin-dns/bin/rin.conf` and set `proxy-address` (your NGINX
   addresses) and at least one `upstream`. See
   [Configuration](configuration.md).
2. Check the config and the list without starting the server:

   ```bash
   /opt/rin-dns/bin/rin -n
   /opt/rin-dns/bin/rin -l
   ```

3. Start or reload the service:

   ```bash
   sudo systemctl restart rin
   ```

4. Point NGINX at RIN. See [NGINX setup](nginx.md).

## Next

- [Which names are allowed](allowlist.md)
- [NGINX setup](nginx.md)
- [Configuration](configuration.md)
- [Operating RIN](operating.md)
