# ⚙️ Configuration

[← Back to README](../README.md)

Every setting is documented where it lives, in [`rin.conf`](../rin.conf), at
its default. The installed copy is `/opt/rin-dns/bin/rin.conf`. The ones that
matter most:

| Setting | Default | |
|---|---|---|
| `listen` | `0.0.0.0@10053`, `[::]@10053` | repeat for more |
| `allow` | anyone | CIDR; others get no reply |
| `adguard-config` | `/opt/AdGuardHome/AdGuardHome.yaml` | |
| `watch-interval` | `2s` | how often the file is checked |
| `proxy-address` | none | the NGINX addresses; **set them** |
| `upstream` | none | `ip`, `ip:port`, `[v6]:port` |
| `upstream-mode` | `parallel` | or `ordered` |
| `upstream-timeout` | `2500ms` | then SERVFAIL |
| `loop-guard` | `yes` | drop upstream answers containing a proxy address |
| `deny-rcode` | `refused` | or `nxdomain`, `servfail` |
| `identity` | `yes` | the TXT probe |
| `log-queries` | `no` | one line per query, with the deciding rule |

## Upstreams

In `parallel` mode every upstream is asked at once and the first good answer
wins. In `ordered` mode they are asked one after another. A truncated UDP
answer is retried over TCP.

> [!WARNING]
> Never use AdGuard Home as an upstream. It would answer with the proxy
> address and NGINX would proxy to itself. The loop guard drops such answers
> and logs the upstream, but the fix is to remove it from the list.

## Checking the config

```bash
/opt/rin-dns/bin/rin -n
```

checks `rin.conf` and `AdGuardHome.yaml`, then exits.
