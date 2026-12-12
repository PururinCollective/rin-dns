<p align="center">
  <img src="docs/rin-dns.png" alt="Shima Rin holding a blue notebook labelled &quot;RIN CDN&quot;, pointing a pencil at a list of allowed domain names" width="800">
</p>
<p align="center"><sub>Art by <a href="https://x.com/azumawari/status/2070322001642983542">@azumawari</a></sub></p>

# 🏕️ RIN — Resolved If Named

A small DNS gatekeeper for an open NGINX reverse proxy.

NGINX asks RIN where to send a request. RIN answers only for the names that
AdGuard Home rewrites to the proxy, and refuses everything else. So the proxy
cannot be used to reach a site nobody put on the list.

<sub>Mascot: Shima Rin (Yuru Camp△), who camps alone and only lets in who she means to.</sub>

## How it works

```
 client ──► AdGuard Home ──► "www.example.org is 151.158.198.52" (the proxy)
 client ──► NGINX (151.158.198.52) ── Host / SNI: www.example.org
                 │
                 └─► RIN :10053  "www.example.org A?"
                        ├─ on the list → ask the upstreams → real address
                        └─ not on it   → REFUSED → NGINX: 502, nothing proxied
```

- Listens on port **10053** (UDP and TCP, IPv4 and IPv6).
- Answers `A` and `AAAA` only.
- Reads its list from `AdGuardHome.yaml` and reloads it on its own.
- Written in C99, no dependencies beyond libc and pthreads.

## Quick start

```bash
git clone <this repository> /opt/rin-dns
cd /opt/rin-dns && make && make test
sudo make install-service
sudo systemctl enable --now rin
```

Then set `proxy-address` and `upstream` in `/opt/rin-dns/bin/rin.conf`, and
point NGINX's `resolver` at `127.0.0.1:10053`.

Check a name:

```bash
/opt/rin-dns/bin/rin -t old.reddit.com
```

## Documentation

| Guide | What's in it |
|---|---|
| [📦 Install](docs/install.md) | requirements, build, systemd, first run |
| [🗒️ Allowed names](docs/allowlist.md) | which AdGuard rewrites and rules count |
| [🔧 NGINX setup](docs/nginx.md) | `resolver`, HTTP and HTTPS, custom 502 page, caching a slow site |
| [⚙️ Configuration](docs/configuration.md) | every important `rin.conf` setting |
| [📈 Operating](docs/operating.md) | reload, logs, identity probe, troubleshooting |

## 📜 Licence

GPL-2.0-only; see [`LICENSE`](LICENSE). Copyright 2026 Pururin Collective.

<sub>Built in the same style as [Elpis Resolver](https://github.com/PururinCollective/elpis-resolver).</sub>
