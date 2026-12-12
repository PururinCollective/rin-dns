# 🏕️ RIN — Resolved If Named

A small DNS gatekeeper for an open NGINX reverse proxy. NGINX asks RIN for
upstream addresses. RIN answers only for the names that AdGuard Home sends to
the proxy, and refuses every other name. That way the proxy cannot be used to
reach a name nobody rewrote.

<sub>Mascot: Shima Rin (Yuru Camp△), who camps alone and only lets in who she means to.</sub>

```
 client ──► AdGuard Home ──► "www.example.org is 151.158.198.52" (the proxy)
 client ──► NGINX (151.158.198.52) ── Host / SNI: www.example.org
                 │
                 └─► RIN :10053  "www.example.org A?"
                        │  on the list?  AdGuardHome.yaml rewrites + user_rules
                        ├─ yes → ask the upstreams (parallel) → real address
                        └─ no  → REFUSED → NGINX: 502, nothing proxied
```

| | |
|---|---|
| Listens | `0.0.0.0@10053` and `[::]@10053`, UDP and TCP |
| Answers | `A` and `AAAA` only; every other type gets REFUSED |
| The list | DNS rewrites and custom filtering rules in `/opt/AdGuardHome/AdGuardHome.yaml` |
| Reload | automatic, within `watch-interval` (2 s); `systemctl reload rin` for immediately |
| Upstreams | queried in parallel, first good answer wins; `ordered` is the other mode |
| Identity | TXT at `rin.sakurako.oomuro` |
| Install | `/opt/rin-dns/bin/rin` and `/opt/rin-dns/bin/rin.conf` |
| Language | C99 + POSIX, no dependencies, libc and pthreads only |

## 📦 Install

```bash
git clone <this repository> /opt/rin-dns
cd /opt/rin-dns && make && make test
sudo make install-service
sudo systemctl enable --now rin
```

Cloned to `/opt/rin-dns`, `make` builds the binary and config straight into
place. Cloned somewhere else, `sudo make install` copies them to
`/opt/rin-dns/bin/` (or `PREFIX=...`) and keeps an existing `rin.conf`.

> [!NOTE]
> RIN runs as root because AdGuard Home keeps `AdGuardHome.yaml` 0600 root.
> The unit takes away every capability, so root here only means "the owner
> of that file". See [`contrib/rin.service`](contrib/rin.service).

## 🗒️ What counts as "on the list"

A name is answered when AdGuard sends it to a `proxy-address`, directly or
through CNAMEs:

| AdGuardHome.yaml | Example | Matches |
|---|---|---|
| Rewrite, exact | `domain: mikrotik.com` → `151.158.198.52` | that name |
| Rewrite, wildcard | `domain: *.example.org` | names below it, not itself |
| Rewrite to a name | `www.speedtest.net` → `www.speedtest.net.cdn.cloudflare.net` | followed to that name's own rewrite |
| `$dnsrewrite` rule | `\|\|redd.it^$dnsrewrite=NOERROR;A;151.158.198.52` | the name and its subdomains |
| Regex rule | `/.*reddit.*/$dnsrewrite=...` | any name the regex matches |
| Short form | `\|\|x.org^$dnsrewrite=151.158.198.52` | as above |
| Hosts line | `151.158.198.52 host.example` | exactly that name |
| Exception | `@@\|\|x.org^$dnsrewrite` | cancels `$dnsrewrite` rules for it |

A rewrite to some other address (`sg3.ipv6.vpn.airdns.org` → `2a0a:...`) does
not count. Neither do `NXDOMAIN`, `SRV` and other non-address rewrites,
disabled rewrites, or everything when `rewrites_enabled: false`. Rules with
`$client=`, `$ctag=`, `$denyallow=` or `$badfilter` are skipped and logged,
because RIN cannot evaluate them.

Check a name, or the whole list, without starting the server:

```bash
/opt/rin-dns/bin/rin -t old.reddit.com
```

```
old.reddit.com: answered, by rule "/.*reddit.*/$dnsrewrite=NOERROR;A;151.158.198.52" (line 178)
```

```bash
/opt/rin-dns/bin/rin -l
```

## 🔧 NGINX

Point every `resolver` at RIN, and use variables in `proxy_pass` so NGINX
resolves at request time:

```nginx
# HTTP: route by Host
http {
    resolver 127.0.0.1:10053 valid=60s ipv6=on;
    resolver_timeout 5s;

    server {
        listen 80;
        location / {
            proxy_pass http://$host;
            proxy_set_header Host $host;
        }
    }
}

# HTTPS: pass TLS through by SNI
stream {
    resolver 127.0.0.1:10053 valid=60s ipv6=on;

    server {
        listen 443;
        ssl_preread on;
        proxy_pass $ssl_preread_server_name:443;
    }
}
```

A name not on the list shows up in NGINX's error log as
`could not be resolved (5: Operation refused)`.

### Custom 502 page

On the HTTP side, a refused name (or a site that doesn't answer) gets NGINX's
plain 502 page. [`contrib/502.html`](contrib/502.html) is a friendlier one
that shows which hop failed and a request ID to quote. Copy it to
`/etc/nginx/errors/__rin/502.html` and add this to the HTTP `server`:

```nginx
    error_page 502 /__rin/502.html;
    location = /__rin/502.html {
        root /etc/nginx/errors;
        internal;     # not reachable as a normal URL
        ssi on;       # fills in the time, host, request ID and client IP
    }
```

The odd path keeps it from hiding a real `/502.html` on a proxied site.
NGINX's own 502 needs nothing more; to show the page when a backend returns
502 itself as well, add `proxy_intercept_errors on;`.

There is no page on 443. The `stream` block passes TLS through without the
site's certificate, so for a refused name NGINX can only close the connection,
and the browser shows a connection error.

## ⚙️ Configuration

Every setting is documented where it lives, in [`rin.conf`](rin.conf), at its
default. The ones that matter most:

| Setting | Default | |
|---|---|---|
| `listen` | `0.0.0.0@10053`, `[::]@10053` | repeat for more |
| `allow` | anyone | CIDR; others get no reply |
| `adguard-config` | `/opt/AdGuardHome/AdGuardHome.yaml` | |
| `watch-interval` | `2s` | how often the file is checked |
| `proxy-address` | none | the NGINX addresses; set them |
| `upstream` | none | `ip`, `ip:port`, `[v6]:port` |
| `upstream-mode` | `parallel` | or `ordered` |
| `upstream-timeout` | `2500ms` | then SERVFAIL |
| `loop-guard` | `yes` | drop upstream answers containing a proxy address |
| `deny-rcode` | `refused` | or `nxdomain`, `servfail` |
| `identity` | `yes` | the TXT probe |
| `log-queries` | `no` | one line per query, with the deciding rule |

> [!WARNING]
> Never use AdGuard Home as an upstream. It would answer with the proxy
> address and NGINX would proxy to itself. The loop guard drops such answers
> and logs the upstream, but the fix is to remove it from the list.

## 🔍 Identity probe

```bash
dig @127.0.0.1 -p 10053 rin.sakurako.oomuro TXT +short
```

```
"rin=1.0.0" "uptime=1" "rewrites=13" "rules=52" "loaded=0" "upstreams=8" "mode=parallel"
```

`loaded=` is the number of seconds since the list was last read. `build=` is
added when the binary is built from a git checkout. The probe never includes an
address: anyone who can reach the port can ask it. Set `identity: no` to turn it off.

## 📈 Operating

| | |
|---|---|
| `systemctl reload rin` | re-read AdGuardHome.yaml now |
| `kill -USR1 $(pidof rin)` | log counters |
| `journalctl -u rin` | the log; a reload lists the entries added (`+`) and removed (`-`) |
| `rin -n` | check rin.conf and AdGuardHome.yaml, then exit |

If AdGuardHome.yaml cannot be read or parsed, RIN keeps the list it already
has and logs the error. At startup there is no previous list, so RIN refuses
every name until the file can be read. A gatekeeper should fail closed.

## 📜 Licence

GPL-2.0-only; see [`LICENSE`](LICENSE). Copyright 2026 Pururin Collective.

<sub>Built in the same style as [Elpis Resolver](https://github.com/PururinCollective/elpis-resolver).</sub>
