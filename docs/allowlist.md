# 🗒️ Which names are allowed

[← Back to README](../README.md)

RIN reads its list from `/opt/AdGuardHome/AdGuardHome.yaml`: the DNS rewrites
and the custom filtering rules. A name is answered when AdGuard sends it to a
`proxy-address`, directly or through CNAMEs. Every other name is refused.

## What counts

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

## What does not count

- A rewrite to some other address (`sg3.ipv6.vpn.airdns.org` → `2a0a:...`).
- `NXDOMAIN`, `SRV` and other non-address rewrites.
- Disabled rewrites, and every rewrite when `rewrites_enabled: false`.
- Rules with `$client=`, `$ctag=`, `$denyallow=` or `$badfilter`. RIN cannot
  evaluate these, so it skips them and logs it.

## Checking a name

Check one name, or print the whole list, without starting the server:

```bash
/opt/rin-dns/bin/rin -t old.reddit.com
```

```
old.reddit.com: answered, by rule "/.*reddit.*/$dnsrewrite=NOERROR;A;151.158.198.52" (line 178)
```

```bash
/opt/rin-dns/bin/rin -l
```

## Reloading

RIN checks the file every `watch-interval` (2 s by default) and picks up
changes on its own. To reload now:

```bash
sudo systemctl reload rin
```

If the file cannot be read or parsed, RIN keeps the list it already has and
logs the error. At startup there is no previous list, so RIN refuses every
name until the file can be read. A gatekeeper should fail closed.
