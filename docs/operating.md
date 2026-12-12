# 📈 Operating RIN

[← Back to README](../README.md)

## Everyday commands

| Command | What it does |
|---|---|
| `systemctl reload rin` | re-read AdGuardHome.yaml now |
| `kill -USR1 $(pidof rin)` | log counters |
| `journalctl -u rin` | the log; a reload lists the entries added (`+`) and removed (`-`) |
| `rin -n` | check rin.conf and AdGuardHome.yaml, then exit |
| `rin -t <name>` | say whether a name is answered, and by which rule |
| `rin -l` | print the whole list |

## 🔍 Identity probe

```bash
dig @127.0.0.1 -p 10053 rin.sakurako.oomuro TXT +short
```

```
"rin=1.0.0" "uptime=1" "rewrites=13" "rules=52" "loaded=0" "upstreams=8" "mode=parallel"
```

- `loaded=` is the number of seconds since the list was last read.
- `build=` is added when the binary is built from a git checkout.

The probe never includes an address: anyone who can reach the port can ask
it. Set `identity: no` in `rin.conf` to turn it off.

## When AdGuardHome.yaml is broken

If the file cannot be read or parsed, RIN keeps the list it already has and
logs the error. At startup there is no previous list, so RIN refuses every
name until the file can be read. A gatekeeper should fail closed.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| NGINX logs `could not be resolved (5: Operation refused)` | the name is not on the list; check with `rin -t <name>` |
| Every name is refused right after start | AdGuardHome.yaml could not be read; see `journalctl -u rin` |
| Log says the loop guard dropped an answer | an upstream answers with the proxy address (often AdGuard Home itself); remove it |
| Answers are SERVFAIL | no upstream answered within `upstream-timeout` |
