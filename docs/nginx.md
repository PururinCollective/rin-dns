# 🔧 NGINX setup

[← Back to README](../README.md)

Point every `resolver` at RIN, and use variables in `proxy_pass` so NGINX
resolves at request time (a fixed name in `proxy_pass` is resolved once at
startup and never asks RIN again).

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

## Custom 502 page

On the HTTP side, a refused name (or a site that doesn't answer) gets NGINX's
plain 502 page. [`contrib/502.html`](../contrib/502.html) is a friendlier one
that shows which hop failed and a request ID to quote.

1. Copy it into place:

   ```bash
   sudo mkdir -p /etc/nginx/errors/__rin
   sudo cp contrib/502.html /etc/nginx/errors/__rin/502.html
   ```

2. Add this to the HTTP `server`:

   ```nginx
       error_page 502 /__rin/502.html;
       location = /__rin/502.html {
           root /etc/nginx/errors;
           internal;     # not reachable as a normal URL
           ssi on;       # fills in the time, host, request ID and client IP
       }
   ```

3. Reload NGINX: `sudo nginx -t && sudo systemctl reload nginx`.

The odd path keeps it from hiding a real `/502.html` on a proxied site.
NGINX's own 502 needs nothing more; to show the page when a backend returns
502 itself as well, add `proxy_intercept_errors on;`.

There is no page on 443. The `stream` block passes TLS through without the
site's certificate, so for a refused name NGINX can only close the connection,
and the browser shows a connection error.

## Caching a site

A slow upstream, such as MikroTik's download servers seen from Malaysia, can
be cached on the HTTP side. Give it a `server` block of its own. A `server_name`
match wins over the catch-all `listen 80` server, so every other host is
proxied as before.

1. Create the cache folder, owned by the user NGINX runs as (`www-data` on
   Debian and Ubuntu, `nginx` on RHEL):

   ```bash
   sudo mkdir -p /var/cache/nginx/mikrotik
   sudo chown www-data: /var/cache/nginx/mikrotik
   ```

2. Add the cache zone and the server to the `http` block:

   ```nginx
       # 20 GB at most; an entry nobody asks for in 90 days is dropped
       proxy_cache_path /var/cache/nginx/mikrotik
                        levels=1:2 keys_zone=mikrotik:10m
                        max_size=20g inactive=90d use_temp_path=off;

       server {
           listen 80;
           server_name download.mikrotik.com upgrade.mikrotik.com;

           proxy_set_header   Host $host;
           proxy_http_version 1.1;
           proxy_set_header   Connection "";
           proxy_cache        mikrotik;
           proxy_cache_key    $host$uri;      # ignore ?query strings
           proxy_cache_revalidate on;
           proxy_cache_use_stale error timeout updating http_500 http_502 http_503 http_504;
           proxy_cache_lock   on;             # one upstream fetch per file
           proxy_cache_lock_timeout 10m;      # big files, slow link
           proxy_cache_lock_age     10m;
           add_header X-Cache-Status $upstream_cache_status always;

           # Firmware and packages: the version is in the path, so a file never changes
           location ~* \.(npk|zip|img|iso|vdi|vmdk|ova|vhdx|exe|dmg|tar\.gz)$ {
               proxy_pass http://$host;
               proxy_ignore_headers Cache-Control Expires Set-Cookie;
               proxy_cache_valid 200 90d;
               proxy_cache_valid 404 1m;
           }

           # Everything else (indexes, changelogs): cache briefly
           location / {
               proxy_pass http://$host;
               proxy_cache_valid 200 10m;
               proxy_cache_valid 404 1m;
           }
       }
   ```

3. In AdGuard Home, rewrite both names to the proxy's address. Then check
   that RIN allows them: `rin -t download.mikrotik.com` and
   `rin -t upgrade.mikrotik.com`. A refused name is never fetched, so there is
   nothing to cache.

   `/tool/fetch` and browsers download from `download.mikrotik.com`.
   RouterOS's own Check For Updates and Download (in WinBox, or
   `/system/package/update`) uses `upgrade.mikrotik.com`. Without that name,
   WinBox updates stay slow while `/tool/fetch` is fast.

   Rewrite the name itself, as an address. `upgrade.mikrotik.com` is a CNAME to
   `global-balancer-e.mikrotik.com`, but a rewrite of that target does nothing
   useful: NGINX picks the server by the `Host` header, which is still
   `upgrade.mikrotik.com`, and that is also the name NGINX asks RIN for. The
   real CNAME chain is still followed on the proxy's side, when RIN asks the
   upstream resolvers.

4. Reload NGINX: `sudo nginx -t && sudo systemctl reload nginx`.

5. Fetch the same file twice. The first answer says `X-Cache-Status: MISS`,
   the second `HIT`:

   ```bash
   curl -sI http://download.mikrotik.com/routeros/<version>/<file>.npk | grep -i x-cache
   ```

Some things to know:

- Only plain HTTP is cached. The `stream` block passes TLS through without
  ever seeing the file, so a download over `https://` stays as slow as before.
  Have routers and users fetch over `http://`.
- The "latest version" files on `upgrade.mikrotik.com` (`NEWEST…`) change
  with each release. They don't match the firmware extensions, so they fall
  into the ten-minute `location /`, and routers see a new release within ten
  minutes.
- The cache key holds the host, so the same firmware is fetched once for each
  of the two names.
- A router keeps the old DNS answer until its TTL runs out. After adding the
  rewrites, flush its cache (`/ip/dns/cache/flush`) and check that
  `:put [:resolve upgrade.mikrotik.com]` gives the proxy's address.
- Resumed downloads work. With caching on, NGINX fetches the whole file once
  and serves byte ranges from the cache.
- `proxy_cache_lock` makes clients asking for the same file at the same time
  wait for one fetch, instead of each pulling it across the slow link. A file
  that takes longer than `proxy_cache_lock_timeout` to arrive sends the
  waiting clients upstream uncached; raise it if your files are bigger or your
  link slower.

The same pattern works for any other slow host: copy the block, give it its
own `keys_zone` and cache folder, and change `server_name` and the extensions.

### Faster first downloads: slices

Above, the first request for a file (the `MISS`) is one connection to the
upstream, and it is only as fast as that one connection across the slow
link. With the slice module, NGINX caches a file as fixed-size pieces, each a
cache entry of its own. When a client asks for several byte ranges at once,
NGINX fetches the missing pieces from the upstream at the same time. An
interrupted download also keeps the pieces it finished.

1. Check that NGINX has the module and that the upstream answers byte ranges
   with `206 Partial Content`:

   ```bash
   nginx -V 2>&1 | grep -o with-http_slice_module
   curl -sI -r 0-0 http://download.mikrotik.com/routeros/<version>/<file>.npk | head -1
   curl -sI -r 0-0 http://upgrade.mikrotik.com/routeros/<version>/<file>.npk | head -1
   ```

2. Replace the firmware `location`:

   ```nginx
           location ~* \.(npk|zip|img|iso|vdi|vmdk|ova|vhdx|exe|dmg|tar\.gz)$ {
               slice 4m;
               proxy_cache_key   $host$uri$slice_range;
               proxy_set_header  Range $slice_range;

               # repeated on purpose: a proxy_set_header here hides the server's
               proxy_set_header  Host $host;
               proxy_set_header  Connection "";

               proxy_pass http://$host;
               proxy_ignore_headers Cache-Control Expires Set-Cookie;
               proxy_cache_valid 200 206 90d;
               proxy_cache_valid 404 1m;
           }
   ```

   Keep the repeated headers. A location that sets any `proxy_set_header`
   inherits none from its `server`, and without `Host` the upstream request
   goes out under the wrong name. Add any others your `server` sets, such as
   `X-Forwarded-For`.

3. Reload NGINX: `sudo nginx -t && sudo systemctl reload nginx`.

The new key holds the slice, so files cached before the change are fetched
once more; the old entries go after `inactive` (90 days) unused.

A router or WinBox asks for one range at a time, so slices alone don't speed
up its first download. A download manager that splits a file over several
connections does: its pieces become parallel upstream fetches. To have every
router get a `HIT`, fetch each new release that way before they ask for it,
from any machine that uses AdGuard for DNS, under the name the routers use:

```bash
aria2c -x 16 -s 16 -k 4M -d /tmp --allow-overwrite=true http://upgrade.mikrotik.com/routeros/<version>/<file>.npk
```

`-k 4M` matches aria2's pieces to the 4 MB slices.

### Looking inside the cache

Free NGINX has no cache viewer, but the cache is plain files: each one starts
with a `KEY: ` line holding the cache key, which here is the host and path.
With slices, a file is several entries, each key ending in its byte range
(`…npkbytes=0-4194303`).

How big it is, and how many files:

```bash
sudo du -sh /var/cache/nginx/mikrotik
sudo find /var/cache/nginx/mikrotik -type f | wc -l
```

Every cached URL with its size:

```bash
sudo find /var/cache/nginx/mikrotik -type f -exec sh -c 'printf "%s\t%s\n" "$(du -h "$1" | cut -f1)" "$(grep -a -m1 "^KEY: " "$1" | cut -c6-)"' _ {} \; | sort -k2
```

To drop one file, with or without slices, delete every entry whose key starts
with its host and path. NGINX fetches it again on the next request:

```bash
sudo find /var/cache/nginx/mikrotik -type f -exec sh -c 'head -c 1024 "$1" | grep -aqF "KEY: $2" && echo "$1"' _ {} 'download.mikrotik.com/routeros/7.25.3/routeros-7.25.3-arm64.npk' \; | sudo xargs -r rm -v
```

To empty the whole cache, keep the folder and delete what's in it:
`sudo find /var/cache/nginx/mikrotik -mindepth 1 -delete`.

To see `HIT`, `MISS`, `REVALIDATED` or `STALE` for every request, add a log
format to the `http` block:

```nginx
    log_format cache '$remote_addr [$time_local] "$request" $status $body_bytes_sent $upstream_cache_status';
```

and a log to the cached `server`:

```nginx
        access_log /var/log/nginx/mikrotik-cache.log cache;
```

Reload, then watch it with `tail -f /var/log/nginx/mikrotik-cache.log`.
