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
