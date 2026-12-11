# Changelog

## Unreleased

First version, 1.0.0.

RIN listens on 10053 (UDP and TCP) and answers A and AAAA only for names that
AdGuard Home rewrites to the NGINX proxy. It reads those names from the DNS
rewrites and `$dnsrewrite`/hosts-style custom rules in AdGuardHome.yaml, and
follows the file as it changes. Upstream resolvers are asked in parallel (or
in order), with TCP fallback on truncation and a loop guard against an
upstream that answers with the proxy's own address. Every other name is
refused. An identity probe answers TXT at `rin.sakurako.oomuro`.
