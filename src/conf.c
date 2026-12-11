/*
 * conf.c -- rin.conf parsing.
 *
 * The same boring format as elpis.conf: one "key: value" per line, '#'
 * comments, and a repeated key builds a list.  The first line of a list
 * key replaces the built-in default rather than adding to it.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/conf.h"
#include "rin/dns.h"
#include "rin/log.h"

#include <errno.h>
#include <limits.h>
#include <strings.h>
#include <unistd.h>
#include <sys/stat.h>

void rin_conf_defaults(rin_conf_t *c)
{
    memset(c, 0, sizeof *c);

    /* Every interface, both families, as the NGINX host is the only thing
     * meant to reach it and the firewall decides who else can.  IPv6
     * listeners are IPV6_V6ONLY, so both lines are needed. */
    rin_addr_parse(&c->listen[0], "0.0.0.0@10053", RIN_DEFAULT_PORT);
    rin_addr_parse(&c->listen[1], "[::]@10053", RIN_DEFAULT_PORT);
    c->n_listen = 2;
    c->listen_udp = true;
    c->listen_tcp = true;

    snprintf(c->adguard_config, sizeof c->adguard_config, "%s", RIN_DEFAULT_ADGUARD);
    c->watch_interval_ms = 2000;

    c->upstream_mode = RIN_MODE_PARALLEL;
    c->upstream_timeout_ms = 2500;
    c->upstream_stagger_ms = 300;

    c->loop_guard = true;
    c->deny_rcode = RIN_RCODE_REFUSED;

    c->udp_workers = 8;
    c->tcp_max_clients = 64;
    c->tcp_idle_ms = 10000;

    c->identity = true;
    c->log_queries = false;
    c->log_level = RIN_LOG_INFO;
}

static int parse_bool(const char *v, bool *out)
{
    if (!strcasecmp(v, "yes") || !strcasecmp(v, "true") || !strcasecmp(v, "on") || !strcmp(v, "1")) {
        *out = true;
        return 0;
    }
    if (!strcasecmp(v, "no") || !strcasecmp(v, "false") || !strcasecmp(v, "off") || !strcmp(v, "0")) {
        *out = false;
        return 0;
    }
    return -1;
}

static int parse_int(const char *v, int lo, int hi, int *out)
{
    char *end;
    long n;
    errno = 0;
    n = strtol(v, &end, 10);
    if (errno != 0 || end == v || *end != '\0' || n < lo || n > hi)
        return -1;
    *out = (int)n;
    return 0;
}

/* "500ms", "2s", "1m", or a bare number in the key's own unit. */
static int parse_ms(const char *v, int unit_ms, int lo, int hi, int *out)
{
    char *end;
    long n, mul = unit_ms;
    errno = 0;
    n = strtol(v, &end, 10);
    if (errno != 0 || end == v || n < 0)
        return -1;
    if (!strcmp(end, "ms"))
        mul = 1;
    else if (!strcmp(end, "s"))
        mul = 1000;
    else if (!strcmp(end, "m"))
        mul = 60000;
    else if (*end != '\0')
        return -1;
    if (n > (long)hi / mul)
        return -1;
    n *= mul;
    if (n < lo || n > hi)
        return -1;
    *out = (int)n;
    return 0;
}

int rin_conf_load(rin_conf_t *c, const char *path)
{
    FILE *fp = fopen(path, "r");
    char line[2048];
    int lineno = 0, errors = 0;
    bool listen_seen = false, upstream_seen = false, proxy_seen = false;

    if (fp == NULL) {
        rin_err("%s: %s", path, strerror(errno));
        return -1;
    }
    snprintf(c->path, sizeof c->path, "%s", path);

    while (fgets(line, sizeof line, fp) != NULL) {
        char *hash, *colon, *key, *val;
        bool bad = false;

        lineno++;
        if ((hash = strchr(line, '#')) != NULL)
            *hash = '\0';
        key = rin_trim(line);
        if (*key == '\0')
            continue;
        colon = strchr(key, ':');
        if (colon == NULL) {
            rin_err("%s:%d: expected \"key: value\"", path, lineno);
            errors++;
            continue;
        }
        *colon = '\0';
        key = rin_trim(key);
        val = rin_trim(colon + 1);

        if (!strcmp(key, "listen")) {
            if (!listen_seen) {
                c->n_listen = 0;
                listen_seen = true;
            }
            if (c->n_listen >= RIN_MAX_LISTEN)
                bad = true;
            else if (rin_addr_parse(&c->listen[c->n_listen], val, RIN_DEFAULT_PORT) == 0)
                c->n_listen++;
            else
                bad = true;
        } else if (!strcmp(key, "listen-udp")) {
            bad = parse_bool(val, &c->listen_udp) != 0;
        } else if (!strcmp(key, "listen-tcp")) {
            bad = parse_bool(val, &c->listen_tcp) != 0;
        } else if (!strcmp(key, "adguard-config")) {
            bad = *val == '\0' || strlen(val) >= sizeof c->adguard_config;
            if (!bad)
                snprintf(c->adguard_config, sizeof c->adguard_config, "%s", val);
        } else if (!strcmp(key, "watch-interval")) {
            bad = parse_ms(val, 1000, 100, 3600000, &c->watch_interval_ms) != 0;
        } else if (!strcmp(key, "upstream")) {
            if (!upstream_seen) {
                c->n_upstream = 0;
                upstream_seen = true;
            }
            if (c->n_upstream >= RIN_MAX_UPSTREAM)
                bad = true;
            else if (rin_addr_parse(&c->upstream[c->n_upstream], val, 53) == 0)
                c->n_upstream++;
            else
                bad = true;
        } else if (!strcmp(key, "upstream-mode")) {
            if (!strcasecmp(val, "parallel"))
                c->upstream_mode = RIN_MODE_PARALLEL;
            else if (!strcasecmp(val, "ordered"))
                c->upstream_mode = RIN_MODE_ORDERED;
            else
                bad = true;
        } else if (!strcmp(key, "upstream-timeout")) {
            bad = parse_ms(val, 1, 100, 60000, &c->upstream_timeout_ms) != 0;
        } else if (!strcmp(key, "upstream-stagger")) {
            bad = parse_ms(val, 1, 10, 30000, &c->upstream_stagger_ms) != 0;
        } else if (!strcmp(key, "proxy-address")) {
            if (!proxy_seen) {
                c->n_proxy = 0;
                proxy_seen = true;
            }
            if (c->n_proxy >= RIN_MAX_PROXY)
                bad = true;
            else if (rin_ip_parse(&c->proxy[c->n_proxy], val) == 0)
                c->n_proxy++;
            else
                bad = true;
        } else if (!strcmp(key, "loop-guard")) {
            bad = parse_bool(val, &c->loop_guard) != 0;
        } else if (!strcmp(key, "deny-rcode")) {
            if (!strcasecmp(val, "refused"))
                c->deny_rcode = RIN_RCODE_REFUSED;
            else if (!strcasecmp(val, "nxdomain"))
                c->deny_rcode = RIN_RCODE_NXDOMAIN;
            else if (!strcasecmp(val, "servfail"))
                c->deny_rcode = RIN_RCODE_SERVFAIL;
            else
                bad = true;
        } else if (!strcmp(key, "allow")) {
            if (c->n_allow >= RIN_MAX_ALLOW)
                bad = true;
            else if (rin_cidr_parse(&c->allow[c->n_allow], val) == 0)
                c->n_allow++;
            else
                bad = true;
        } else if (!strcmp(key, "udp-workers")) {
            bad = parse_int(val, 1, 256, &c->udp_workers) != 0;
        } else if (!strcmp(key, "tcp-max-clients")) {
            bad = parse_int(val, 1, 4096, &c->tcp_max_clients) != 0;
        } else if (!strcmp(key, "tcp-idle-timeout")) {
            bad = parse_ms(val, 1000, 500, 600000, &c->tcp_idle_ms) != 0;
        } else if (!strcmp(key, "identity")) {
            bad = parse_bool(val, &c->identity) != 0;
        } else if (!strcmp(key, "log-queries")) {
            bad = parse_bool(val, &c->log_queries) != 0;
        } else if (!strcmp(key, "log-level")) {
            bad = rin_log_level_parse(val, &c->log_level) != 0;
        } else {
            /* A typo should not pass silently, but a newer rin.conf read by
             * an older binary should still start. */
            rin_warn("%s:%d: unknown setting \"%s\", ignored", path, lineno, key);
            continue;
        }
        if (bad) {
            rin_err("%s:%d: bad value for %s: \"%s\"", path, lineno, key, val);
            errors++;
        }
    }
    fclose(fp);
    return errors ? -1 : 0;
}

static bool readable(const char *p)
{
    struct stat st;
    return stat(p, &st) == 0 && S_ISREG(st.st_mode);
}

int rin_conf_find(char *out, size_t n, const char *argv0)
{
    char self[PATH_MAX];
    ssize_t l = readlink("/proc/self/exe", self, sizeof self - 1);

    if (l > 0) {
        self[l] = '\0';
    } else if (argv0 != NULL && strchr(argv0, '/') != NULL && strlen(argv0) < sizeof self) {
        snprintf(self, sizeof self, "%s", argv0);
    } else {
        self[0] = '\0';
    }

    if (self[0]) {
        char *slash = strrchr(self, '/');
        if (slash != NULL) {
            *slash = '\0';
            /* 1. next to the binary: /opt/rin-dns/bin/rin.conf */
            snprintf(out, n, "%s/rin.conf", self);
            if (readable(out))
                return 0;
            /* 2. one up, when the binary sits in a bin/ directory */
            slash = strrchr(self, '/');
            if (slash != NULL && !strcmp(slash, "/bin")) {
                *slash = '\0';
                snprintf(out, n, "%s/rin.conf", self[0] ? self : "");
                if (readable(out))
                    return 0;
            }
        }
    }
    snprintf(out, n, "/etc/rin/rin.conf");
    if (readable(out))
        return 0;
    snprintf(out, n, "/etc/rin.conf");
    if (readable(out))
        return 0;
    out[0] = '\0';
    return -1;
}
