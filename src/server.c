/*
 * server.c -- listen on UDP and TCP, and decide each query.
 *
 * Threads, not an event loop: a query that passes the gate waits on the
 * upstreams for up to upstream-timeout, and NGINX sends few enough queries
 * (it caches answers for their TTL, or for resolver ... valid=) that a pool
 * of blocking workers per UDP socket and a thread per TCP connection is
 * the simplest thing that is fast enough.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/server.h"
#include "rin/dns.h"
#include "rin/gate.h"
#include "rin/log.h"
#include "rin/upstream.h"

#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <strings.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static struct {
    pthread_mutex_t lock;
    uint64_t queries, answered, denied, other_type, failed, malformed, acl, identity, tcp;
} g_st = { PTHREAD_MUTEX_INITIALIZER, 0, 0, 0, 0, 0, 0, 0, 0, 0 };

static uint64_t g_start_ms;
static int      g_tcp_active;
static pthread_mutex_t g_tcp_lock = PTHREAD_MUTEX_INITIALIZER;

#define COUNT(field) do { pthread_mutex_lock(&g_st.lock); g_st.field++; \
                          pthread_mutex_unlock(&g_st.lock); } while (0)

void rin_server_set_start(uint64_t ms)
{
    g_start_ms = ms;
}

void rin_server_log_stats(void)
{
    rin_rules_counts_t ct;
    uint64_t loaded;

    rin_gate_counts(&ct, &loaded);
    pthread_mutex_lock(&g_st.lock);
    rin_info("stats: %llu queries, %llu answered, %llu refused by the gate, "
             "%llu not A/AAAA, %llu upstream failures, %llu malformed, "
             "%llu outside allow, %llu identity, %llu over TCP; "
             "%zu rewrites + %zu rules loaded %llus ago",
             (unsigned long long)g_st.queries, (unsigned long long)g_st.answered,
             (unsigned long long)g_st.denied, (unsigned long long)g_st.other_type,
             (unsigned long long)g_st.failed, (unsigned long long)g_st.malformed,
             (unsigned long long)g_st.acl, (unsigned long long)g_st.identity,
             (unsigned long long)g_st.tcp, ct.rewrites, ct.rules,
             (unsigned long long)((rin_now_ms() - loaded) / 1000u));
    pthread_mutex_unlock(&g_st.lock);
}

static bool client_allowed(const rin_conf_t *c, const struct sockaddr *from)
{
    rin_ip_t ip;
    int i;
    if (c->n_allow == 0)
        return true;
    rin_ip_from_sockaddr(&ip, from);
    for (i = 0; i < c->n_allow; i++)
        if (rin_cidr_match(&c->allow[i], &ip))
            return true;
    return false;
}

static const char *type_name(uint16_t t)
{
    switch (t) {
    case RIN_TYPE_A: return "A";
    case RIN_TYPE_AAAA: return "AAAA";
    case RIN_TYPE_CNAME: return "CNAME";
    case RIN_TYPE_TXT: return "TXT";
    case RIN_TYPE_ANY: return "ANY";
    case 2: return "NS";
    case 6: return "SOA";
    case 12: return "PTR";
    case 15: return "MX";
    case 33: return "SRV";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    default: return "other";
    }
}

/*
 * The identity probe, as Elpis has one:
 *
 *   dig @127.0.0.1 -p 10053 rin.sakurako.oomuro TXT +short
 *
 * It says which program is answering and how its rule set looks, so a
 * monitor can tell RIN is up and has read AdGuardHome.yaml.  What it never
 * says is any address -- not the upstreams, not the proxy: anyone who can
 * reach the port can ask, and those are the operator's to hand out.
 * `identity: no` in rin.conf turns it off.
 */
static size_t identity(const rin_conf_t *c, const uint8_t *m, const rin_query_t *q,
                       uint8_t *out, size_t cap)
{
    char s[10][64];
    const char *p[10];
    int n = 0, i;
    rin_rules_counts_t ct;
    uint64_t loaded, now = rin_now_ms();

    if (q->qtype != RIN_TYPE_TXT && q->qtype != RIN_TYPE_ANY)
        return rin_dns_answer_rcode(m, q, RIN_RCODE_NOERROR, out, cap);

    rin_gate_counts(&ct, &loaded);
    snprintf(s[n++], sizeof s[0], "rin=%s", RIN_VERSION);
    if (RIN_BUILD[0])
        snprintf(s[n++], sizeof s[0], "build=%s", RIN_BUILD);
    snprintf(s[n++], sizeof s[0], "uptime=%llu",
             (unsigned long long)((now - g_start_ms) / 1000u));
    snprintf(s[n++], sizeof s[0], "rewrites=%zu", ct.rewrites);
    snprintf(s[n++], sizeof s[0], "rules=%zu", ct.rules);
    if (loaded)
        snprintf(s[n++], sizeof s[0], "loaded=%llu",
                 (unsigned long long)((now - loaded) / 1000u));
    else
        snprintf(s[n++], sizeof s[0], "loaded=never");
    snprintf(s[n++], sizeof s[0], "upstreams=%d", c->n_upstream);
    snprintf(s[n++], sizeof s[0], "mode=%s",
             c->upstream_mode == RIN_MODE_ORDERED ? "ordered" : "parallel");
    for (i = 0; i < n; i++)
        p[i] = s[i];
    return rin_dns_answer_txt(m, q, p, n, out, cap);
}

size_t rin_handle(const rin_conf_t *c, const uint8_t *m, size_t n,
                  const struct sockaddr *from, bool tcp, uint8_t *out, size_t cap)
{
    rin_query_t q;
    rin_resp_t ri;
    rin_up_info_t ui;
    char why[1024], who[80];
    size_t len, limit;
    int rc;

    if (!client_allowed(c, from)) {
        COUNT(acl);
        return 0;
    }
    COUNT(queries);
    if (tcp)
        COUNT(tcp);

    rc = rin_dns_parse_query(m, n, &q);
    if (rc == RIN_DNS_DROP) {
        COUNT(malformed);
        return 0;
    }
    if (rc > 0) {
        COUNT(malformed);
        return rin_dns_answer_rcode(m, &q, rc, out, cap);
    }
    if (q.qclass != RIN_CLASS_IN)
        return rin_dns_answer_rcode(m, &q, RIN_RCODE_REFUSED, out, cap);

    if (c->identity && !strcmp(q.name, RIN_IDENTITY_NAME)) {
        COUNT(identity);
        return identity(c, m, &q, out, cap);
    }

    if (q.qtype != RIN_TYPE_A && q.qtype != RIN_TYPE_AAAA) {
        COUNT(other_type);
        if (c->log_queries) {
            rin_sockaddr_str(from, who, sizeof who);
            rin_info("refuse %s %s from %s: only A and AAAA are answered",
                     q.name, type_name(q.qtype), who);
        }
        return rin_dns_answer_rcode(m, &q, RIN_RCODE_REFUSED, out, cap);
    }

    if (!q.name_ok || !rin_gate_check(q.name, why, sizeof why)) {
        COUNT(denied);
        if (c->log_queries) {
            rin_sockaddr_str(from, who, sizeof who);
            rin_info("refuse %s %s from %s: not rewritten to the proxy",
                     q.name, type_name(q.qtype), who);
        }
        return rin_dns_answer_rcode(m, &q, c->deny_rcode, out, cap);
    }

    len = rin_upstream_resolve(c, m, &q, out, cap, &ri, &ui);
    if (len == 0) {
        COUNT(failed);
        rin_warn("no upstream answered %s %s within %d ms", q.name,
                 type_name(q.qtype), c->upstream_timeout_ms);
        return rin_dns_answer_rcode(m, &q, RIN_RCODE_SERVFAIL, out, cap);
    }
    if (c->log_queries) {
        char addrs[512], up[80];
        rin_dns_addrs(out, len, q.qend, addrs, sizeof addrs);
        rin_sockaddr_str(from, who, sizeof who);
        rin_addr_str(&c->upstream[ui.index], up, sizeof up);
        rin_info("answer %s %s from %s: %s via %s%s in %u ms [%s]",
                 q.name, type_name(q.qtype), who,
                 addrs[0] ? addrs : (ri.rcode == RIN_RCODE_NXDOMAIN ? "NXDOMAIN" : "no address"),
                 up, ui.tcp ? " (TCP)" : "", ui.ms, why);
    }

    if (tcp) {
        limit = 0;
    } else if (q.edns) {
        limit = q.edns_udp < RIN_EDNS_SIZE ? q.edns_udp : RIN_EDNS_SIZE;
    } else {
        limit = 512;
    }
    len = rin_dns_finish(out, cap, &ri, m, &q, limit);
    if (len == 0) {
        COUNT(failed);
        return rin_dns_answer_rcode(m, &q, RIN_RCODE_SERVFAIL, out, cap);
    }
    COUNT(answered);
    return len;
}

/* ------------------------------------------------------------------------
 * Sockets
 * ------------------------------------------------------------------------ */

static int open_listener(const rin_addr_t *a, int type)
{
    int fd = socket(a->ss.ss_family, type, 0), one = 1;
    char as[80];

    rin_addr_str(a, as, sizeof as);
    if (fd < 0) {
        rin_err("listen %s (%s): %s", as, type == SOCK_DGRAM ? "udp" : "tcp", strerror(errno));
        return -1;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (a->ss.ss_family == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
    if (bind(fd, (const struct sockaddr *)&a->ss, a->len) != 0 ||
        (type == SOCK_STREAM && listen(fd, 128) != 0)) {
        rin_err("listen %s (%s): %s", as, type == SOCK_DGRAM ? "udp" : "tcp", strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

typedef struct {
    const rin_conf_t *c;
    int               fd;
} lsock_t;

static void *udp_worker(void *arg)
{
    lsock_t *ls = arg;
    uint8_t *in = rin_xmalloc(65536), *out = rin_xmalloc(RIN_RESP_CAP);

    for (;;) {
        struct sockaddr_storage from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(ls->fd, in, 65536, 0, (struct sockaddr *)&from, &fl);
        size_t r;

        if (n < 0) {
            if (errno != EINTR)
                rin_debug("udp recvfrom: %s", strerror(errno));
            continue;
        }
        r = rin_handle(ls->c, in, (size_t)n, (const struct sockaddr *)&from, false,
                       out, RIN_RESP_CAP);
        if (r > 0)
            sendto(ls->fd, out, r, 0, (const struct sockaddr *)&from, fl);
    }
    return NULL;
}

typedef struct {
    const rin_conf_t       *c;
    int                     fd;
    struct sockaddr_storage from;
} conn_t;

static int read_full(int fd, uint8_t *b, size_t n)
{
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, b + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const uint8_t *b, size_t n)
{
    size_t put = 0;
    while (put < n) {
        ssize_t r = write(fd, b + put, n - put);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        put += (size_t)r;
    }
    return 0;
}

static void *tcp_conn(void *arg)
{
    conn_t *cn = arg;
    uint8_t *in = rin_xmalloc(65536), *out = rin_xmalloc(RIN_RESP_CAP + 2);
    struct timeval tv;

    tv.tv_sec = cn->c->tcp_idle_ms / 1000;
    tv.tv_usec = (cn->c->tcp_idle_ms % 1000) * 1000;
    setsockopt(cn->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(cn->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    for (;;) {
        uint8_t lb[2];
        size_t ql, r;
        if (read_full(cn->fd, lb, 2) != 0)
            break;
        ql = ((size_t)lb[0] << 8) | lb[1];
        if (ql < RIN_DNS_HDR || read_full(cn->fd, in, ql) != 0)
            break;
        r = rin_handle(cn->c, in, ql, (const struct sockaddr *)&cn->from, true,
                       out + 2, RIN_RESP_CAP);
        if (r == 0 || r > 65535)
            break;
        out[0] = (uint8_t)(r >> 8);
        out[1] = (uint8_t)r;
        if (write_full(cn->fd, out, r + 2) != 0)
            break;
    }
    close(cn->fd);
    free(in);
    free(out);
    free(cn);
    pthread_mutex_lock(&g_tcp_lock);
    g_tcp_active--;
    pthread_mutex_unlock(&g_tcp_lock);
    return NULL;
}

static void *tcp_acceptor(void *arg)
{
    lsock_t *ls = arg;
    pthread_attr_t at;

    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    for (;;) {
        conn_t *cn = rin_xmalloc(sizeof *cn);
        socklen_t fl = sizeof cn->from;
        pthread_t t;
        bool full;

        cn->c = ls->c;
        cn->fd = accept(ls->fd, (struct sockaddr *)&cn->from, &fl);
        if (cn->fd < 0) {
            free(cn);
            if (errno == EMFILE || errno == ENFILE || errno == ENOMEM) {
                struct timespec ts = { 0, 100000000L };
                nanosleep(&ts, NULL);
            }
            continue;
        }
        fcntl(cn->fd, F_SETFD, FD_CLOEXEC);
        if (!client_allowed(ls->c, (const struct sockaddr *)&cn->from)) {
            COUNT(acl);
            close(cn->fd);
            free(cn);
            continue;
        }
        pthread_mutex_lock(&g_tcp_lock);
        full = g_tcp_active >= ls->c->tcp_max_clients;
        if (!full)
            g_tcp_active++;
        pthread_mutex_unlock(&g_tcp_lock);
        if (full) {
            close(cn->fd);
            free(cn);
            continue;
        }
        if (pthread_create(&t, &at, tcp_conn, cn) != 0) {
            close(cn->fd);
            free(cn);
            pthread_mutex_lock(&g_tcp_lock);
            g_tcp_active--;
            pthread_mutex_unlock(&g_tcp_lock);
        }
    }
    return NULL;
}

int rin_server_start(const rin_conf_t *c)
{
    int i, w;
    pthread_attr_t at;

    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    for (i = 0; i < c->n_listen; i++) {
        pthread_t t;
        if (c->listen_udp) {
            lsock_t *ls = rin_xmalloc(sizeof *ls);
            ls->c = c;
            if ((ls->fd = open_listener(&c->listen[i], SOCK_DGRAM)) < 0)
                return -1;
            for (w = 0; w < c->udp_workers; w++)
                if (pthread_create(&t, &at, udp_worker, ls) != 0)
                    return -1;
        }
        if (c->listen_tcp) {
            lsock_t *ls = rin_xmalloc(sizeof *ls);
            ls->c = c;
            if ((ls->fd = open_listener(&c->listen[i], SOCK_STREAM)) < 0)
                return -1;
            if (pthread_create(&t, &at, tcp_acceptor, ls) != 0)
                return -1;
        }
    }
    pthread_attr_destroy(&at);
    return 0;
}
