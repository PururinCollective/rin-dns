/*
 * util.c -- addresses, time and randomness.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/common.h"
#include "rin/log.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>

static int parse_port(const char *s, uint16_t *out)
{
    char *end;
    unsigned long v;

    if (*s == '\0')
        return -1;
    errno = 0;
    v = strtoul(s, &end, 10);
    if (errno != 0 || *end != '\0' || v == 0 || v > 65535)
        return -1;
    *out = (uint16_t)v;
    return 0;
}

int rin_addr_parse(rin_addr_t *a, const char *s, uint16_t defport)
{
    char host[64];
    const char *port = NULL;
    size_t hl;
    uint16_t pn = defport;
    struct sockaddr_in *s4 = (struct sockaddr_in *)&a->ss;
    struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&a->ss;

    memset(a, 0, sizeof *a);
    if (*s == '[') {
        const char *rb = strchr(s, ']');
        if (rb == NULL)
            return -1;
        hl = (size_t)(rb - s - 1);
        if (hl >= sizeof host)
            return -1;
        memcpy(host, s + 1, hl);
        host[hl] = '\0';
        if (rb[1] == '@' || rb[1] == ':')
            port = rb + 2;
        else if (rb[1] != '\0')
            return -1;
    } else {
        const char *at = strchr(s, '@');
        const char *c1 = strchr(s, ':');
        const char *c2 = strrchr(s, ':');

        if (at != NULL) {
            hl = (size_t)(at - s);
            port = at + 1;
        } else if (c1 != NULL && c1 == c2) {
            /* One colon: IPv4 with a port, the way the resolver list in
             * AdGuard Home writes it (103.253.245.167:5301). */
            hl = (size_t)(c1 - s);
            port = c1 + 1;
        } else {
            hl = strlen(s);
        }
        if (hl >= sizeof host)
            return -1;
        memcpy(host, s, hl);
        host[hl] = '\0';
    }
    if (port != NULL && parse_port(port, &pn) != 0)
        return -1;

    if (inet_pton(AF_INET, host, &s4->sin_addr) == 1) {
        s4->sin_family = AF_INET;
        s4->sin_port = htons(pn);
        a->len = sizeof *s4;
        return 0;
    }
    if (inet_pton(AF_INET6, host, &s6->sin6_addr) == 1) {
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(pn);
        a->len = sizeof *s6;
        return 0;
    }
    memset(a, 0, sizeof *a);
    return -1;
}

void rin_sockaddr_str(const struct sockaddr *sa, char *buf, size_t n)
{
    char h[INET6_ADDRSTRLEN];

    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)(const void *)sa;
        inet_ntop(AF_INET, &s4->sin_addr, h, sizeof h);
        snprintf(buf, n, "%s@%u", h, (unsigned)ntohs(s4->sin_port));
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)(const void *)sa;
        inet_ntop(AF_INET6, &s6->sin6_addr, h, sizeof h);
        snprintf(buf, n, "[%s]@%u", h, (unsigned)ntohs(s6->sin6_port));
    } else {
        snprintf(buf, n, "?");
    }
}

void rin_addr_str(const rin_addr_t *a, char *buf, size_t n)
{
    rin_sockaddr_str((const struct sockaddr *)&a->ss, buf, n);
}

bool rin_sockaddr_same(const struct sockaddr *a, const struct sockaddr *b)
{
    if (a->sa_family != b->sa_family)
        return false;
    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)(const void *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)(const void *)b;
        return x->sin_port == y->sin_port &&
               x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->sa_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)(const void *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)(const void *)b;
        return x->sin6_port == y->sin6_port &&
               memcmp(&x->sin6_addr, &y->sin6_addr, 16) == 0;
    }
    return false;
}

int rin_ip_parse(rin_ip_t *ip, const char *s)
{
    memset(ip, 0, sizeof *ip);
    if (inet_pton(AF_INET, s, ip->b) == 1) {
        ip->family = AF_INET;
        return 0;
    }
    if (inet_pton(AF_INET6, s, ip->b) == 1) {
        ip->family = AF_INET6;
        return 0;
    }
    memset(ip, 0, sizeof *ip);
    return -1;
}

void rin_ip_from_sockaddr(rin_ip_t *ip, const struct sockaddr *sa)
{
    memset(ip, 0, sizeof *ip);
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)(const void *)sa;
        ip->family = AF_INET;
        memcpy(ip->b, &s4->sin_addr, 4);
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)(const void *)sa;
        ip->family = AF_INET6;
        memcpy(ip->b, &s6->sin6_addr, 16);
    }
}

bool rin_ip_eq(const rin_ip_t *a, const rin_ip_t *b)
{
    if (a->family != b->family || a->family == 0)
        return false;
    return memcmp(a->b, b->b, a->family == AF_INET ? 4 : 16) == 0;
}

void rin_ip_str(const rin_ip_t *ip, char *buf, size_t n)
{
    if (ip->family == 0 || inet_ntop(ip->family, ip->b, buf, (socklen_t)n) == NULL)
        snprintf(buf, n, "?");
}

int rin_cidr_parse(rin_cidr_t *c, const char *s)
{
    char host[64];
    const char *slash = strchr(s, '/');
    size_t hl = slash ? (size_t)(slash - s) : strlen(s);
    int max;

    memset(c, 0, sizeof *c);
    if (hl >= sizeof host)
        return -1;
    memcpy(host, s, hl);
    host[hl] = '\0';
    if (rin_ip_parse(&c->ip, host) != 0)
        return -1;
    max = c->ip.family == AF_INET ? 32 : 128;
    if (slash != NULL) {
        char *end;
        long v;
        errno = 0;
        v = strtol(slash + 1, &end, 10);
        if (errno != 0 || *end != '\0' || slash[1] == '\0' || v < 0 || v > max)
            return -1;
        c->prefix = (int)v;
    } else {
        c->prefix = max;
    }
    return 0;
}

bool rin_cidr_match(const rin_cidr_t *c, const rin_ip_t *ip)
{
    int full, rest;

    if (c->ip.family != ip->family)
        return false;
    full = c->prefix / 8;
    rest = c->prefix % 8;
    if (full > 0 && memcmp(c->ip.b, ip->b, (size_t)full) != 0)
        return false;
    if (rest != 0) {
        uint8_t mask = (uint8_t)(0xFFu << (8 - rest));
        if ((c->ip.b[full] & mask) != (ip->b[full] & mask))
            return false;
    }
    return true;
}

uint64_t rin_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

/*
 * Query IDs come from the kernel's random pool, a few hundred bytes at a
 * time.  The upstreams are the operator's own resolvers, but the path to
 * them is not: an ID an off-path host can predict is half of a spoofed
 * answer, and a spoofed answer here would send NGINX somewhere else.
 */
static int             g_urandom = -1;
static pthread_mutex_t g_rand_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t         g_pool[512];
static size_t          g_pool_left;

int rin_random_init(void)
{
    if (g_urandom >= 0)
        return 0;
    g_urandom = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    return g_urandom >= 0 ? 0 : -1;
}

uint16_t rin_random16(void)
{
    uint16_t v;

    pthread_mutex_lock(&g_rand_lock);
    if (g_pool_left < 2) {
        size_t got = 0;
        while (g_urandom >= 0 && got < sizeof g_pool) {
            ssize_t r = read(g_urandom, g_pool + got, sizeof g_pool - got);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
            got += (size_t)r;
        }
        if (got < sizeof g_pool) {
            /* Never expected on Linux; better a weak ID than no answer. */
            static unsigned long ctr;
            size_t i;
            for (i = got; i < sizeof g_pool; i++)
                g_pool[i] = (uint8_t)((rin_now_ms() >> (i % 8)) ^ (++ctr * 2654435761u >> 13));
        }
        g_pool_left = sizeof g_pool;
    }
    g_pool_left -= 2;
    v = (uint16_t)((g_pool[g_pool_left] << 8) | g_pool[g_pool_left + 1]);
    pthread_mutex_unlock(&g_rand_lock);
    return v;
}

void rin_lower(char *s)
{
    for (; *s; s++)
        *s = (char)tolower((unsigned char)*s);
}

char *rin_trim(char *s)
{
    char *e;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
        s++;
    e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
        *--e = '\0';
    return s;
}

static void oom(void)
{
    fputs("rin: out of memory\n", stderr);
    abort();
}

void *rin_xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (p == NULL)
        oom();
    return p;
}

void *rin_xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (q == NULL)
        oom();
    return q;
}

char *rin_xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = rin_xmalloc(n);
    memcpy(p, s, n);
    return p;
}
