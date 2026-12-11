/*
 * dns.c -- parse a query, build the few answers RIN makes itself, and check
 * and pass on what an upstream says.
 *
 * RIN never rebuilds an upstream answer record by record.  The upstream gets
 * the client's question byte for byte, so its answer section sits at the
 * same offsets the client's answer will, and every compression pointer in it
 * stays right.  Passing it on is a new header and a cut after the authority
 * section; the additional section (and the upstream's OPT with it) goes.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/dns.h"

#include <arpa/inet.h>
#include <ctype.h>

#define F_QR 0x8000u
#define F_OPCODE 0x7800u
#define F_AA 0x0400u
#define F_TC 0x0200u
#define F_RD 0x0100u
#define F_RA 0x0080u
#define F_CD 0x0010u

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void put_opt(uint8_t *p)
{
    p[0] = 0;                         /* root owner */
    wr16(p + 1, RIN_TYPE_OPT);
    wr16(p + 3, RIN_EDNS_SIZE);       /* our UDP payload size */
    memset(p + 5, 0, 4);              /* ext-rcode, version 0, no DO */
    wr16(p + 9, 0);                   /* no options */
}

/*
 * Step over a name.  A compression pointer must point before the name it
 * appears in: forward pointers are legal on paper and never needed, and
 * refusing them is what makes cutting the additional section safe.
 */
static int skip_name(const uint8_t *m, size_t n, size_t *off)
{
    size_t start = *off, o = *off;

    for (;;) {
        uint8_t l;
        if (o >= n)
            return -1;
        l = m[o];
        if ((l & 0xC0) == 0xC0) {
            size_t target;
            if (o + 1 >= n)
                return -1;
            target = ((size_t)(l & 0x3F) << 8) | m[o + 1];
            if (target >= start)
                return -1;
            *off = o + 2;
            return 0;
        }
        if ((l & 0xC0) != 0)
            return -1;
        o += 1u + l;
        if (l == 0) {
            *off = o;
            return 0;
        }
    }
}

int rin_dns_parse_query(const uint8_t *m, size_t n, rin_query_t *q)
{
    size_t o = RIN_DNS_HDR, nl = 0, wire = 1;
    unsigned an, ns, ar, i;
    bool ok = true;

    memset(q, 0, sizeof *q);
    q->qend = RIN_DNS_HDR;
    if (n < RIN_DNS_HDR)
        return RIN_DNS_DROP;
    q->id = rd16(m);
    q->flags = rd16(m + 2);
    if (q->flags & F_QR)
        return RIN_DNS_DROP;          /* a response: answering it invites loops */
    if ((q->flags & F_OPCODE) != 0)
        return RIN_RCODE_NOTIMP;
    if (rd16(m + 4) != 1)
        return RIN_RCODE_FORMERR;

    for (;;) {
        uint8_t l;
        size_t k;
        if (o >= n)
            return RIN_RCODE_FORMERR;
        l = m[o++];
        if (l == 0)
            break;
        if (l > 63 || o + l > n)      /* > 63 covers a pointer in a question */
            return RIN_RCODE_FORMERR;
        wire += 1u + l;
        if (wire > 255)
            return RIN_RCODE_FORMERR;
        if (nl)
            q->name[nl++] = '.';
        for (k = 0; k < l; k++) {
            unsigned char ch = m[o + k];
            if (isalnum(ch) || ch == '-' || ch == '_') {
                q->name[nl++] = (char)tolower(ch);
            } else {
                q->name[nl++] = '?';
                ok = false;
            }
        }
        o += l;
    }
    q->name[nl] = '\0';
    q->name_ok = ok && nl > 0;
    if (o + 4 > n)
        return RIN_RCODE_FORMERR;
    q->qtype = rd16(m + o);
    q->qclass = rd16(m + o + 2);
    o += 4;
    q->qend = o;

    /* EDNS: an OPT record in the additional section.  A query has no
     * answer or authority records, but step over any it carries anyway. */
    an = rd16(m + 6);
    ns = rd16(m + 8);
    ar = rd16(m + 10);
    for (i = 0; i < an + ns + ar; i++) {
        uint16_t type, cls, rdlen;
        if (skip_name(m, n, &o) != 0 || o + 10 > n)
            break;
        type = rd16(m + o);
        cls = rd16(m + o + 2);
        rdlen = rd16(m + o + 8);
        o += 10u + rdlen;
        if (o > n)
            break;
        if (i >= an + ns && type == RIN_TYPE_OPT) {
            q->edns = true;
            q->edns_udp = cls < 512 ? 512 : cls;
        }
    }
    return 0;
}

static uint16_t reply_flags(const rin_query_t *q, unsigned rcode)
{
    return (uint16_t)(F_QR | (q->flags & F_OPCODE) | (q->flags & F_RD) | F_RA |
                      (q->flags & F_CD) | (rcode & 0x0Fu));
}

size_t rin_dns_answer_rcode(const uint8_t *m, const rin_query_t *q, int rcode,
                            uint8_t *out, size_t cap)
{
    size_t qlen = q->qend - RIN_DNS_HDR;
    size_t len = RIN_DNS_HDR + qlen + (q->edns ? 11u : 0u);

    if (cap < len)
        return 0;
    wr16(out, q->id);
    wr16(out + 2, reply_flags(q, (unsigned)rcode));
    wr16(out + 4, qlen ? 1 : 0);
    wr16(out + 6, 0);
    wr16(out + 8, 0);
    wr16(out + 10, q->edns ? 1 : 0);
    memcpy(out + RIN_DNS_HDR, m + RIN_DNS_HDR, qlen);
    if (q->edns)
        put_opt(out + RIN_DNS_HDR + qlen);
    return len;
}

size_t rin_dns_answer_txt(const uint8_t *m, const rin_query_t *q,
                          const char *const *strs, int n,
                          uint8_t *out, size_t cap)
{
    uint8_t rd[512];
    size_t rdlen = 0, o;
    int i;

    for (i = 0; i < n; i++) {
        size_t l = strlen(strs[i]);
        if (l > 255)
            l = 255;
        if (rdlen + 1 + l > sizeof rd)
            break;            /* a short identity beats a malformed answer */
        rd[rdlen] = (uint8_t)l;
        memcpy(rd + rdlen + 1, strs[i], l);
        rdlen += 1 + l;
    }

    o = rin_dns_answer_rcode(m, q, RIN_RCODE_NOERROR, out, cap);
    if (o == 0)
        return 0;
    /* The record goes before the OPT that answer_rcode may have added. */
    if (q->edns)
        o -= 11;
    if (cap < o + 12 + rdlen + (q->edns ? 11u : 0u))
        return 0;
    wr16(out + 2, (uint16_t)(rd16(out + 2) | F_AA));
    wr16(out + 6, 1);
    wr16(out + o, 0xC00C);            /* owner: the question's name */
    wr16(out + o + 2, RIN_TYPE_TXT);
    wr16(out + o + 4, RIN_CLASS_IN);
    memset(out + o + 6, 0, 4);        /* TTL 0: it changes every second */
    wr16(out + o + 10, (uint16_t)rdlen);
    memcpy(out + o + 12, rd, rdlen);
    o += 12 + rdlen;
    if (q->edns) {
        put_opt(out + o);
        o += 11;
    }
    return o;
}

size_t rin_dns_make_upstream(const uint8_t *m, const rin_query_t *q, uint16_t id,
                             uint8_t *out, size_t cap)
{
    size_t qlen = q->qend - RIN_DNS_HDR;
    size_t len = RIN_DNS_HDR + qlen + 11;

    if (cap < len || qlen == 0)
        return 0;
    wr16(out, id);
    wr16(out + 2, F_RD);
    wr16(out + 4, 1);
    wr16(out + 6, 0);
    wr16(out + 8, 0);
    wr16(out + 10, 1);
    memcpy(out + RIN_DNS_HDR, m + RIN_DNS_HDR, qlen);
    put_opt(out + RIN_DNS_HDR + qlen);
    return len;
}

static bool is_proxy(const uint8_t *rd, uint16_t type, const rin_ip_t *proxy, int n_proxy)
{
    rin_ip_t ip;
    int i;

    memset(&ip, 0, sizeof ip);
    ip.family = type == RIN_TYPE_A ? AF_INET : AF_INET6;
    memcpy(ip.b, rd, type == RIN_TYPE_A ? 4 : 16);
    for (i = 0; i < n_proxy; i++)
        if (rin_ip_eq(&ip, &proxy[i]))
            return true;
    return false;
}

int rin_dns_inspect(const uint8_t *r, size_t n, uint16_t id,
                    const uint8_t *m, const rin_query_t *q,
                    const rin_ip_t *proxy, int n_proxy, rin_resp_t *ri)
{
    size_t qlen = q->qend - RIN_DNS_HDR, o, k;
    uint16_t flags, an, ns;
    unsigned i;

    memset(ri, 0, sizeof *ri);
    if (n < RIN_DNS_HDR || rd16(r) != id)
        return -1;
    flags = rd16(r + 2);
    if (!(flags & F_QR) || (flags & F_OPCODE) != 0)
        return -1;
    if (rd16(r + 4) != 1 || n < q->qend)
        return -2;
    /* The question must be ours.  Names compare without case, since a
     * resolver may echo it with its own 0x20 mix; type and class exactly. */
    for (k = 0; k < qlen; k++) {
        uint8_t a = r[RIN_DNS_HDR + k], b = m[RIN_DNS_HDR + k];
        if (k < qlen - 4) {
            a = (uint8_t)tolower(a);
            b = (uint8_t)tolower(b);
        }
        if (a != b)
            return -1;
    }

    ri->rcode = flags & 0x0F;
    ri->tc = (flags & F_TC) != 0;
    an = rd16(r + 6);
    ns = rd16(r + 8);
    ri->ancount = an;
    o = q->qend;
    if (ri->tc) {
        ri->cut = o;
        return 0;
    }
    for (i = 0; i < (unsigned)an + ns; i++) {
        uint16_t type, cls, rdlen;
        if (skip_name(r, n, &o) != 0 || o + 10 > n)
            return -2;
        type = rd16(r + o);
        cls = rd16(r + o + 2);
        rdlen = rd16(r + o + 8);
        o += 10;
        if (o + rdlen > n)
            return -2;
        if (i < an && cls == RIN_CLASS_IN &&
            ((type == RIN_TYPE_A && rdlen == 4) || (type == RIN_TYPE_AAAA && rdlen == 16)) &&
            is_proxy(r + o, type, proxy, n_proxy))
            ri->loop = true;
        o += rdlen;
    }
    ri->cut = o;
    return 0;
}

size_t rin_dns_finish(uint8_t *r, size_t cap, const rin_resp_t *ri,
                      const uint8_t *m, const rin_query_t *q, size_t limit)
{
    size_t len = ri->cut;
    uint16_t f = (uint16_t)(F_QR | (q->flags & F_RD) | F_RA | (q->flags & F_CD) |
                            ((unsigned)ri->rcode & 0x0Fu));

    if (len < q->qend || len + 11 > cap)
        return 0;
    wr16(r, q->id);
    wr16(r + 2, f);
    wr16(r + 10, 0);
    /* The client's question exactly as they sent it, case and all. */
    memcpy(r + RIN_DNS_HDR, m + RIN_DNS_HDR, q->qend - RIN_DNS_HDR);
    if (q->edns) {
        put_opt(r + len);
        len += 11;
        wr16(r + 10, 1);
    }
    if (limit && len > limit) {
        len = q->qend;
        wr16(r + 2, (uint16_t)(f | F_TC));
        wr16(r + 6, 0);
        wr16(r + 8, 0);
        if (q->edns) {
            put_opt(r + len);
            len += 11;
        }
    }
    return len;
}

void rin_dns_addrs(const uint8_t *r, size_t n, size_t qend, char *buf, size_t bl)
{
    size_t o = qend, used = 0;
    unsigned an, i;

    buf[0] = '\0';
    if (n < RIN_DNS_HDR)
        return;
    an = rd16(r + 6);
    for (i = 0; i < an; i++) {
        uint16_t type, rdlen;
        if (skip_name(r, n, &o) != 0 || o + 10 > n)
            return;
        type = rd16(r + o);
        rdlen = rd16(r + o + 8);
        o += 10;
        if (o + rdlen > n)
            return;
        if ((type == RIN_TYPE_A && rdlen == 4) || (type == RIN_TYPE_AAAA && rdlen == 16)) {
            char a[INET6_ADDRSTRLEN];
            int w;
            inet_ntop(type == RIN_TYPE_A ? AF_INET : AF_INET6, r + o, a, sizeof a);
            w = snprintf(buf + used, bl - used, "%s%s", used ? " " : "", a);
            if (w < 0 || (size_t)w >= bl - used)
                return;
            used += (size_t)w;
        }
        o += rdlen;
    }
}
