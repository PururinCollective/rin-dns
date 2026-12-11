/*
 * dns.h -- the DNS wire format, as much of it as a gatekeeper needs.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_DNS_H
#define RIN_DNS_H

#include "rin/common.h"

#define RIN_DNS_HDR     12
#define RIN_EDNS_SIZE   1232     /* DNS flag day 2020: no fragmentation */
#define RIN_DNS_DROP    (-1)

#define RIN_TYPE_A      1
#define RIN_TYPE_CNAME  5
#define RIN_TYPE_TXT    16
#define RIN_TYPE_AAAA   28
#define RIN_TYPE_OPT    41
#define RIN_TYPE_ANY    255
#define RIN_CLASS_IN    1

#define RIN_RCODE_NOERROR  0
#define RIN_RCODE_FORMERR  1
#define RIN_RCODE_SERVFAIL 2
#define RIN_RCODE_NXDOMAIN 3
#define RIN_RCODE_NOTIMP   4
#define RIN_RCODE_REFUSED  5

typedef struct {
    uint16_t id;
    uint16_t flags;
    /* Lower case, no trailing dot.  A byte that cannot be in a host name is
     * shown as '?' and clears name_ok, so the gate never has to reason about
     * a label with a dot inside it. */
    char     name[256];
    bool     name_ok;
    uint16_t qtype;
    uint16_t qclass;
    size_t   qend;               /* offset just past the question */
    bool     edns;
    uint16_t edns_udp;
} rin_query_t;

/* What an upstream answer looked like. */
typedef struct {
    int      rcode;
    bool     tc;
    bool     loop;               /* an A/AAAA in it is one of the proxy addresses */
    uint16_t ancount;
    size_t   cut;                /* end of the authority section */
} rin_resp_t;

/* 0 when the query is fit to answer; RIN_DNS_DROP when it is not worth a
 * reply at all; otherwise the rcode to answer it with. */
int    rin_dns_parse_query(const uint8_t *m, size_t n, rin_query_t *q);

/* Header and question (and an OPT when the client sent one), no records. */
size_t rin_dns_answer_rcode(const uint8_t *m, const rin_query_t *q, int rcode,
                            uint8_t *out, size_t cap);
/* The same, with one TXT record made of the given character-strings. */
size_t rin_dns_answer_txt(const uint8_t *m, const rin_query_t *q,
                          const char *const *strs, int n,
                          uint8_t *out, size_t cap);

/* The query RIN sends upstream: the client's question, a fresh ID, RD set. */
size_t rin_dns_make_upstream(const uint8_t *m, const rin_query_t *q, uint16_t id,
                             uint8_t *out, size_t cap);

/* Check that r answers our upstream query (ID, question) and walk it.
 * Returns 0 and fills ri, -1 when it is not an answer to this query at all,
 * -2 when it is one but malformed. */
int    rin_dns_inspect(const uint8_t *r, size_t n, uint16_t id,
                       const uint8_t *m, const rin_query_t *q,
                       const rin_ip_t *proxy, int n_proxy, rin_resp_t *ri);

/* Turn an inspected upstream answer, in place, into the client's answer:
 * their ID and flags, the additional section dropped, and truncated with TC
 * when it is over limit (0 = no limit). */
size_t rin_dns_finish(uint8_t *r, size_t cap, const rin_resp_t *ri,
                      const uint8_t *m, const rin_query_t *q, size_t limit);

/* The A/AAAA addresses in an answer, space separated, for the query log. */
void   rin_dns_addrs(const uint8_t *r, size_t n, size_t qend, char *buf, size_t bl);

#endif
