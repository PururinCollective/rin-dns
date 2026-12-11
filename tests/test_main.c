/*
 * test_main.c -- RIN's tests.  No network needed: the upstreams are fake
 * ones on loopback.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/adguard.h"
#include "rin/conf.h"
#include "rin/dns.h"
#include "rin/gate.h"
#include "rin/log.h"
#include "rin/rules.h"
#include "rin/server.h"
#include "rin/upstream.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <unistd.h>

static int g_checks, g_failed;

#define CHECK(cond, ...) do {                                         \
        g_checks++;                                                   \
        if (!(cond)) {                                                \
            g_failed++;                                               \
            printf("  FAIL %s:%d: ", __FILE__, __LINE__);             \
            printf(__VA_ARGS__);                                      \
            printf("\n");                                             \
        }                                                             \
    } while (0)

/* memmem() is a GNU extension; this is all the tests need of it. */
static bool contains(const uint8_t *b, size_t n, const char *s)
{
    size_t l = strlen(s), i;
    for (i = 0; i + l <= n; i++)
        if (memcmp(b + i, s, l) == 0)
            return true;
    return false;
}

static void section(const char *name)
{
    printf("%s\n", name);
}

/* ------------------------------------------------------------------------ */

static void test_addr(void)
{
    rin_addr_t a;
    rin_ip_t ip;
    rin_cidr_t c;
    char s[80];

    section("addresses");
    CHECK(rin_addr_parse(&a, "103.253.245.167:5301", 53) == 0, "v4:port");
    rin_addr_str(&a, s, sizeof s);
    CHECK(!strcmp(s, "103.253.245.167@5301"), "got %s", s);
    CHECK(rin_addr_parse(&a, "89.23.82.53", 53) == 0, "bare v4");
    rin_addr_str(&a, s, sizeof s);
    CHECK(!strcmp(s, "89.23.82.53@53"), "got %s", s);
    CHECK(rin_addr_parse(&a, "2402:4e20:b00b::1001", 53) == 0, "bare v6");
    rin_addr_str(&a, s, sizeof s);
    CHECK(!strcmp(s, "[2402:4e20:b00b::1001]@53"), "got %s", s);
    CHECK(rin_addr_parse(&a, "[::1]:10053", 53) == 0, "[v6]:port");
    rin_addr_str(&a, s, sizeof s);
    CHECK(!strcmp(s, "[::1]@10053"), "got %s", s);
    CHECK(rin_addr_parse(&a, "[::]@10053", 53) == 0, "[v6]@port");
    CHECK(rin_addr_parse(&a, "0.0.0.0@10053", 53) == 0, "v4@port");
    CHECK(rin_addr_parse(&a, "1.2.3.4:0", 53) != 0, "port 0");
    CHECK(rin_addr_parse(&a, "1.2.3.4:70000", 53) != 0, "port too big");
    CHECK(rin_addr_parse(&a, "example.org", 53) != 0, "a name");

    CHECK(rin_cidr_parse(&c, "10.0.0.0/8") == 0, "cidr");
    rin_ip_parse(&ip, "10.20.30.40");
    CHECK(rin_cidr_match(&c, &ip), "in 10/8");
    rin_ip_parse(&ip, "11.0.0.1");
    CHECK(!rin_cidr_match(&c, &ip), "not in 10/8");
    CHECK(rin_cidr_parse(&c, "2402:4e20:198::/48") == 0, "v6 cidr");
    rin_ip_parse(&ip, "2402:4e20:198::52");
    CHECK(rin_cidr_match(&c, &ip), "in /48");
    rin_ip_parse(&ip, "2402:4e20:199::52");
    CHECK(!rin_cidr_match(&c, &ip), "not in /48");
    CHECK(rin_cidr_parse(&c, "1.2.3.0/33") != 0, "/33");
}

/* ------------------------------------------------------------------------ */

static const char k_yaml[] =
    "http:\n"
    "  address: 0.0.0.0:8053\n"
    "users:\n"
    "  - name: someone\n"
    "    password: $2y$05$notarealhash\n"
    "dns:\n"
    "  bind_hosts:\n"
    "    - 127.0.0.1\n"
    "  upstream_dns:\n"
    "    - 1.1.1.1\n"
    "filters:\n"
    "  - enabled: true\n"
    "    url: https://example.net/list.txt\n"
    "    name: A list # with a comment\n"
    "    id: 1\n"
    "user_rules:\n"
    "  - '||proxied.example^$dnsrewrite=NOERROR;A;198.51.100.1'\n"
    "  - '||proxied.example^$dnsrewrite=NOERROR;AAAA;2001:db8::1'\n"
    "  - /.*rxmatch.*/$dnsrewrite=NOERROR;A;198.51.100.1\n"
    "  - /^(?:a|b)\\d+\\.digits\\.example$/$dnsrewrite=198.51.100.1\n"
    "  - '||short.example^$dnsrewrite=198.51.100.1'\n"
    "  - '||elsewhere.example^$dnsrewrite=NOERROR;A;203.0.113.9'\n"
    "  - '||nx.example^$dnsrewrite=NXDOMAIN;;'\n"
    "  - /_vlmcs\\._tcp.*/$dnsrewrite=NOERROR;SRV;0 0 1688 kms.example\n"
    "  - '||blocked.example^'\n"
    "  - '||clientonly.example^$dnsrewrite=198.51.100.1,client=10.0.0.1'\n"
    "  - '||cn.example^$dnsrewrite=NOERROR;CNAME;target.example'\n"
    "  - '||cnbad.example^$dnsrewrite=NOERROR;CNAME;nowhere.example'\n"
    "  - '198.51.100.1 hosts1.example hosts2.example # comment'\n"
    "  - '@@||quiet.rxmatch.example^$dnsrewrite'\n"
    "  - '! a comment'\n"
    "  - \"||dq.example^$dnsrewrite=NOERROR;A;198.51.100.1\"\n"
    "  - 'it''s a weird rule but no rewrite'\n"
    "  - '||long.example^$dnsrewrite=NOERROR;A;\n"
    "    198.51.100.1'\n"
    "filtering:\n"
    "  rewrites:\n"
    "    - domain: www.example\n"
    "      answer: www.example.cdn.example\n"
    "      enabled: true\n"
    "    - domain: www.example.cdn.example\n"
    "      answer: 198.51.100.1\n"
    "      enabled: true\n"
    "    - domain: disabled.example\n"
    "      answer: 198.51.100.1\n"
    "      enabled: false\n"
    "    - domain: '*.wild.example'\n"
    "      answer: 198.51.100.1\n"
    "      enabled: true\n"
    "    - domain: exact.wild.example\n"
    "      answer: 203.0.113.9\n"
    "      enabled: true\n"
    "    - domain: pass.example\n"
    "      answer: A\n"
    "      enabled: true\n"
    "    - domain: other.example\n"
    "      answer: 203.0.113.9\n"
    "      enabled: true\n"
    "    - domain: target.example\n"
    "      answer: 2001:db8::1\n"
    "      enabled: true\n"
    "    - domain: loop1.example\n"
    "      answer: loop2.example\n"
    "      enabled: true\n"
    "    - domain: loop2.example\n"
    "      answer: loop1.example\n"
    "      enabled: true\n"
    "  rewrites_enabled: true\n"
    "  protection_enabled: true\n"
    "schema_version: 35\n";

static void test_adguard_parse(void)
{
    rin_adguard_t ag;
    char err[128];
    size_t i;
    bool found_long = false, found_quote = false;

    section("AdGuardHome.yaml");
    CHECK(rin_adguard_parse(k_yaml, sizeof k_yaml - 1, &ag, err, sizeof err) == 0, "parse: %s", err);
    CHECK(ag.schema_version == 35, "schema %d", ag.schema_version);
    CHECK(ag.n_rw == 10, "rewrites %zu", ag.n_rw);
    CHECK(ag.n_rule == 18, "rules %zu", ag.n_rule);
    CHECK(ag.rewrites_enabled, "rewrites_enabled");
    if (ag.n_rw >= 4) {
        CHECK(!strcmp(ag.rw[0].domain, "www.example"), "rw0 %s", ag.rw[0].domain);
        CHECK(!strcmp(ag.rw[0].answer, "www.example.cdn.example"), "rw0 answer");
        CHECK(!ag.rw[2].enabled, "disabled one");
        CHECK(!strcmp(ag.rw[3].domain, "*.wild.example"), "quoted wildcard %s", ag.rw[3].domain);
    }
    for (i = 0; i < ag.n_rule; i++) {
        if (!strcmp(ag.rule[i].text, "||long.example^$dnsrewrite=NOERROR;A; 198.51.100.1"))
            found_long = true;
        if (!strcmp(ag.rule[i].text, "it's a weird rule but no rewrite"))
            found_quote = true;
    }
    CHECK(found_long, "a quoted rule folded over two lines");
    CHECK(found_quote, "'' inside single quotes");
    CHECK(!strcmp(ag.rule[2].text, "/.*rxmatch.*/$dnsrewrite=NOERROR;A;198.51.100.1"),
          "plain rule %s", ag.rule[2].text);
    rin_adguard_free(&ag);

    /* The old layout: rewrites under dns:, no enabled field. */
    {
        static const char old[] =
            "dns:\n"
            "  rewrites:\n"
            "  - domain: old.example\n"
            "    answer: 198.51.100.1\n"
            "user_rules:\n"
            "- '||x.example^$dnsrewrite=198.51.100.1'\n"
            "dhcp:\n"
            "  enabled: false\n";
        CHECK(rin_adguard_parse(old, sizeof old - 1, &ag, err, sizeof err) == 0, "old: %s", err);
        CHECK(ag.n_rw == 1 && ag.rw[0].enabled && !strcmp(ag.rw[0].domain, "old.example"),
              "old rewrite");
        CHECK(ag.n_rule == 1, "unindented list %zu", ag.n_rule);
        rin_adguard_free(&ag);
    }
    {
        static const char empty[] = "user_rules: []\nfiltering:\n  rewrites: []\n";
        CHECK(rin_adguard_parse(empty, sizeof empty - 1, &ag, err, sizeof err) == 0, "empty");
        CHECK(ag.n_rw == 0 && ag.n_rule == 0, "empty lists");
        rin_adguard_free(&ag);
    }
    {
        static const char bad[] = "user_rules:\n  - 'never closed\n";
        CHECK(rin_adguard_parse(bad, sizeof bad - 1, &ag, err, sizeof err) != 0, "unterminated");
        static const char crlf[] = "user_rules:\r\n  - '||a.example^$dnsrewrite=198.51.100.1'\r\n";
        CHECK(rin_adguard_parse(crlf, sizeof crlf - 1, &ag, err, sizeof err) == 0 &&
              ag.n_rule == 1 && !strcmp(ag.rule[0].text, "||a.example^$dnsrewrite=198.51.100.1"),
              "CRLF");
        rin_adguard_free(&ag);
    }
}

static rin_ruleset_t *fixture_rules(int with_proxy)
{
    rin_adguard_t ag;
    rin_ip_t proxy[2];
    char err[128];
    rin_ruleset_t *rs;

    rin_ip_parse(&proxy[0], "198.51.100.1");
    rin_ip_parse(&proxy[1], "2001:db8::1");
    if (rin_adguard_parse(k_yaml, sizeof k_yaml - 1, &ag, err, sizeof err) != 0)
        return NULL;
    rs = rin_rules_from_adguard(&ag, proxy, with_proxy ? 2 : 0);
    rin_adguard_free(&ag);
    return rs;
}

static void test_rules(void)
{
    rin_ruleset_t *rs;
    rin_rules_counts_t ct;
    char why[1024];
    static const struct { const char *name; bool ok; } cases[] = {
        { "proxied.example", true },
        { "a.b.proxied.example", true },
        { "notproxied.example", false },
        { "proxied.example.evil", false },
        { "x.rxmatch.y", true },
        { "quiet.rxmatch.example", false },        /* @@ exception */
        { "a12.digits.example", true },            /* (?:) and \d rewritten */
        { "c12.digits.example", false },
        { "short.example", true },
        { "elsewhere.example", false },            /* not the proxy */
        { "nx.example", false },
        { "_vlmcs._tcp.lan", false },
        { "blocked.example", false },
        { "clientonly.example", false },
        { "cn.example", true },                    /* CNAME -> rewrite -> proxy */
        { "cnbad.example", false },
        { "hosts1.example", true },
        { "hosts2.example", true },
        { "sub.hosts1.example", false },           /* hosts lines are exact */
        { "dq.example", true },
        { "www.example", true },                   /* rewrite chain */
        { "www.example.cdn.example", true },
        { "disabled.example", false },
        { "a.wild.example", true },
        { "wild.example", false },                 /* *. is below only */
        { "exact.wild.example", false },           /* exact hides wildcard */
        { "pass.example", false },
        { "other.example", false },
        { "target.example", true },
        { "loop1.example", false },                /* a CNAME loop ends */
        { "long.example", true },
        { "google.com", false },
    };
    size_t i;

    section("rules");
    rs = fixture_rules(1);
    CHECK(rs != NULL, "fixture");
    if (rs == NULL)
        return;
    rin_rules_counts(rs, &ct);
    CHECK(ct.exceptions == 1, "exceptions %zu", ct.exceptions);
    CHECK(ct.skipped == 1, "skipped %zu", ct.skipped);
    for (i = 0; i < RIN_ARRAY_LEN(cases); i++) {
        bool got = rin_rules_allow(rs, cases[i].name, why, sizeof why);
        CHECK(got == cases[i].ok, "%s: expected %s, got %s (%s)", cases[i].name,
              cases[i].ok ? "answered" : "refused", got ? "answered" : "refused", why);
    }
    rin_rules_allow(rs, "www.example", why, sizeof why);
    CHECK(strstr(why, "then rewrite") != NULL, "why shows the chain: %s", why);
    rin_rules_free(rs);

    /* With no proxy-address, any A/AAAA/CNAME rewrite counts. */
    rs = fixture_rules(0);
    CHECK(rin_rules_allow(rs, "elsewhere.example", NULL, 0), "no proxy set: any address");
    CHECK(rin_rules_allow(rs, "cnbad.example", NULL, 0), "no proxy set: any CNAME");
    CHECK(!rin_rules_allow(rs, "nx.example", NULL, 0), "no proxy set: NXDOMAIN still not");
    rin_rules_free(rs);

    /* rewrites_enabled: false turns the whole table off. */
    {
        static const char off[] =
            "filtering:\n  rewrites:\n    - domain: a.example\n      answer: 198.51.100.1\n"
            "      enabled: true\n  rewrites_enabled: false\n";
        rin_adguard_t ag;
        char err[64];
        rin_ip_t p;
        rin_ip_parse(&p, "198.51.100.1");
        rin_adguard_parse(off, sizeof off - 1, &ag, err, sizeof err);
        rs = rin_rules_from_adguard(&ag, &p, 1);
        CHECK(!rin_rules_allow(rs, "a.example", NULL, 0), "rewrites_enabled: false");
        rin_rules_free(rs);
        rin_adguard_free(&ag);
    }
}

/* ------------------------------------------------------------------------ */

static size_t make_query(uint8_t *b, const char *name, uint16_t type, bool edns)
{
    size_t o = 12;
    const char *p = name;

    memset(b, 0, 12);
    b[0] = 0x12; b[1] = 0x34;
    b[2] = 0x01;                    /* RD */
    b[5] = 1;
    while (*p) {
        const char *dot = strchr(p, '.');
        size_t l = dot ? (size_t)(dot - p) : strlen(p);
        b[o++] = (uint8_t)l;
        memcpy(b + o, p, l);
        o += l;
        p += l;
        if (*p == '.')
            p++;
    }
    b[o++] = 0;
    b[o++] = (uint8_t)(type >> 8);
    b[o++] = (uint8_t)type;
    b[o++] = 0;
    b[o++] = 1;
    if (edns) {
        b[11] = 1;
        b[o++] = 0;
        b[o++] = 0; b[o++] = 41;
        b[o++] = 0x10; b[o++] = 0x00;  /* 4096 */
        memset(b + o, 0, 6);
        o += 6;
    }
    return o;
}

static void test_dns(void)
{
    uint8_t q[512], out[1024];
    rin_query_t pq;
    size_t n, l;
    const char *strs[2] = { "rin=x", "y=z" };

    section("wire format");
    n = make_query(q, "WWW.Example.ORG", RIN_TYPE_A, true);
    CHECK(rin_dns_parse_query(q, n, &pq) == 0, "parse");
    CHECK(!strcmp(pq.name, "www.example.org"), "name %s", pq.name);
    CHECK(pq.name_ok && pq.qtype == RIN_TYPE_A && pq.edns && pq.edns_udp == 4096, "fields");

    l = rin_dns_answer_rcode(q, &pq, RIN_RCODE_REFUSED, out, sizeof out);
    CHECK(l == n, "refused length %zu vs %zu", l, n);
    CHECK((out[3] & 0x0F) == 5 && (out[2] & 0x80) && out[0] == 0x12 && out[1] == 0x34,
          "refused header");

    l = rin_dns_answer_txt(q, &pq, strs, 2, out, sizeof out);
    CHECK(l > n && out[7] == 1 && out[11] == 1, "txt: one answer, one OPT");

    q[2] |= 0x80;
    CHECK(rin_dns_parse_query(q, n, &pq) == RIN_DNS_DROP, "a response is dropped");
    q[2] &= 0x7F;
    CHECK(rin_dns_parse_query(q, 5, &pq) == RIN_DNS_DROP, "short");
    CHECK(rin_dns_parse_query(q, 20, &pq) == RIN_RCODE_FORMERR, "cut question");

    /* A label with a dot inside must not reach the gate as two labels. */
    n = make_query(q, "proxiedXexample", RIN_TYPE_A, false);
    q[12 + 1 + 7] = '.';
    CHECK(rin_dns_parse_query(q, n, &pq) == 0 && !pq.name_ok, "dot inside a label: %s", pq.name);
}

/* ------------------------------------------------------------------------
 * Fake upstreams
 * ------------------------------------------------------------------------ */

enum { FAKE_GOOD, FAKE_LOOP, FAKE_TC, FAKE_SILENT, FAKE_REFUSED };

typedef struct {
    int      mode;
    int      udp, tcp;
    uint16_t port;
    char     addr[16];            /* the A record it answers with */
    pthread_t th;
} fake_t;

static size_t fake_answer(const uint8_t *q, size_t n, fake_t *f, bool tcp, uint8_t *out)
{
    rin_query_t pq;
    size_t o;

    if (rin_dns_parse_query(q, n, &pq) != 0)
        return 0;
    memcpy(out, q, pq.qend);
    out[2] = 0x81;
    out[3] = 0x80;
    out[6] = out[7] = out[8] = out[9] = out[10] = out[11] = 0;
    o = pq.qend;
    if (f->mode == FAKE_REFUSED) {
        out[3] |= 5;
        return o;
    }
    if (f->mode == FAKE_TC && !tcp) {
        out[2] |= 0x02;
        return o;
    }
    out[7] = 1;
    out[o++] = 0xC0; out[o++] = 0x0C;
    out[o++] = 0; out[o++] = 1;       /* A */
    out[o++] = 0; out[o++] = 1;
    out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 60;
    out[o++] = 0; out[o++] = 4;
    inet_pton(AF_INET, f->addr, out + o);
    o += 4;
    return o;
}

static void *fake_run(void *arg)
{
    fake_t *f = arg;
    uint8_t in[2048], out[2048];

    for (;;) {
        struct pollfd pf[2];
        pf[0].fd = f->udp; pf[0].events = POLLIN; pf[0].revents = 0;
        pf[1].fd = f->tcp; pf[1].events = POLLIN; pf[1].revents = 0;
        if (poll(pf, 2, -1) <= 0)
            continue;
        if (pf[0].revents & POLLIN) {
            struct sockaddr_storage from;
            socklen_t fl = sizeof from;
            ssize_t n = recvfrom(f->udp, in, sizeof in, 0, (struct sockaddr *)&from, &fl);
            size_t r;
            if (n > 0 && f->mode != FAKE_SILENT &&
                (r = fake_answer(in, (size_t)n, f, false, out)) > 0)
                sendto(f->udp, out, r, 0, (struct sockaddr *)&from, fl);
        }
        if (pf[1].revents & POLLIN) {
            int c = accept(f->tcp, NULL, NULL);
            uint8_t lb[2];
            if (c >= 0 && read(c, lb, 2) == 2) {
                size_t ql = ((size_t)lb[0] << 8) | lb[1], got = 0, r;
                while (got < ql) {
                    ssize_t k = read(c, in + got, ql - got);
                    if (k <= 0)
                        break;
                    got += (size_t)k;
                }
                if (got == ql && (r = fake_answer(in, ql, f, true, out + 2)) > 0) {
                    out[0] = (uint8_t)(r >> 8);
                    out[1] = (uint8_t)r;
                    if (write(c, out, r + 2) < 0)
                        (void)0;
                }
            }
            if (c >= 0)
                close(c);
        }
    }
    return NULL;
}

static int fake_start(fake_t *f, int mode, const char *addr)
{
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    int one = 1;

    memset(f, 0, sizeof *f);
    f->mode = mode;
    snprintf(f->addr, sizeof f->addr, "%s", addr);
    f->udp = socket(AF_INET, SOCK_DGRAM, 0);
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(f->udp, (struct sockaddr *)&sa, sizeof sa) != 0)
        return -1;
    getsockname(f->udp, (struct sockaddr *)&sa, &sl);
    f->port = ntohs(sa.sin_port);
    f->tcp = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(f->tcp, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(f->tcp, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(f->tcp, 8) != 0)
        return -1;
    return pthread_create(&f->th, NULL, fake_run, f);
}

static void use_upstream(rin_conf_t *c, const fake_t *f)
{
    char s[64];
    snprintf(s, sizeof s, "127.0.0.1@%u", (unsigned)f->port);
    rin_addr_parse(&c->upstream[c->n_upstream++], s, 53);
}

static void test_upstream(void)
{
    static fake_t good, loop, tc, silent, refused;
    static rin_conf_t c;
    uint8_t q[512], *resp = rin_xmalloc(RIN_RESP_CAP);
    rin_query_t pq;
    rin_resp_t ri;
    rin_up_info_t ui;
    size_t n, l;
    char addrs[128];

    section("upstreams");
    CHECK(fake_start(&good, FAKE_GOOD, "192.0.2.10") == 0, "fake good");
    CHECK(fake_start(&loop, FAKE_LOOP, "198.51.100.1") == 0, "fake loop");
    CHECK(fake_start(&tc, FAKE_TC, "192.0.2.20") == 0, "fake tc");
    CHECK(fake_start(&silent, FAKE_SILENT, "192.0.2.30") == 0, "fake silent");
    CHECK(fake_start(&refused, FAKE_REFUSED, "192.0.2.40") == 0, "fake refused");

    rin_conf_defaults(&c);
    rin_ip_parse(&c.proxy[0], "198.51.100.1");
    c.n_proxy = 1;
    c.upstream_timeout_ms = 400;
    n = make_query(q, "proxied.example", RIN_TYPE_A, true);
    rin_dns_parse_query(q, n, &pq);

    /* Parallel: the looping one is dropped, the good one wins. */
    c.n_upstream = 0;
    use_upstream(&c, &loop);
    use_upstream(&c, &refused);
    use_upstream(&c, &good);
    l = rin_upstream_resolve(&c, q, &pq, resp, RIN_RESP_CAP, &ri, &ui);
    CHECK(l > 0 && ui.index == 2, "parallel: answered by %d", ui.index);
    rin_dns_addrs(resp, l, pq.qend, addrs, sizeof addrs);
    CHECK(!strcmp(addrs, "192.0.2.10"), "address %s", addrs);

    /* Loop guard off: the proxy address may come back. */
    c.loop_guard = false;
    c.n_upstream = 0;
    use_upstream(&c, &loop);
    l = rin_upstream_resolve(&c, q, &pq, resp, RIN_RESP_CAP, &ri, &ui);
    CHECK(l > 0 && ri.loop, "loop-guard: no");
    c.loop_guard = true;
    l = rin_upstream_resolve(&c, q, &pq, resp, RIN_RESP_CAP, &ri, &ui);
    CHECK(l == 0, "loop-guard: yes, only a looping upstream");

    /* Truncated over UDP: asked again over TCP. */
    c.n_upstream = 0;
    use_upstream(&c, &tc);
    l = rin_upstream_resolve(&c, q, &pq, resp, RIN_RESP_CAP, &ri, &ui);
    CHECK(l > 0 && ui.tcp && !ri.tc, "TC then TCP");
    rin_dns_addrs(resp, l, pq.qend, addrs, sizeof addrs);
    CHECK(!strcmp(addrs, "192.0.2.20"), "TCP address %s", addrs);

    /* Silence: give up at the timeout. */
    c.n_upstream = 0;
    use_upstream(&c, &silent);
    {
        uint64_t t0 = rin_now_ms(), dt;
        l = rin_upstream_resolve(&c, q, &pq, resp, RIN_RESP_CAP, &ri, &ui);
        dt = rin_now_ms() - t0;
        CHECK(l == 0 && dt >= 380 && dt < 1000, "timeout after %llu ms", (unsigned long long)dt);
    }

    /* Ordered: a REFUSED moves on at once rather than after the stagger. */
    c.upstream_mode = RIN_MODE_ORDERED;
    c.upstream_stagger_ms = 5000;
    c.upstream_timeout_ms = 2000;
    c.n_upstream = 0;
    use_upstream(&c, &refused);
    use_upstream(&c, &good);
    {
        uint64_t t0 = rin_now_ms(), dt;
        l = rin_upstream_resolve(&c, q, &pq, resp, RIN_RESP_CAP, &ri, &ui);
        dt = rin_now_ms() - t0;
        CHECK(l > 0 && ui.index == 1 && dt < 500, "ordered: next after REFUSED in %llu ms",
              (unsigned long long)dt);
    }
    c.upstream_mode = RIN_MODE_PARALLEL;

    /* The whole path, through rin_handle(). */
    {
        struct sockaddr_in from;
        uint8_t *out = rin_xmalloc(RIN_RESP_CAP);
        rin_ruleset_t *rs = fixture_rules(1);

        memset(&from, 0, sizeof from);
        from.sin_family = AF_INET;
        from.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        rin_gate_install(rs);
        c.n_upstream = 0;
        use_upstream(&c, &good);
        c.upstream_timeout_ms = 1000;

        l = rin_handle(&c, q, n, (struct sockaddr *)&from, false, out, RIN_RESP_CAP);
        CHECK(l > 0 && (out[3] & 0x0F) == 0 && out[7] == 1 && out[0] == 0x12 && out[1] == 0x34,
              "handle: answered");
        CHECK(out[11] == 1, "handle: our OPT, not the upstream's");

        n = make_query(q, "google.com", RIN_TYPE_A, false);
        l = rin_handle(&c, q, n, (struct sockaddr *)&from, false, out, RIN_RESP_CAP);
        CHECK(l > 0 && (out[3] & 0x0F) == RIN_RCODE_REFUSED, "handle: refused");

        c.deny_rcode = RIN_RCODE_NXDOMAIN;
        l = rin_handle(&c, q, n, (struct sockaddr *)&from, false, out, RIN_RESP_CAP);
        CHECK(l > 0 && (out[3] & 0x0F) == RIN_RCODE_NXDOMAIN, "handle: deny-rcode nxdomain");

        n = make_query(q, "proxied.example", 15, false);
        l = rin_handle(&c, q, n, (struct sockaddr *)&from, false, out, RIN_RESP_CAP);
        CHECK(l > 0 && (out[3] & 0x0F) == RIN_RCODE_REFUSED, "handle: MX refused");

        n = make_query(q, "rin.sakurako.oomuro", RIN_TYPE_TXT, false);
        l = rin_handle(&c, q, n, (struct sockaddr *)&from, false, out, RIN_RESP_CAP);
        CHECK(l > n && out[7] == 1 && contains(out, l, "rin=" RIN_VERSION),
              "identity probe");
        CHECK(!contains(out, l, "198.51.100") && !contains(out, l, "127.0.0.1"),
              "identity: no addresses");

        n = make_query(q, "rin.sakurako.oomuro", RIN_TYPE_A, false);
        l = rin_handle(&c, q, n, (struct sockaddr *)&from, false, out, RIN_RESP_CAP);
        CHECK(l == n && (out[3] & 0x0F) == 0 && out[7] == 0, "identity: A is NODATA");

        c.identity = false;
        n = make_query(q, "rin.sakurako.oomuro", RIN_TYPE_TXT, false);
        l = rin_handle(&c, q, n, (struct sockaddr *)&from, false, out, RIN_RESP_CAP);
        CHECK(l > 0 && (out[3] & 0x0F) == RIN_RCODE_REFUSED, "identity: no");

        rin_cidr_parse(&c.allow[0], "10.0.0.0/8");
        c.n_allow = 1;
        n = make_query(q, "proxied.example", RIN_TYPE_A, false);
        l = rin_handle(&c, q, n, (struct sockaddr *)&from, false, out, RIN_RESP_CAP);
        CHECK(l == 0, "allow: outsiders get nothing");
        free(out);
    }
    free(resp);
}

int main(void)
{
    rin_log_init();
    rin_log_level = RIN_LOG_ERROR;      /* the skipped-rule warnings are expected */
    rin_random_init();
    rin_server_set_start(rin_now_ms());

    test_addr();
    test_adguard_parse();
    test_rules();
    test_dns();
    test_upstream();

    printf("\n%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
