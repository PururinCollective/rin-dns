/*
 * rules.c -- turn AdGuard Home's rewrites and custom rules into the list of
 * names RIN answers for, and decide a name against it.
 *
 * The idea: AdGuard is the source of truth for which names are sent to the
 * NGINX proxy.  A client asks AdGuard for www.example.org, AdGuard rewrites
 * it to the proxy's address, the client connects there, and NGINX has to
 * find the real www.example.org.  It asks RIN.  RIN answers -- with the real
 * address, from the upstream resolvers -- only for names AdGuard would have
 * sent to the proxy.  Anything else is refused, so the proxy cannot be used
 * to reach a name nobody rewrote.
 *
 * What counts as "sent to the proxy":
 *
 *   rewrites (filtering.rewrites)
 *     domain: www.example.org         exact name
 *     domain: *.example.org           names below example.org, not itself
 *     answer: an IPv4/IPv6 address, or a name (a CNAME, followed)
 *     An exact rewrite for a name hides the wildcards, as in AdGuard.
 *
 *   custom rules (user_rules)
 *     ||example.org^$dnsrewrite=NOERROR;A;192.0.2.1    long form
 *     ||example.org^$dnsrewrite=192.0.2.1              short form
 *     /regex/$dnsrewrite=...                           regex on the name
 *     192.0.2.1 example.org                            hosts style
 *     @@||example.org^$dnsrewrite                      exception: cancels
 *                                                      dnsrewrite rules
 *
 * With proxy-address set, an entry only counts when its address is one of
 * them (or its CNAME leads to one), so a rewrite to some other host does not
 * open the proxy to that name.  Rules RIN cannot evaluate -- $client=,
 * $ctag=, $denyallow=, $badfilter -- are skipped and logged, never guessed.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/rules.h"
#include "rin/log.h"

#include <ctype.h>
#include <errno.h>
#include <regex.h>
#include <strings.h>

#define CNAME_DEPTH 8

enum { SRC_REWRITE = 1, SRC_RULE, SRC_EXCEPT };
enum { M_EXACT = 1, M_SUBTREE, M_BELOW, M_REGEX };
enum { T_NONE = 0, T_ADDR, T_CNAME };

typedef struct {
    uint8_t  src, match, target;
    rin_ip_t addr;
    char    *name;        /* M_EXACT, M_SUBTREE, M_BELOW */
    char    *cname;       /* T_CNAME */
    regex_t  re;          /* M_REGEX */
    char    *text;        /* as written, for logs and -l */
    int      line;
} entry_t;

struct rin_ruleset {
    entry_t  *e;
    size_t    n, cap;
    rin_ip_t  proxy[32];
    int       n_proxy;
    rin_rules_counts_t counts;
};

rin_ruleset_t *rin_rules_new(const rin_ip_t *proxy, int n_proxy)
{
    rin_ruleset_t *rs = rin_xmalloc(sizeof *rs);
    memset(rs, 0, sizeof *rs);
    if (n_proxy > (int)RIN_ARRAY_LEN(rs->proxy))
        n_proxy = (int)RIN_ARRAY_LEN(rs->proxy);
    if (n_proxy > 0)
        memcpy(rs->proxy, proxy, (size_t)n_proxy * sizeof *proxy);
    rs->n_proxy = n_proxy;
    return rs;
}

void rin_rules_free(rin_ruleset_t *rs)
{
    size_t i;
    if (rs == NULL)
        return;
    for (i = 0; i < rs->n; i++) {
        if (rs->e[i].match == M_REGEX)
            regfree(&rs->e[i].re);
        free(rs->e[i].name);
        free(rs->e[i].cname);
        free(rs->e[i].text);
    }
    free(rs->e);
    free(rs);
}

static entry_t *push(rin_ruleset_t *rs)
{
    entry_t *e;
    if (rs->n == rs->cap) {
        rs->cap = rs->cap ? rs->cap * 2 : 64;
        rs->e = rin_xrealloc(rs->e, rs->cap * sizeof *rs->e);
    }
    e = &rs->e[rs->n++];
    memset(e, 0, sizeof *e);
    return e;
}

/* Drop the entry push() just made, when it turned out unusable. */
static void pop(rin_ruleset_t *rs)
{
    entry_t *e = &rs->e[--rs->n];
    free(e->name);
    free(e->cname);
    free(e->text);
}

/* A host name as AdGuard compares it: lower case, no trailing dot. */
static char *norm_name(const char *s, size_t n)
{
    char *out;
    while (n > 0 && (*s == ' ' || *s == '\t')) { s++; n--; }
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) n--;
    if (n > 0 && s[n - 1] == '.')
        n--;
    out = rin_xmalloc(n + 1);
    memcpy(out, s, n);
    out[n] = '\0';
    rin_lower(out);
    return out;
}

static bool is_hostname(const char *s)
{
    if (*s == '\0' || strlen(s) > 253)
        return false;
    for (; *s; s++)
        if (!isalnum((unsigned char)*s) && *s != '-' && *s != '_' && *s != '.')
            return false;
    return true;
}

/* ------------------------------------------------------------------------
 * Patterns to POSIX extended regular expressions
 * ------------------------------------------------------------------------ */

typedef struct {
    char  *s;
    size_t n, cap;
    bool   full;
} obuf_t;

static void oput(obuf_t *o, const char *s)
{
    size_t l = strlen(s);
    if (o->n + l + 1 > o->cap) {
        o->full = true;
        return;
    }
    memcpy(o->s + o->n, s, l + 1);
    o->n += l;
}

static void oputc(obuf_t *o, char c)
{
    char t[2];
    t[0] = c;
    t[1] = '\0';
    oput(o, t);
}

/*
 * An adblock pattern, matched against the host name: "||" is the start of
 * the name or of any label in it, a leading "|" the start of the name, a
 * trailing "|" or any "^" its end (a host name has no other separators),
 * "*" anything.  Without anchors a pattern matches anywhere in the name.
 */
static int adblock_to_ere(const char *p, size_t n, char *out, size_t cap)
{
    obuf_t o;
    size_t i = 0;
    bool end = false;

    o.s = out;
    o.n = 0;
    o.cap = cap;
    o.full = false;
    out[0] = '\0';
    if (n >= 2 && p[0] == '|' && p[1] == '|') {
        oput(&o, "^(.*\\.)?");
        i = 2;
    } else if (n >= 1 && p[0] == '|') {
        oputc(&o, '^');
        i = 1;
    }
    if (n > i && p[n - 1] == '|') {
        end = true;
        n--;
    }
    for (; i < n; i++) {
        char ch = (char)tolower((unsigned char)p[i]);
        if (ch == '*')
            oput(&o, ".*");
        else if (ch == '^')
            oputc(&o, '$');
        else if (strchr(".[](){}+?\\|$", ch) != NULL) {
            oputc(&o, '\\');
            oputc(&o, ch);
        } else
            oputc(&o, ch);
    }
    if (end)
        oputc(&o, '$');
    return o.full ? -1 : 0;
}

/*
 * AdGuard's regexes are Go's (RE2).  The common pieces POSIX ERE lacks are
 * rewritten: \d \w \s and their negations, (?:...) groups, a leading (?i).
 * What still does not compile is skipped with a warning naming the line.
 */
static int re2_to_ere(const char *s, size_t n, char *out, size_t cap)
{
    obuf_t o;
    size_t i = 0;
    bool inb = false;

    o.s = out;
    o.n = 0;
    o.cap = cap;
    o.full = false;
    out[0] = '\0';
    if (n >= 4 && !memcmp(s, "(?i)", 4))
        i = 4;
    for (; i < n; i++) {
        char ch = s[i];
        if (!inb) {
            if (ch == '[') {
                inb = true;
                oputc(&o, '[');
                if (i + 1 < n && s[i + 1] == '^') { oputc(&o, '^'); i++; }
                if (i + 1 < n && s[i + 1] == ']') { oputc(&o, ']'); i++; }
                continue;
            }
            if (ch == '(' && i + 2 < n && s[i + 1] == '?' && s[i + 2] == ':') {
                oputc(&o, '(');
                i += 2;
                continue;
            }
            if (ch == '\\' && i + 1 < n) {
                char e = s[++i];
                switch (e) {
                case 'd': oput(&o, "[0-9]"); break;
                case 'D': oput(&o, "[^0-9]"); break;
                case 'w': oput(&o, "[a-z0-9_]"); break;
                case 'W': oput(&o, "[^a-z0-9_]"); break;
                case 's': oput(&o, "[[:space:]]"); break;
                case 'S': oput(&o, "[^[:space:]]"); break;
                default:  oputc(&o, '\\'); oputc(&o, e); break;
                }
                continue;
            }
            oputc(&o, ch);
        } else {
            if (ch == ']') {
                inb = false;
                oputc(&o, ']');
                continue;
            }
            if (ch == '\\' && i + 1 < n) {
                /* Inside brackets POSIX takes a backslash literally. */
                char e = s[++i];
                switch (e) {
                case 'd': oput(&o, "0-9"); break;
                case 'w': oput(&o, "a-z0-9_"); break;
                case 's': oput(&o, "[:space:]"); break;
                default:  oputc(&o, e); break;
                }
                continue;
            }
            oputc(&o, ch);
        }
    }
    return o.full ? -1 : 0;
}

static int compile(entry_t *e, const char *ere)
{
    int rc = regcomp(&e->re, ere, REG_EXTENDED | REG_NOSUB | REG_ICASE);
    if (rc != 0) {
        char msg[128];
        regerror(rc, &e->re, msg, sizeof msg);
        rin_warn("AdGuardHome.yaml line %d: cannot use \"%s\": %s", e->line, e->text, msg);
        return -1;
    }
    e->match = M_REGEX;
    return 0;
}

/* Set e's matcher from an adblock pattern or /regex/.  0 or -1. */
static int set_pattern(entry_t *e, const char *p, size_t n)
{
    char ere[2048];

    if (n >= 2 && p[0] == '/' && p[n - 1] == '/') {
        if (re2_to_ere(p + 1, n - 2, ere, sizeof ere) != 0)
            return -1;
        return compile(e, ere);
    }
    /* The usual shapes need no regex: ||name^ and |name^. */
    if (n > 3 && p[0] == '|' && p[1] == '|' && p[n - 1] == '^') {
        char *nm = norm_name(p + 2, n - 3);
        if (is_hostname(nm)) {
            e->match = M_SUBTREE;
            e->name = nm;
            return 0;
        }
        free(nm);
    } else if (n > 2 && p[0] == '|' && p[1] != '|' &&
               (p[n - 1] == '^' || p[n - 1] == '|')) {
        char *nm = norm_name(p + 1, n - 2);
        if (is_hostname(nm)) {
            e->match = M_EXACT;
            e->name = nm;
            return 0;
        }
        free(nm);
    }
    if (n == 0)
        return -1;
    if (adblock_to_ere(p, n, ere, sizeof ere) != 0)
        return -1;
    return compile(e, ere);
}

/* An answer: an address, or else a name to follow. */
static void set_target(entry_t *e, const char *v)
{
    if (rin_ip_parse(&e->addr, v) == 0) {
        e->target = T_ADDR;
        return;
    }
    e->cname = norm_name(v, strlen(v));
    if (is_hostname(e->cname)) {
        e->target = T_CNAME;
    } else {
        free(e->cname);
        e->cname = NULL;
        e->target = T_NONE;
    }
}

void rin_rules_add_rewrite(rin_ruleset_t *rs, const char *domain, const char *answer, int line)
{
    entry_t *e;
    char *d;
    size_t tl;

    if (domain == NULL || answer == NULL)
        return;
    e = push(rs);
    e->src = SRC_REWRITE;
    e->line = line;
    tl = strlen(domain) + strlen(answer) + 5;
    e->text = rin_xmalloc(tl);
    snprintf(e->text, tl, "%s -> %s", domain, answer);

    d = norm_name(domain, strlen(domain));
    if (d[0] == '*' && d[1] == '.' && is_hostname(d + 2)) {
        e->match = M_BELOW;
        e->name = rin_xstrdup(d + 2);
        free(d);
    } else if (is_hostname(d)) {
        e->match = M_EXACT;
        e->name = d;
    } else {
        rin_warn("AdGuardHome.yaml line %d: rewrite domain \"%s\" not understood, skipped",
                 line, domain);
        free(d);
        pop(rs);
        rs->counts.skipped++;
        return;
    }

    /* "A" and "AAAA" as an answer mean "leave this type alone" -- an
     * exception, not a rewrite.  So does an answer equal to the domain. */
    if (!strcasecmp(answer, "A") || !strcasecmp(answer, "AAAA")) {
        pop(rs);
        return;
    }
    set_target(e, answer);
    if (e->target == T_NONE || (e->target == T_CNAME && e->match == M_EXACT &&
                                !strcmp(e->cname, e->name))) {
        pop(rs);
        return;
    }
    rs->counts.rewrites++;
}

/* "192.0.2.1 a.example b.example  # comment" */
static bool add_hosts_line(rin_ruleset_t *rs, const char *text, int line)
{
    char buf[1024], *tok, *save = NULL;
    rin_ip_t ip;
    bool any = false;

    if (strlen(text) >= sizeof buf)
        return false;
    strcpy(buf, text);
    if ((tok = strchr(buf, '#')) != NULL)
        *tok = '\0';
    tok = strtok_r(buf, " \t", &save);
    if (tok == NULL || rin_ip_parse(&ip, tok) != 0)
        return false;
    while ((tok = strtok_r(NULL, " \t", &save)) != NULL) {
        entry_t *e = push(rs);
        e->src = SRC_RULE;
        e->line = line;
        e->text = rin_xstrdup(text);
        e->name = norm_name(tok, strlen(tok));
        if (!is_hostname(e->name)) {
            pop(rs);
            continue;
        }
        e->match = M_EXACT;
        e->target = T_ADDR;
        e->addr = ip;
        rs->counts.rules++;
        any = true;
    }
    return any;
}

void rin_rules_add_rule(rin_ruleset_t *rs, const char *text, int line)
{
    const char *p = text, *opt = NULL, *pat_end;
    char opts[1024], *tok, *save = NULL;
    char *rewrite = NULL;
    bool except = false, has_rewrite = false, unusable = false;
    const char *why = NULL;
    entry_t *e;

    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0' || *p == '!' || *p == '#')
        return;
    if (p[0] == '@' && p[1] == '@') {
        except = true;
        p += 2;
    }

    /* Where the options start.  A regex may itself contain '$', so for one
     * the options follow its closing slash. */
    if (*p == '/') {
        const char *s, *last = NULL;
        for (s = p + 1; (s = strstr(s, "/$")) != NULL; s++)
            last = s;
        if (last != NULL)
            opt = last + 1;
    } else {
        opt = strchr(p, '$');
    }
    pat_end = opt ? opt : p + strlen(p);
    while (pat_end > p && (pat_end[-1] == ' ' || pat_end[-1] == '\t'))
        pat_end--;

    if (opt == NULL) {
        if (!except && add_hosts_line(rs, p, line))
            return;
        return;     /* a plain blocking or allow rule: not a rewrite */
    }

    if (strlen(opt + 1) >= sizeof opts)
        return;
    strcpy(opts, opt + 1);
    for (tok = strtok_r(opts, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save)) {
        char *t = rin_trim(tok);
        if (!strncasecmp(t, "dnsrewrite", 10) && (t[10] == '\0' || t[10] == '=')) {
            has_rewrite = true;
            rewrite = t[10] == '=' ? t + 11 : t + 10;
        } else if (!strcasecmp(t, "important") || !strncasecmp(t, "dnstype=", 8)) {
            /* priority, and a type filter RIN's A/AAAA queries pass */
        } else if (!strncasecmp(t, "client=", 7) || !strncasecmp(t, "ctag=", 5) ||
                   !strncasecmp(t, "denyallow=", 10)) {
            unusable = true;
            why = "it depends on the client";
        } else if (!strcasecmp(t, "badfilter")) {
            unusable = true;
            why = "$badfilter";
        } else {
            unusable = true;
            why = "unknown modifier";
        }
    }
    if (!has_rewrite)
        return;
    if (unusable) {
        rin_warn("AdGuardHome.yaml line %d: skipped \"%s\": %s", line, text, why);
        rs->counts.skipped++;
        return;
    }

    e = push(rs);
    e->src = except ? SRC_EXCEPT : SRC_RULE;
    e->line = line;
    e->text = rin_xstrdup(text);
    if (set_pattern(e, p, (size_t)(pat_end - p)) != 0) {
        pop(rs);
        rs->counts.skipped++;
        return;
    }
    if (except) {
        rs->counts.exceptions++;
        return;
    }

    /* NOERROR;A;addr  NOERROR;AAAA;addr  NOERROR;CNAME;name  or short form */
    if (strchr(rewrite, ';') != NULL) {
        char v[512], *rc, *rt, *rv, *s2 = NULL;
        snprintf(v, sizeof v, "%s", rewrite);
        rc = strtok_r(v, ";", &s2);
        rt = strtok_r(NULL, ";", &s2);
        rv = strtok_r(NULL, "", &s2);
        if (rc && rt && rv && !strcasecmp(rin_trim(rc), "NOERROR")) {
            rt = rin_trim(rt);
            rv = rin_trim(rv);
            if (!strcasecmp(rt, "A") || !strcasecmp(rt, "AAAA")) {
                if (rin_ip_parse(&e->addr, rv) == 0 &&
                    (e->addr.family == AF_INET) == (strcasecmp(rt, "A") == 0))
                    e->target = T_ADDR;
            } else if (!strcasecmp(rt, "CNAME")) {
                set_target(e, rv);
                if (e->target != T_CNAME)
                    e->target = T_NONE;
            }
        }
    } else {
        char *v = rin_trim(rewrite);
        if (*v && strcasecmp(v, "NOERROR") && strcasecmp(v, "NXDOMAIN") &&
            strcasecmp(v, "REFUSED") && strcasecmp(v, "SERVFAIL"))
            set_target(e, v);
    }
    if (e->target == T_NONE) {
        /* NXDOMAIN, SRV, TXT and the like: real rewrites, not to a host. */
        if (e->match == M_REGEX)
            regfree(&e->re);
        pop(rs);
        return;
    }
    rs->counts.rules++;
}

rin_ruleset_t *rin_rules_from_adguard(const rin_adguard_t *ag, const rin_ip_t *proxy, int n_proxy)
{
    rin_ruleset_t *rs = rin_rules_new(proxy, n_proxy);
    size_t i;

    if (ag->rewrites_enabled) {
        for (i = 0; i < ag->n_rw; i++)
            if (ag->rw[i].enabled)
                rin_rules_add_rewrite(rs, ag->rw[i].domain, ag->rw[i].answer, ag->rw[i].line);
    }
    for (i = 0; i < ag->n_rule; i++)
        rin_rules_add_rule(rs, ag->rule[i].text, ag->rule[i].line);
    return rs;
}

rin_ruleset_t *rin_rules_load_file(const char *path, const rin_ip_t *proxy, int n_proxy,
                                   char *err, size_t errlen)
{
    FILE *fp = fopen(path, "rb");
    char *buf = NULL, perr[256];
    size_t len = 0, cap = 0;
    rin_adguard_t ag;
    rin_ruleset_t *rs;

    if (fp == NULL) {
        snprintf(err, errlen, "%s: %s", path, strerror(errno));
        return NULL;
    }
    for (;;) {
        size_t got;
        if (len + 65536 > cap) {
            cap = cap ? cap * 2 : 262144;
            if (cap > (size_t)64 << 20) {
                snprintf(err, errlen, "%s: larger than 64 MiB", path);
                free(buf);
                fclose(fp);
                return NULL;
            }
            buf = rin_xrealloc(buf, cap);
        }
        got = fread(buf + len, 1, cap - len, fp);
        len += got;
        if (got == 0)
            break;
    }
    if (ferror(fp)) {
        snprintf(err, errlen, "%s: read error", path);
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);

    if (rin_adguard_parse(buf, len, &ag, perr, sizeof perr) != 0) {
        snprintf(err, errlen, "%s: %s", path, perr);
        free(buf);
        return NULL;
    }
    free(buf);
    rs = rin_rules_from_adguard(&ag, proxy, n_proxy);
    rin_adguard_free(&ag);
    return rs;
}

/* ------------------------------------------------------------------------
 * Deciding a name
 * ------------------------------------------------------------------------ */

static bool matches(const entry_t *e, const char *name, size_t nl)
{
    size_t el;

    switch (e->match) {
    case M_EXACT:
        return strcmp(e->name, name) == 0;
    case M_SUBTREE:
    case M_BELOW:
        el = strlen(e->name);
        if (nl == el)
            return e->match == M_SUBTREE && strcmp(e->name, name) == 0;
        return nl > el && name[nl - el - 1] == '.' && strcmp(name + nl - el, e->name) == 0;
    case M_REGEX:
        return regexec(&e->re, name, 0, NULL, 0) == 0;
    default:
        return false;
    }
}

static bool is_proxy(const rin_ruleset_t *rs, const rin_ip_t *ip)
{
    int i;
    for (i = 0; i < rs->n_proxy; i++)
        if (rin_ip_eq(&rs->proxy[i], ip))
            return true;
    return false;
}

static bool eval(const rin_ruleset_t *rs, const char *name, int depth, char *why, size_t wl);

static bool try_entry(const rin_ruleset_t *rs, const entry_t *e, int depth,
                      char *why, size_t wl)
{
    char sub[1024];

    if (e->target == T_ADDR) {
        if (rs->n_proxy > 0 && !is_proxy(rs, &e->addr))
            return false;
        if (why)
            snprintf(why, wl, "%s \"%s\" (line %d)",
                     e->src == SRC_REWRITE ? "rewrite" : "rule", e->text, e->line);
        return true;
    }
    if (e->target == T_CNAME) {
        if (rs->n_proxy == 0) {
            if (why)
                snprintf(why, wl, "%s \"%s\" (line %d)",
                         e->src == SRC_REWRITE ? "rewrite" : "rule", e->text, e->line);
            return true;
        }
        if (!eval(rs, e->cname, depth + 1, why ? sub : NULL, sizeof sub))
            return false;
        if (why)
            snprintf(why, wl, "%s \"%s\" (line %d), then %s",
                     e->src == SRC_REWRITE ? "rewrite" : "rule", e->text, e->line, sub);
        return true;
    }
    return false;
}

static bool eval(const rin_ruleset_t *rs, const char *name, int depth, char *why, size_t wl)
{
    size_t i, nl = strlen(name);
    bool exact = false, excepted = false;

    if (depth > CNAME_DEPTH || nl == 0)
        return false;

    /* Rewrites: an exact one for the name hides the wildcards. */
    for (i = 0; i < rs->n; i++) {
        const entry_t *e = &rs->e[i];
        if (e->src == SRC_REWRITE && e->match == M_EXACT && matches(e, name, nl)) {
            exact = true;
            if (try_entry(rs, e, depth, why, wl))
                return true;
        }
    }
    if (!exact) {
        for (i = 0; i < rs->n; i++) {
            const entry_t *e = &rs->e[i];
            if (e->src == SRC_REWRITE && e->match == M_BELOW && matches(e, name, nl) &&
                try_entry(rs, e, depth, why, wl))
                return true;
        }
    }

    /* Custom rules, unless an @@...$dnsrewrite exception covers the name. */
    for (i = 0; i < rs->n && !excepted; i++)
        if (rs->e[i].src == SRC_EXCEPT && matches(&rs->e[i], name, nl))
            excepted = true;
    if (excepted)
        return false;
    for (i = 0; i < rs->n; i++) {
        const entry_t *e = &rs->e[i];
        if (e->src == SRC_RULE && matches(e, name, nl) && try_entry(rs, e, depth, why, wl))
            return true;
    }
    return false;
}

bool rin_rules_allow(const rin_ruleset_t *rs, const char *name, char *why, size_t whylen)
{
    if (why && whylen)
        why[0] = '\0';
    if (rs == NULL)
        return false;
    return eval(rs, name, 0, why, whylen);
}

void rin_rules_counts(const rin_ruleset_t *rs, rin_rules_counts_t *out)
{
    if (rs == NULL)
        memset(out, 0, sizeof *out);
    else
        *out = rs->counts;
}

void rin_rules_dump(const rin_ruleset_t *rs, FILE *fp)
{
    size_t i;
    char pbuf[64];
    int k;

    fprintf(fp, "# proxy addresses: ");
    if (rs->n_proxy == 0)
        fprintf(fp, "(none: any A, AAAA or CNAME rewrite counts)");
    for (k = 0; k < rs->n_proxy; k++) {
        rin_ip_str(&rs->proxy[k], pbuf, sizeof pbuf);
        fprintf(fp, "%s%s", k ? " " : "", pbuf);
    }
    fprintf(fp, "\n");
    for (i = 0; i < rs->n; i++) {
        const entry_t *e = &rs->e[i];
        const char *src = e->src == SRC_REWRITE ? "rewrite" :
                          e->src == SRC_RULE ? "rule" : "except";
        const char *note = "";

        if (e->src == SRC_EXCEPT)
            note = "cancels dnsrewrite rules";
        else if (e->target == T_ADDR)
            note = rs->n_proxy == 0 || is_proxy(rs, &e->addr) ? "answered" :
                   "not a proxy address: ignored";
        else if (e->target == T_CNAME) {
            if (rs->n_proxy == 0)
                note = "answered";
            else if (rin_rules_allow(rs, e->cname, NULL, 0))
                note = "answered (CNAME leads to the proxy)";
            else
                note = "CNAME does not lead to the proxy: ignored";
        }
        fprintf(fp, "%-7s line %-5d %s  [%s]\n", src, e->line, e->text, note);
    }
}

static bool has_text(const rin_ruleset_t *rs, const char *text, uint8_t src)
{
    size_t i;
    for (i = 0; i < rs->n; i++)
        if (rs->e[i].src == src && !strcmp(rs->e[i].text, text))
            return true;
    return false;
}

void rin_rules_log_diff(const rin_ruleset_t *a, const rin_ruleset_t *b)
{
    size_t i;
    int shown = 0;

    if (a == NULL || b == NULL)
        return;
    for (i = 0; i < b->n && shown < 50; i++) {
        if (i > 0 && !strcmp(b->e[i].text, b->e[i - 1].text))
            continue;   /* hosts lines make one entry per name */
        if (!has_text(a, b->e[i].text, b->e[i].src)) {
            rin_info("  + %s", b->e[i].text);
            shown++;
        }
    }
    for (i = 0; i < a->n && shown < 50; i++) {
        if (i > 0 && !strcmp(a->e[i].text, a->e[i - 1].text))
            continue;
        if (!has_text(b, a->e[i].text, a->e[i].src)) {
            rin_info("  - %s", a->e[i].text);
            shown++;
        }
    }
    if (shown >= 50)
        rin_info("  (more changes not shown)");
}
