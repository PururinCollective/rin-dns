/*
 * adguard.c -- read DNS rewrites and custom filtering rules out of
 * AdGuardHome.yaml.
 *
 * This is not a YAML parser.  AdGuard Home writes its config with go-yaml,
 * which only ever produces block style: "key: value" mappings, "- " list
 * entries indented under their key, and scalars that are plain, 'single'
 * or "double" quoted.  That subset is read here, and of it only:
 *
 *   filtering.rewrites[]       domain / answer / enabled  (dns.rewrites
 *                              before schema 21 or so, with no enabled)
 *   filtering.rewrites_enabled
 *   user_rules[]
 *   schema_version
 *
 * Everything else is walked past.  Anything the subset cannot describe (a
 * tab in the indentation, a quoted string that never closes) fails the whole
 * file, and the caller keeps the rules it had: a half-read file must not
 * quietly turn into a shorter list.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/adguard.h"

#include <ctype.h>
#include <strings.h>

#define MAX_DEPTH 32

typedef struct {
    int  indent;
    char key[64];
} frame_t;

typedef struct {
    const char *buf;
    size_t      len;
    size_t      pos;
    int         line;
} cursor_t;

typedef struct {
    char  *s;
    size_t n, cap;
} sbuf_t;

static void sb_putc(sbuf_t *b, char c)
{
    if (b->n + 2 > b->cap) {
        b->cap = b->cap ? b->cap * 2 : 64;
        b->s = rin_xrealloc(b->s, b->cap);
    }
    b->s[b->n++] = c;
    b->s[b->n] = '\0';
}

static char *sb_take(sbuf_t *b)
{
    if (b->s == NULL)
        return rin_xstrdup("");
    return b->s;
}

static void sb_utf8(sbuf_t *b, unsigned long cp)
{
    if (cp < 0x80) {
        sb_putc(b, (char)cp);
    } else if (cp < 0x800) {
        sb_putc(b, (char)(0xC0 | (cp >> 6)));
        sb_putc(b, (char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
        sb_putc(b, (char)(0xE0 | (cp >> 12)));
        sb_putc(b, (char)(0x80 | ((cp >> 6) & 0x3F)));
        sb_putc(b, (char)(0x80 | (cp & 0x3F)));
    } else if (cp < 0x110000) {
        sb_putc(b, (char)(0xF0 | (cp >> 18)));
        sb_putc(b, (char)(0x80 | ((cp >> 12) & 0x3F)));
        sb_putc(b, (char)(0x80 | ((cp >> 6) & 0x3F)));
        sb_putc(b, (char)(0x80 | (cp & 0x3F)));
    }
}

/* The next line as [*ls, *le), without its newline or a trailing CR. */
static bool next_line(cursor_t *c, const char **ls, const char **le)
{
    const char *s, *e, *end = c->buf + c->len;

    if (c->pos >= c->len)
        return false;
    s = c->buf + c->pos;
    e = memchr(s, '\n', (size_t)(end - s));
    if (e == NULL)
        e = end;
    c->pos = (size_t)(e - c->buf) + (e < end ? 1u : 0u);
    c->line++;
    if (e > s && e[-1] == '\r')
        e--;
    *ls = s;
    *le = e;
    return true;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/*
 * A quoted scalar, which may run on over several lines.  YAML folds each
 * line break inside it into a space, or into a newline per blank line; a
 * backslash at the end of a double-quoted line joins with nothing.
 */
static char *read_quoted(cursor_t *c, const char *p, const char *le)
{
    sbuf_t b = { NULL, 0, 0 };
    char q = *p++;

    for (;;) {
        bool join = false;
        const char *ls, *nle;

        while (p < le) {
            char ch = *p++;
            if (q == '\'') {
                if (ch == '\'') {
                    if (p < le && *p == '\'') {
                        sb_putc(&b, '\'');
                        p++;
                        continue;
                    }
                    return sb_take(&b);
                }
                sb_putc(&b, ch);
                continue;
            }
            if (ch == '"')
                return sb_take(&b);
            if (ch != '\\') {
                sb_putc(&b, ch);
                continue;
            }
            if (p == le) {
                join = true;
                break;
            }
            ch = *p++;
            switch (ch) {
            case '0': sb_putc(&b, '\0'); break;
            case 'a': sb_putc(&b, '\a'); break;
            case 'b': sb_putc(&b, '\b'); break;
            case 't': case '\t': sb_putc(&b, '\t'); break;
            case 'n': sb_putc(&b, '\n'); break;
            case 'v': sb_putc(&b, '\v'); break;
            case 'f': sb_putc(&b, '\f'); break;
            case 'r': sb_putc(&b, '\r'); break;
            case 'e': sb_putc(&b, '\x1b'); break;
            case 'x': case 'u': case 'U': {
                int digits = ch == 'x' ? 2 : ch == 'u' ? 4 : 8, i;
                unsigned long cp = 0;
                for (i = 0; i < digits; i++) {
                    int h = p < le ? hexval(*p) : -1;
                    if (h < 0) {
                        free(b.s);
                        return NULL;
                    }
                    cp = cp * 16 + (unsigned long)h;
                    p++;
                }
                sb_utf8(&b, cp);
                break;
            }
            case 'N': sb_utf8(&b, 0x85); break;
            case '_': sb_utf8(&b, 0xA0); break;
            case 'L': sb_utf8(&b, 0x2028); break;
            case 'P': sb_utf8(&b, 0x2029); break;
            default:  sb_putc(&b, ch); break;   /* \" \\ \/ and space */
            }
        }

        /* Still open at the end of the line. */
        if (!join)
            while (b.n > 0 && (b.s[b.n - 1] == ' ' || b.s[b.n - 1] == '\t'))
                b.s[--b.n] = '\0';
        {
            bool blank = false;
            for (;;) {
                if (!next_line(c, &ls, &nle)) {
                    free(b.s);
                    return NULL;
                }
                while (ls < nle && (*ls == ' ' || *ls == '\t'))
                    ls++;
                if (ls < nle)
                    break;
                sb_putc(&b, '\n');
                blank = true;
            }
            if (!join && !blank)
                sb_putc(&b, ' ');
        }
        p = ls;
        le = nle;
    }
}

/* A plain scalar ends at " #"; trailing blanks are not part of it. */
static char *read_plain(const char *p, const char *le)
{
    const char *e = p, *s;
    char *out;

    for (s = p; s < le; s++) {
        if (*s == '#' && s > p && (s[-1] == ' ' || s[-1] == '\t'))
            break;
        e = s + 1;
    }
    while (e > p && (e[-1] == ' ' || e[-1] == '\t'))
        e--;
    out = rin_xmalloc((size_t)(e - p) + 1);
    memcpy(out, p, (size_t)(e - p));
    out[e - p] = '\0';
    return out;
}

static char *read_value(cursor_t *c, const char *p, const char *le)
{
    if (*p == '\'' || *p == '"')
        return read_quoted(c, p, le);
    return read_plain(p, le);
}

/* Length of the "key" in "key:" or "key: value", or 0 when the text is a
 * scalar.  AdGuard's keys are all plain identifiers.  A rule like
 * "2402:4e20::52 host" is not mistaken for one: a key's colon must be
 * followed by a blank or the end of the line. */
static size_t key_len(const char *p, const char *le)
{
    const char *k = p;
    while (k < le && (isalnum((unsigned char)*k) || *k == '_' || *k == '-' ||
                      *k == '.' || *k == '/'))
        k++;
    if (k == p || k >= le || *k != ':')
        return 0;
    if (k + 1 < le && k[1] != ' ' && k[1] != '\t')
        return 0;
    return (size_t)(k - p);
}

static void path_of(const frame_t *st, int sp, char *out, size_t n)
{
    size_t used = 0;
    int i;
    out[0] = '\0';
    for (i = 0; i < sp; i++) {
        int w = snprintf(out + used, n - used, "%s%s", i ? "." : "", st[i].key);
        if (w < 0 || (size_t)w >= n - used)
            return;
        used += (size_t)w;
    }
}

static bool is_rewrites(const char *path)
{
    return !strcmp(path, "filtering.rewrites") || !strcmp(path, "dns.rewrites");
}

static bool is_rewrite_item(const char *path)
{
    return !strcmp(path, "filtering.rewrites.-") || !strcmp(path, "dns.rewrites.-");
}

static bool is_rule_item(const char *path)
{
    return !strcmp(path, "user_rules.-") || !strcmp(path, "dns.user_rules.-");
}

static bool yaml_bool(const char *v, bool dflt)
{
    if (!strcasecmp(v, "true") || !strcasecmp(v, "yes") || !strcasecmp(v, "on"))
        return true;
    if (!strcasecmp(v, "false") || !strcasecmp(v, "no") || !strcasecmp(v, "off"))
        return false;
    return dflt;
}

static void new_rewrite(rin_adguard_t *ag, int line)
{
    rin_ag_rewrite_t *r;
    if (ag->n_rw == ag->cap_rw) {
        ag->cap_rw = ag->cap_rw ? ag->cap_rw * 2 : 32;
        ag->rw = rin_xrealloc(ag->rw, ag->cap_rw * sizeof *ag->rw);
    }
    r = &ag->rw[ag->n_rw++];
    r->domain = NULL;
    r->answer = NULL;
    r->enabled = true;      /* older schemas have no "enabled" */
    r->line = line;
}

static void add_rule(rin_adguard_t *ag, char *text, int line)
{
    if (ag->n_rule == ag->cap_rule) {
        ag->cap_rule = ag->cap_rule ? ag->cap_rule * 2 : 64;
        ag->rule = rin_xrealloc(ag->rule, ag->cap_rule * sizeof *ag->rule);
    }
    ag->rule[ag->n_rule].text = text;
    ag->rule[ag->n_rule].line = line;
    ag->n_rule++;
}

static void on_pair(rin_adguard_t *ag, const char *path, const char *key, char *val)
{
    if (is_rewrite_item(path) && ag->n_rw > 0) {
        rin_ag_rewrite_t *r = &ag->rw[ag->n_rw - 1];
        if (!strcmp(key, "domain")) {
            free(r->domain);
            r->domain = val;
            return;
        }
        if (!strcmp(key, "answer")) {
            free(r->answer);
            r->answer = val;
            return;
        }
        if (!strcmp(key, "enabled"))
            r->enabled = yaml_bool(val, true);
    } else if ((!strcmp(path, "filtering") || !strcmp(path, "dns")) &&
               !strcmp(key, "rewrites_enabled")) {
        ag->rewrites_enabled = yaml_bool(val, true);
    } else if (path[0] == '\0' && !strcmp(key, "schema_version")) {
        ag->schema_version = atoi(val);
    }
    free(val);
}

void rin_adguard_free(rin_adguard_t *ag)
{
    size_t i;
    for (i = 0; i < ag->n_rw; i++) {
        free(ag->rw[i].domain);
        free(ag->rw[i].answer);
    }
    for (i = 0; i < ag->n_rule; i++)
        free(ag->rule[i].text);
    free(ag->rw);
    free(ag->rule);
    memset(ag, 0, sizeof *ag);
}

int rin_adguard_parse(const char *buf, size_t len, rin_adguard_t *ag,
                      char *err, size_t errlen)
{
    cursor_t c;
    frame_t st[MAX_DEPTH];
    int sp = 0;
    const char *ls, *le;

    memset(ag, 0, sizeof *ag);
    ag->rewrites_enabled = true;
    c.buf = buf;
    c.len = len;
    c.pos = (len >= 3 && memcmp(buf, "\xEF\xBB\xBF", 3) == 0) ? 3 : 0;
    c.line = 0;
    if (errlen)
        err[0] = '\0';

    while (next_line(&c, &ls, &le)) {
        const char *p = ls;
        char path[512];
        int ind, line = c.line;
        size_t kl;

        while (p < le && *p == ' ')
            p++;
        if (p == le || *p == '#')
            continue;
        if (*p == '\t') {
            snprintf(err, errlen, "line %d: tab in indentation", line);
            goto fail;
        }
        ind = (int)(p - ls);
        if (ind == 0 && le - p >= 3 && (!memcmp(p, "---", 3) || !memcmp(p, "...", 3))) {
            sp = 0;
            continue;
        }

        /* List entries; "- - x" nests, though AdGuard never writes it. */
        while (p < le && *p == '-' && (p + 1 == le || p[1] == ' ')) {
            while (sp > 0 && (st[sp - 1].indent > ind ||
                              (st[sp - 1].indent == ind && !strcmp(st[sp - 1].key, "-"))))
                sp--;
            path_of(st, sp, path, sizeof path);
            if (sp == MAX_DEPTH) {
                snprintf(err, errlen, "line %d: nested too deeply", line);
                goto fail;
            }
            st[sp].indent = ind;
            strcpy(st[sp].key, "-");
            sp++;
            if (is_rewrites(path))
                new_rewrite(ag, line);
            p++;
            while (p < le && *p == ' ')
                p++;
            ind = (int)(p - ls);
        }
        if (p == le || *p == '#')
            continue;

        kl = key_len(p, le);
        if (kl > 0) {
            char key[64];
            const char *v = p + kl + 1;
            char *val;

            if (kl >= sizeof key)
                kl = sizeof key - 1;
            memcpy(key, p, kl);
            key[kl] = '\0';
            while (sp > 0 && st[sp - 1].indent >= ind)
                sp--;
            path_of(st, sp, path, sizeof path);
            while (v < le && (*v == ' ' || *v == '\t'))
                v++;
            if (v == le || *v == '#') {
                if (sp == MAX_DEPTH) {
                    snprintf(err, errlen, "line %d: nested too deeply", line);
                    goto fail;
                }
                st[sp].indent = ind;
                snprintf(st[sp].key, sizeof st[sp].key, "%s", key);
                sp++;
                continue;
            }
            val = read_value(&c, v, le);
            if (val == NULL) {
                snprintf(err, errlen, "line %d: quoted string never closes", line);
                goto fail;
            }
            on_pair(ag, path, key, val);
        } else {
            char *val;
            path_of(st, sp, path, sizeof path);
            val = read_value(&c, p, le);
            if (val == NULL) {
                snprintf(err, errlen, "line %d: quoted string never closes", line);
                goto fail;
            }
            if (is_rule_item(path))
                add_rule(ag, val, line);
            else
                free(val);
        }
    }
    return 0;

fail:
    rin_adguard_free(ag);
    return -1;
}
