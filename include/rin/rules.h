/*
 * rules.h -- the list of names RIN will answer for.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_RULES_H
#define RIN_RULES_H

#include "rin/common.h"
#include "rin/adguard.h"

typedef struct rin_ruleset rin_ruleset_t;

typedef struct {
    size_t rewrites;       /* DNS rewrites RIN can follow */
    size_t rules;          /* $dnsrewrite and hosts-style user rules */
    size_t exceptions;     /* @@...$dnsrewrite */
    size_t skipped;        /* rewrite-like entries RIN cannot use (logged) */
} rin_rules_counts_t;

/* proxy: the NGINX addresses.  A name is answered when AdGuard sends it to
 * one of them, directly or through CNAMEs.  With none given, any A, AAAA or
 * CNAME rewrite counts. */
rin_ruleset_t *rin_rules_new(const rin_ip_t *proxy, int n_proxy);
void rin_rules_add_rewrite(rin_ruleset_t *rs, const char *domain, const char *answer, int line);
void rin_rules_add_rule(rin_ruleset_t *rs, const char *text, int line);
rin_ruleset_t *rin_rules_from_adguard(const rin_adguard_t *ag, const rin_ip_t *proxy, int n_proxy);
/* Read and compile a file; NULL with err filled when it cannot be read. */
rin_ruleset_t *rin_rules_load_file(const char *path, const rin_ip_t *proxy, int n_proxy,
                                   char *err, size_t errlen);
void rin_rules_free(rin_ruleset_t *rs);

/* Is name (lower case, no trailing dot) on the list?  why, when given, says
 * which entries decided it. */
bool rin_rules_allow(const rin_ruleset_t *rs, const char *name, char *why, size_t whylen);

void rin_rules_counts(const rin_ruleset_t *rs, rin_rules_counts_t *out);
void rin_rules_dump(const rin_ruleset_t *rs, FILE *fp);
/* Log what one ruleset has that the other does not, by entry text. */
void rin_rules_log_diff(const rin_ruleset_t *old_rs, const rin_ruleset_t *new_rs);

#endif
