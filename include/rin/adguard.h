/*
 * adguard.h -- the parts of AdGuardHome.yaml RIN reads.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_ADGUARD_H
#define RIN_ADGUARD_H

#include "rin/common.h"

typedef struct {
    char *domain;
    char *answer;
    bool  enabled;
    int   line;
} rin_ag_rewrite_t;

typedef struct {
    char *text;
    int   line;
} rin_ag_rule_t;

typedef struct {
    rin_ag_rewrite_t *rw;
    size_t            n_rw, cap_rw;
    rin_ag_rule_t    *rule;
    size_t            n_rule, cap_rule;
    bool              rewrites_enabled;   /* filtering.rewrites_enabled */
    int               schema_version;
} rin_adguard_t;

/* 0 on success.  On failure err says what and where, and ag is empty. */
int  rin_adguard_parse(const char *buf, size_t len, rin_adguard_t *ag,
                       char *err, size_t errlen);
void rin_adguard_free(rin_adguard_t *ag);

#endif
