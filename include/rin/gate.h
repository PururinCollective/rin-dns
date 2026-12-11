/*
 * gate.h -- the live rule set, and the watcher that keeps it current.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_GATE_H
#define RIN_GATE_H

#include "rin/conf.h"
#include "rin/rules.h"

/* Read AdGuardHome.yaml now.  0 when a rule set is in place afterwards. */
int  rin_gate_init(const rin_conf_t *c);
/* Install a rule set directly (tests). */
void rin_gate_install(rin_ruleset_t *rs);
/* Start the thread that watches the file. */
int  rin_gate_start(void);
/* Re-read on the next tick even if the file looks unchanged (SIGHUP). */
void rin_gate_kick(void);

bool rin_gate_check(const char *name, char *why, size_t whylen);
void rin_gate_counts(rin_rules_counts_t *out, uint64_t *loaded_ms);

#endif
