/*
 * upstream.h -- asking the upstream resolvers.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_UPSTREAM_H
#define RIN_UPSTREAM_H

#include "rin/conf.h"
#include "rin/dns.h"

typedef struct {
    int      index;       /* which upstream answered, -1 for none */
    bool     tcp;         /* the answer came over TCP after a truncated one */
    uint32_t ms;
} rin_up_info_t;

/* Ask the upstreams for q.  Returns the length of the answer in resp (its ID
 * still RIN's own) with ri describing it, or 0 when none gave a usable
 * answer in time.  resp should hold 65535 + 11 bytes. */
size_t rin_upstream_resolve(const rin_conf_t *c, const uint8_t *m, const rin_query_t *q,
                            uint8_t *resp, size_t cap, rin_resp_t *ri, rin_up_info_t *info);

#endif
