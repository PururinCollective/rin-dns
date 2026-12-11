/*
 * server.h -- the listeners and the answer to one query.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_SERVER_H
#define RIN_SERVER_H

#include "rin/conf.h"

#define RIN_RESP_CAP (65535 + 64)

/* Bind every listener and start its threads.  -1 when one cannot bind. */
int  rin_server_start(const rin_conf_t *c);
void rin_server_log_stats(void);
void rin_server_set_start(uint64_t ms);

/* Answer one query.  Returns the length of the answer in out, or 0 to send
 * nothing.  out must hold RIN_RESP_CAP bytes. */
size_t rin_handle(const rin_conf_t *c, const uint8_t *m, size_t n,
                  const struct sockaddr *from, bool tcp, uint8_t *out, size_t cap);

#endif
