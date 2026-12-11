/*
 * log.h -- logging to stderr, which systemd sends to the journal.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_LOG_H
#define RIN_LOG_H

#include "rin/common.h"

enum {
    RIN_LOG_ERROR = 0,
    RIN_LOG_WARN  = 1,
    RIN_LOG_INFO  = 2,
    RIN_LOG_DEBUG = 3
};

extern int rin_log_level;

void rin_log_init(void);
int  rin_log_level_parse(const char *s, int *out);
void rin_log(int level, const char *fmt, ...) RIN_PRINTF(2, 3);

#define rin_err(...)   rin_log(RIN_LOG_ERROR, __VA_ARGS__)
#define rin_warn(...)  rin_log(RIN_LOG_WARN, __VA_ARGS__)
#define rin_info(...)  rin_log(RIN_LOG_INFO, __VA_ARGS__)
#define rin_debug(...) rin_log(RIN_LOG_DEBUG, __VA_ARGS__)

#endif
