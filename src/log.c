/*
 * log.c -- logging.
 *
 * One line per event on stderr.  Under systemd (JOURNAL_STREAM is set) the
 * timestamp is left off, since the journal adds its own, and each line
 * starts with a <N> priority so `journalctl -p warning` works.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/log.h"

#include <pthread.h>
#include <stdarg.h>
#include <strings.h>
#include <time.h>

int rin_log_level = RIN_LOG_INFO;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static bool            g_journal;

static const char *const k_name[] = { "ERROR", "WARN", "INFO", "DEBUG" };
static const int k_prio[] = { 3, 4, 6, 7 };

void rin_log_init(void)
{
    g_journal = getenv("JOURNAL_STREAM") != NULL;
}

int rin_log_level_parse(const char *s, int *out)
{
    size_t i;
    for (i = 0; i < RIN_ARRAY_LEN(k_name); i++) {
        if (strcasecmp(s, k_name[i]) == 0) {
            *out = (int)i;
            return 0;
        }
    }
    if (strcasecmp(s, "warning") == 0) {
        *out = RIN_LOG_WARN;
        return 0;
    }
    return -1;
}

void rin_log(int level, const char *fmt, ...)
{
    char msg[2048];
    va_list ap;

    if (level > rin_log_level)
        return;
    if (level < 0)
        level = 0;
    if (level > RIN_LOG_DEBUG)
        level = RIN_LOG_DEBUG;

    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    pthread_mutex_lock(&g_lock);
    if (g_journal) {
        fprintf(stderr, "<%d>%s\n", k_prio[level], msg);
    } else {
        char ts[32];
        time_t now = time(NULL);
        struct tm tm;
        localtime_r(&now, &tm);
        strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm);
        fprintf(stderr, "%s %-5s %s\n", ts, k_name[level], msg);
    }
    fflush(stderr);
    pthread_mutex_unlock(&g_lock);
}
