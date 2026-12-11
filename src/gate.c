/*
 * gate.c -- hold the current rule set and follow AdGuardHome.yaml.
 *
 * The file is checked with stat() every watch-interval: inode, size and
 * modification time.  AdGuard Home saves by writing a temporary file and
 * renaming it over the old one, so the inode changes on every save and a
 * half-written file is never seen.  For an editor that writes in place,
 * a change is only acted on once the file has held still for a moment.
 *
 * stat() rather than inotify: it works the same on any POSIX system, it
 * survives the rename (an inotify watch on the old inode would not), and
 * two seconds is nothing next to how often anyone edits a rewrite.
 *
 * A file that cannot be read or parsed leaves the previous rules in place.
 * At startup there are no previous rules, so RIN refuses everything until
 * the file can be read -- closed is the safe way for a gate to fail.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/gate.h"
#include "rin/log.h"

#include <errno.h>
#include <pthread.h>
#include <time.h>
#include <sys/stat.h>

static pthread_rwlock_t g_lock = PTHREAD_RWLOCK_INITIALIZER;
static rin_ruleset_t   *g_rules;
static uint64_t         g_loaded_ms;

static const rin_conf_t *g_conf;
static pthread_mutex_t   g_wlock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t    g_wcond = PTHREAD_COND_INITIALIZER;
static bool              g_kick;

typedef struct {
    bool            valid;
    dev_t           dev;
    ino_t           ino;
    off_t           size;
    struct timespec mtim;
} stamp_t;

static stamp_t g_seen;
static int     g_last_errno;   /* so a missing file is logged once, not every tick */

static bool stamp_of(const char *path, stamp_t *s)
{
    struct stat st;
    memset(s, 0, sizeof *s);
    if (stat(path, &st) != 0)
        return false;
    s->valid = true;
    s->dev = st.st_dev;
    s->ino = st.st_ino;
    s->size = st.st_size;
    s->mtim = st.st_mtim;
    return true;
}

static bool stamp_eq(const stamp_t *a, const stamp_t *b)
{
    return a->valid == b->valid && a->dev == b->dev && a->ino == b->ino &&
           a->size == b->size && a->mtim.tv_sec == b->mtim.tv_sec &&
           a->mtim.tv_nsec == b->mtim.tv_nsec;
}

static void nap_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
        ;
}

static void swap_in(rin_ruleset_t *rs)
{
    rin_ruleset_t *old;
    pthread_rwlock_wrlock(&g_lock);
    old = g_rules;
    g_rules = rs;
    g_loaded_ms = rin_now_ms();
    pthread_rwlock_unlock(&g_lock);
    rin_rules_free(old);
}

void rin_gate_install(rin_ruleset_t *rs)
{
    swap_in(rs);
}

static int load(bool force)
{
    const char *path = g_conf->adguard_config;
    stamp_t now, again;
    rin_ruleset_t *rs, *old;
    rin_rules_counts_t ct;
    char err[512];
    int tries;

    if (!stamp_of(path, &now)) {
        if (errno != g_last_errno) {
            g_last_errno = errno;
            rin_err("%s: %s; %s", path, strerror(errno),
                    g_rules ? "keeping the rules already loaded" :
                              "refusing every name until it can be read");
        }
        g_seen.valid = false;
        return -1;
    }
    g_last_errno = 0;
    if (!force && stamp_eq(&now, &g_seen))
        return 0;

    /* Let a file being written in place settle first. */
    for (tries = 0; tries < 20; tries++) {
        nap_ms(150);
        if (!stamp_of(path, &again))
            return -1;
        if (stamp_eq(&now, &again))
            break;
        now = again;
    }

    rs = rin_rules_load_file(path, g_conf->proxy, g_conf->n_proxy, err, sizeof err);
    g_seen = now;           /* a broken file is reported once, not every tick */
    if (rs == NULL) {
        rin_err("%s; %s", err, g_rules ? "keeping the rules already loaded" :
                                         "refusing every name until it can be read");
        return -1;
    }

    rin_rules_counts(rs, &ct);
    pthread_rwlock_rdlock(&g_lock);
    old = g_rules;
    if (old != NULL) {
        rin_info("%s changed: %zu rewrites, %zu rules, %zu exceptions%s",
                 path, ct.rewrites, ct.rules, ct.exceptions,
                 ct.skipped ? " (some skipped, see above)" : "");
        rin_rules_log_diff(old, rs);
    } else {
        rin_info("%s: %zu rewrites, %zu rules, %zu exceptions%s",
                 path, ct.rewrites, ct.rules, ct.exceptions,
                 ct.skipped ? " (some skipped, see above)" : "");
    }
    pthread_rwlock_unlock(&g_lock);
    if (ct.rewrites + ct.rules == 0)
        rin_warn("%s has no rewrites RIN can use: every name will be refused", path);
    swap_in(rs);
    return 0;
}

int rin_gate_init(const rin_conf_t *c)
{
    g_conf = c;
    return load(true);
}

static void *watcher(void *arg)
{
    (void)arg;
    for (;;) {
        struct timespec ts;
        bool force;

        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += g_conf->watch_interval_ms / 1000;
        ts.tv_nsec += (long)(g_conf->watch_interval_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_mutex_lock(&g_wlock);
        while (!g_kick) {
            if (pthread_cond_timedwait(&g_wcond, &g_wlock, &ts) == ETIMEDOUT)
                break;
        }
        force = g_kick;
        g_kick = false;
        pthread_mutex_unlock(&g_wlock);
        if (force)
            rin_info("reloading %s", g_conf->adguard_config);
        load(force);
    }
    return NULL;
}

int rin_gate_start(void)
{
    pthread_t t;
    if (pthread_create(&t, NULL, watcher, NULL) != 0)
        return -1;
    pthread_detach(t);
    return 0;
}

void rin_gate_kick(void)
{
    pthread_mutex_lock(&g_wlock);
    g_kick = true;
    pthread_cond_signal(&g_wcond);
    pthread_mutex_unlock(&g_wlock);
}

bool rin_gate_check(const char *name, char *why, size_t whylen)
{
    bool ok;
    pthread_rwlock_rdlock(&g_lock);
    ok = rin_rules_allow(g_rules, name, why, whylen);
    pthread_rwlock_unlock(&g_lock);
    return ok;
}

void rin_gate_counts(rin_rules_counts_t *out, uint64_t *loaded_ms)
{
    pthread_rwlock_rdlock(&g_lock);
    rin_rules_counts(g_rules, out);
    if (loaded_ms)
        *loaded_ms = g_loaded_ms;
    pthread_rwlock_unlock(&g_lock);
}
