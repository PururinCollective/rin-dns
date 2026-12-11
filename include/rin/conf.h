/*
 * conf.h -- rin.conf settings.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_CONF_H
#define RIN_CONF_H

#include "rin/common.h"

#define RIN_MAX_LISTEN   16
#define RIN_MAX_UPSTREAM 32
#define RIN_MAX_PROXY    32
#define RIN_MAX_ALLOW    128

#define RIN_DEFAULT_PORT     10053
#define RIN_DEFAULT_ADGUARD  "/opt/AdGuardHome/AdGuardHome.yaml"
#define RIN_IDENTITY_NAME    "rin.sakurako.oomuro"

enum { RIN_MODE_PARALLEL = 0, RIN_MODE_ORDERED = 1 };

typedef struct {
    rin_addr_t listen[RIN_MAX_LISTEN];
    int        n_listen;
    bool       listen_udp;
    bool       listen_tcp;

    char       adguard_config[1024];
    int        watch_interval_ms;

    rin_addr_t upstream[RIN_MAX_UPSTREAM];
    int        n_upstream;
    int        upstream_mode;
    int        upstream_timeout_ms;
    int        upstream_stagger_ms;

    rin_ip_t   proxy[RIN_MAX_PROXY];
    int        n_proxy;
    bool       loop_guard;

    int        deny_rcode;
    rin_cidr_t allow[RIN_MAX_ALLOW];
    int        n_allow;

    int        udp_workers;
    int        tcp_max_clients;
    int        tcp_idle_ms;

    bool       identity;
    bool       log_queries;
    int        log_level;

    char       path[1024];        /* the file read, "" when none was */
} rin_conf_t;

void rin_conf_defaults(rin_conf_t *c);
/* 0 on success; on failure every problem has been logged. */
int  rin_conf_load(rin_conf_t *c, const char *path);
/* Find rin.conf when -c was not given.  0 and the path in out, or -1. */
int  rin_conf_find(char *out, size_t n, const char *argv0);

#endif
