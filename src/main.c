/*
 * main.c -- RIN (Resolved If Named): a DNS gatekeeper for NGINX.
 *
 * An NGINX reverse proxy that anyone can reach must not become a way to
 * reach anything.  RIN is the resolver NGINX asks: it answers A and AAAA
 * only for the names AdGuard Home rewrites to the proxy, with the real
 * addresses from the upstream resolvers, and refuses every other name.
 * AdGuardHome.yaml stays the one place the list is kept.
 *
 * Mascot: Shima Rin, who camps alone and only lets in who she means to.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/conf.h"
#include "rin/gate.h"
#include "rin/log.h"
#include "rin/rules.h"
#include "rin/server.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

static rin_conf_t g_conf;

static void usage(FILE *fp)
{
    fprintf(fp,
        "RIN (Resolved If Named) %s -- DNS gatekeeper for NGINX\n"
        "\n"
        "usage: rin [-c FILE] [-v]      run\n"
        "       rin -n [-c FILE]        check rin.conf and AdGuardHome.yaml, then exit\n"
        "       rin -t NAME [-c FILE]   say whether NAME would be answered, and why\n"
        "       rin -l [-c FILE]        list what was read from AdGuardHome.yaml\n"
        "       rin -V                  print the version\n"
        "\n"
        "Without -c, rin.conf is looked for next to the binary, one directory up\n"
        "from a bin/ directory, then in /etc/rin/ and /etc.\n"
        "Signals: HUP re-reads AdGuardHome.yaml, USR1 logs counters.\n",
        RIN_VERSION);
}

static void version(void)
{
    printf("RIN (Resolved If Named) %s%s%s\n", RIN_VERSION,
           RIN_BUILD[0] ? " build " : "", RIN_BUILD);
    printf("DNS gatekeeper for NGINX, fed by AdGuard Home\n");
    printf("Copyright 2026 Pururin Collective. GPL-2.0-only.\n");
}

int main(int argc, char **argv)
{
    const char *conf_path = NULL, *test_name = NULL;
    char found[PATH_MAX];
    bool check = false, list = false, verbose = false;
    int opt;
    sigset_t set;

    rin_log_init();
    while ((opt = getopt(argc, argv, "c:nt:lvVh")) != -1) {
        switch (opt) {
        case 'c': conf_path = optarg; break;
        case 'n': check = true; break;
        case 't': test_name = optarg; break;
        case 'l': list = true; break;
        case 'v': verbose = true; break;
        case 'V': version(); return 0;
        case 'h': usage(stdout); return 0;
        default:  usage(stderr); return 2;
        }
    }
    if (optind < argc) {
        usage(stderr);
        return 2;
    }

    rin_conf_defaults(&g_conf);
    if (conf_path == NULL && rin_conf_find(found, sizeof found, argv[0]) == 0)
        conf_path = found;
    if (conf_path != NULL) {
        if (rin_conf_load(&g_conf, conf_path) != 0)
            return 1;
    } else {
        rin_warn("no rin.conf found; using built-in defaults");
    }
    rin_log_level = verbose ? RIN_LOG_DEBUG : g_conf.log_level;

    if (check || list || test_name != NULL) {
        char err[512];
        rin_ruleset_t *rs = rin_rules_load_file(g_conf.adguard_config, g_conf.proxy,
                                                g_conf.n_proxy, err, sizeof err);
        rin_rules_counts_t ct;
        int rc = 0;

        if (rs == NULL) {
            fprintf(stderr, "rin: %s\n", err);
            return 1;
        }
        rin_rules_counts(rs, &ct);
        if (check) {
            printf("%s: ok\n", conf_path ? conf_path : "(built-in defaults)");
            printf("%s: %zu rewrites, %zu rules, %zu exceptions, %zu skipped\n",
                   g_conf.adguard_config, ct.rewrites, ct.rules, ct.exceptions, ct.skipped);
            if (g_conf.n_upstream == 0) {
                printf("no upstream set: rin will not start\n");
                rc = 1;
            }
        }
        if (list)
            rin_rules_dump(rs, stdout);
        if (test_name != NULL) {
            char name[256], why[1024];
            snprintf(name, sizeof name, "%s", test_name);
            rin_lower(name);
            if (name[0] && name[strlen(name) - 1] == '.')
                name[strlen(name) - 1] = '\0';
            if (rin_rules_allow(rs, name, why, sizeof why)) {
                printf("%s: answered, by %s\n", name, why);
            } else {
                printf("%s: refused, no rewrite sends it to the proxy\n", name);
                rc = 1;
            }
        }
        rin_rules_free(rs);
        return rc;
    }

    if (g_conf.n_upstream == 0) {
        rin_err("no upstream in %s: add at least one \"upstream:\" line",
                conf_path ? conf_path : "rin.conf");
        return 1;
    }
    if (rin_random_init() != 0) {
        rin_err("/dev/urandom: %s", strerror(errno));
        return 1;
    }

    /* Signals go to this thread alone, through sigwait() below; every
     * thread started from here on inherits the mask. */
    sigemptyset(&set);
    sigaddset(&set, SIGHUP);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGUSR1);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    signal(SIGPIPE, SIG_IGN);

    rin_server_set_start(rin_now_ms());
    rin_info("RIN %s starting, config %s", RIN_VERSION,
             conf_path ? conf_path : "(built-in defaults)");
    rin_gate_init(&g_conf);
    if (rin_server_start(&g_conf) != 0)
        return 1;
    if (rin_gate_start() != 0) {
        rin_err("cannot start the AdGuardHome.yaml watcher");
        return 1;
    }
    {
        char a[80];
        int i;
        for (i = 0; i < g_conf.n_listen; i++) {
            rin_addr_str(&g_conf.listen[i], a, sizeof a);
            rin_info("listening on %s%s%s", a, g_conf.listen_udp ? " udp" : "",
                     g_conf.listen_tcp ? " tcp" : "");
        }
        rin_info("%d upstreams, %s; %d proxy addresses; watching %s every %d ms",
                 g_conf.n_upstream,
                 g_conf.upstream_mode == RIN_MODE_ORDERED ? "ordered" : "parallel",
                 g_conf.n_proxy, g_conf.adguard_config, g_conf.watch_interval_ms);
        if (g_conf.n_proxy == 0)
            rin_warn("no proxy-address set: every A, AAAA or CNAME rewrite opens its name");
    }

    for (;;) {
        int sig;
        if (sigwait(&set, &sig) != 0)
            continue;
        if (sig == SIGHUP) {
            rin_gate_kick();
        } else if (sig == SIGUSR1) {
            rin_server_log_stats();
        } else {
            rin_info("signal %d, stopping", sig);
            rin_server_log_stats();
            return 0;
        }
    }
}
