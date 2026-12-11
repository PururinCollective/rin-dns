/*
 * upstream.c -- send a query to the upstream resolvers, keep the first good
 * answer.
 *
 * Two modes, one loop.  Each upstream has a time to be asked: all at once in
 * "parallel", one after another every upstream-stagger ms in "ordered".  In
 * ordered mode a failure (SERVFAIL, REFUSED, an error sending) asks the next
 * one straight away instead of waiting out its turn.  Either way an answer
 * from any upstream already asked is accepted until upstream-timeout.
 *
 * Every query gets fresh sockets, so a fresh random source port, and a
 * random ID; an answer must come from the address and port it was sent to
 * and carry the question asked, or it is ignored.
 *
 * Loop guard: an upstream that hands back one of the proxy addresses is
 * answering like AdGuard does -- maybe it IS AdGuard -- and NGINX would
 * then proxy to itself.  That answer is thrown away and logged.
 *
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "rin/upstream.h"
#include "rin/log.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <unistd.h>

enum { ST_WAIT = 0, ST_SENT, ST_DONE };

static int nonblock(int fd)
{
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0)
        return -1;
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    return 0;
}

static int udp_socket(int family)
{
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    if (nonblock(fd) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Move n bytes through a non-blocking socket before the deadline. */
static int io_all(int fd, uint8_t *buf, size_t n, bool wr, uint64_t deadline)
{
    size_t done = 0;
    while (done < n) {
        ssize_t r;
        struct pollfd pf;
        uint64_t now = rin_now_ms();
        if (now >= deadline)
            return -1;
        pf.fd = fd;
        pf.events = wr ? POLLOUT : POLLIN;
        pf.revents = 0;
        if (poll(&pf, 1, (int)(deadline - now)) <= 0)
            continue;
        r = wr ? write(fd, buf + done, n - done) : read(fd, buf + done, n - done);
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
            continue;
        if (r <= 0)
            return -1;
        done += (size_t)r;
    }
    return 0;
}

static size_t tcp_exchange(const rin_addr_t *a, const uint8_t *msg, size_t len,
                           uint8_t *resp, size_t cap, uint64_t deadline)
{
    uint8_t out[2 + 512], lb[2];
    size_t rl;
    int fd = socket(a->ss.ss_family, SOCK_STREAM, 0);

    if (fd < 0 || len > 512)
        goto fail;
    if (nonblock(fd) != 0)
        goto fail;
    if (connect(fd, (const struct sockaddr *)&a->ss, a->len) != 0) {
        struct pollfd pf;
        int err = 0;
        socklen_t el = sizeof err;
        uint64_t now = rin_now_ms();
        if (errno != EINPROGRESS || now >= deadline)
            goto fail;
        pf.fd = fd;
        pf.events = POLLOUT;
        pf.revents = 0;
        if (poll(&pf, 1, (int)(deadline - now)) <= 0)
            goto fail;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0)
            goto fail;
    }
    out[0] = (uint8_t)(len >> 8);
    out[1] = (uint8_t)len;
    memcpy(out + 2, msg, len);
    if (io_all(fd, out, len + 2, true, deadline) != 0)
        goto fail;
    if (io_all(fd, lb, 2, false, deadline) != 0)
        goto fail;
    rl = ((size_t)lb[0] << 8) | lb[1];
    if (rl < RIN_DNS_HDR || rl > cap)
        goto fail;
    if (io_all(fd, resp, rl, false, deadline) != 0)
        goto fail;
    close(fd);
    return rl;

fail:
    if (fd >= 0)
        close(fd);
    return 0;
}

/* Warn about a looping upstream at most once a minute each. */
static pthread_mutex_t g_warn_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t        g_loop_warned[RIN_MAX_UPSTREAM];

static void warn_loop(const rin_conf_t *c, int i, const rin_query_t *q)
{
    uint64_t now = rin_now_ms();
    bool say = false;

    pthread_mutex_lock(&g_warn_lock);
    if (g_loop_warned[i] == 0 || now - g_loop_warned[i] > 60000) {
        g_loop_warned[i] = now;
        say = true;
    }
    pthread_mutex_unlock(&g_warn_lock);
    if (say) {
        char a[80];
        rin_addr_str(&c->upstream[i], a, sizeof a);
        rin_warn("upstream %s answered %s with a proxy address: answer dropped "
                 "(is it AdGuard Home? NGINX would proxy to itself)", a, q->name);
    }
}

static void ask_next_now(const rin_conf_t *c, uint8_t *state, uint64_t *due, uint64_t el)
{
    int i;
    if (c->upstream_mode != RIN_MODE_ORDERED)
        return;
    for (i = 0; i < c->n_upstream; i++) {
        if (state[i] == ST_WAIT) {
            if (due[i] > el)
                due[i] = el;
            return;
        }
    }
}

size_t rin_upstream_resolve(const rin_conf_t *c, const uint8_t *m, const rin_query_t *q,
                            uint8_t *resp, size_t cap, rin_resp_t *ri, rin_up_info_t *info)
{
    uint8_t qbuf[RIN_DNS_HDR + 256 + 4 + 11];
    uint8_t state[RIN_MAX_UPSTREAM];
    uint64_t due[RIN_MAX_UPSTREAM];
    uint16_t id = rin_random16();
    size_t qlen;
    int fd4 = -1, fd6 = -1, i;
    uint64_t t0 = rin_now_ms(), deadline = t0 + (uint64_t)c->upstream_timeout_ms;
    size_t result = 0;

    info->index = -1;
    info->tcp = false;
    info->ms = 0;
    qlen = rin_dns_make_upstream(m, q, id, qbuf, sizeof qbuf);
    if (qlen == 0 || c->n_upstream == 0)
        return 0;

    for (i = 0; i < c->n_upstream; i++) {
        state[i] = ST_WAIT;
        due[i] = c->upstream_mode == RIN_MODE_ORDERED ?
                 (uint64_t)i * (uint64_t)c->upstream_stagger_ms : 0;
    }

    for (;;) {
        uint64_t now = rin_now_ms(), el = now - t0, next = deadline;
        bool active = false, waiting = false;
        struct pollfd pf[2];
        int np = 0, k;

        /* Ask whoever is due. */
        for (i = 0; i < c->n_upstream; i++) {
            const rin_addr_t *a = &c->upstream[i];
            int *fdp;
            if (state[i] != ST_WAIT || due[i] > el)
                continue;
            fdp = a->ss.ss_family == AF_INET ? &fd4 : &fd6;
            if (*fdp < 0)
                *fdp = udp_socket(a->ss.ss_family);
            if (*fdp >= 0 &&
                sendto(*fdp, qbuf, qlen, 0, (const struct sockaddr *)&a->ss, a->len) == (ssize_t)qlen) {
                state[i] = ST_SENT;
            } else {
                char as[80];
                rin_addr_str(a, as, sizeof as);
                rin_debug("upstream %s: send failed: %s", as, strerror(errno));
                state[i] = ST_DONE;
                ask_next_now(c, state, due, el);
                i = -1;     /* the next one may be due now: look again */
            }
        }
        for (i = 0; i < c->n_upstream; i++) {
            if (state[i] == ST_SENT)
                active = true;
            if (state[i] == ST_WAIT) {
                waiting = true;
                if (t0 + due[i] < next)
                    next = t0 + due[i];
            }
        }
        if ((!active && !waiting) || now >= deadline)
            break;

        if (fd4 >= 0) {
            pf[np].fd = fd4;
            pf[np].events = POLLIN;
            pf[np].revents = 0;
            np++;
        }
        if (fd6 >= 0) {
            pf[np].fd = fd6;
            pf[np].events = POLLIN;
            pf[np].revents = 0;
            np++;
        }
        if (poll(pf, (nfds_t)np, next > now ? (int)(next - now) : 0) <= 0)
            continue;

        for (k = 0; k < np; k++) {
            if (!(pf[k].revents & POLLIN))
                continue;
            for (;;) {
                struct sockaddr_storage from;
                socklen_t fl = sizeof from;
                ssize_t n = recvfrom(pf[k].fd, resp, cap, 0, (struct sockaddr *)&from, &fl);
                int who = -1, rc;

                if (n < 0)
                    break;
                for (i = 0; i < c->n_upstream; i++) {
                    if (state[i] == ST_SENT &&
                        rin_sockaddr_same((const struct sockaddr *)&from,
                                          (const struct sockaddr *)&c->upstream[i].ss)) {
                        who = i;
                        break;
                    }
                }
                if (who < 0)
                    continue;           /* not from anyone we asked */
                rc = rin_dns_inspect(resp, (size_t)n, id, qbuf, q, c->proxy, c->n_proxy, ri);
                if (rc == -1)
                    continue;           /* not an answer to this query */
                if (rc == 0 && ri->tc) {
                    size_t tl = tcp_exchange(&c->upstream[who], qbuf, qlen, resp, cap, deadline);
                    rc = tl ? rin_dns_inspect(resp, tl, id, qbuf, q, c->proxy, c->n_proxy, ri) : -2;
                    if (rc == 0 && ri->tc)
                        rc = -2;
                    n = (ssize_t)tl;
                    info->tcp = true;
                }
                if (rc == 0 && ri->loop && c->loop_guard) {
                    warn_loop(c, who, q);
                    rc = -2;
                }
                if (rc == 0 && (ri->rcode == RIN_RCODE_NOERROR || ri->rcode == RIN_RCODE_NXDOMAIN)) {
                    info->index = who;
                    info->ms = (uint32_t)(rin_now_ms() - t0);
                    result = (size_t)n;
                    goto out;
                }
                info->tcp = false;
                state[who] = ST_DONE;
                ask_next_now(c, state, due, rin_now_ms() - t0);
            }
        }
    }

out:
    if (fd4 >= 0)
        close(fd4);
    if (fd6 >= 0)
        close(fd6);
    return result;
}
