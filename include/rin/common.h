/*
 * common.h -- types and helpers every part of RIN uses.
 *
 * RIN (Resolved If Named) -- a DNS gatekeeper for NGINX.
 * Copyright 2026 Pururin Collective
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RIN_COMMON_H
#define RIN_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>

#ifndef RIN_VERSION
#define RIN_VERSION "0.0.0-dev"
#endif
#ifndef RIN_BUILD
#define RIN_BUILD ""
#endif

#define RIN_ARRAY_LEN(a) (sizeof (a) / sizeof (a)[0])

#if defined(__GNUC__) || defined(__clang__)
#define RIN_PRINTF(f, a) __attribute__((format(printf, f, a)))
#else
#define RIN_PRINTF(f, a)
#endif

/* An address with a port: a listener or an upstream. */
typedef struct {
    struct sockaddr_storage ss;
    socklen_t               len;
} rin_addr_t;

/* An address with no port: what proxy-address and allow compare against. */
typedef struct {
    int     family;            /* AF_INET or AF_INET6, 0 when unset */
    uint8_t b[16];
} rin_ip_t;

typedef struct {
    rin_ip_t ip;
    int      prefix;
} rin_cidr_t;

/* "1.2.3.4", "1.2.3.4@53", "1.2.3.4:53", "2001:db8::1", "[2001:db8::1]:53"
 * and "[2001:db8::1]@53" all parse; a missing port is defport. */
int  rin_addr_parse(rin_addr_t *a, const char *s, uint16_t defport);
void rin_addr_str(const rin_addr_t *a, char *buf, size_t n);
void rin_sockaddr_str(const struct sockaddr *sa, char *buf, size_t n);
/* Same address and same port. */
bool rin_sockaddr_same(const struct sockaddr *a, const struct sockaddr *b);

int  rin_ip_parse(rin_ip_t *ip, const char *s);
void rin_ip_from_sockaddr(rin_ip_t *ip, const struct sockaddr *sa);
bool rin_ip_eq(const rin_ip_t *a, const rin_ip_t *b);
void rin_ip_str(const rin_ip_t *ip, char *buf, size_t n);
int  rin_cidr_parse(rin_cidr_t *c, const char *s);
bool rin_cidr_match(const rin_cidr_t *c, const rin_ip_t *ip);

uint64_t rin_now_ms(void);
int      rin_random_init(void);
uint16_t rin_random16(void);

void  rin_lower(char *s);
char *rin_trim(char *s);
void *rin_xmalloc(size_t n);
void *rin_xrealloc(void *p, size_t n);
char *rin_xstrdup(const char *s);

#endif
