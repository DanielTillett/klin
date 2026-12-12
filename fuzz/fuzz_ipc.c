/*
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

/* Parent-child IPC framing and dispatch (PPC) plus the TLS key-manager
 * request allowlist. The first byte selects between:
 *   0: a stream of PPC frames fed into ppc_read() + ppc_dispatch()
 *   1: a kp_request_t fed into kp_request_allowed() for RSA and EC keys
 */

#include "fuzz.h"
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
#include <klin/backend.h>
#include <klin/http.h>
#include <klin/vhost.h>
#include <klin/klog.h>
#include <klin/ppc.h>
#include <klin/ppc_cmd.h>
#include <klin/server_ppc_cmd.h>
#include "src/klind/server_s.h"
#include "src/libhttp/http_s.h"

#ifdef SSL_OPENSSL
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include "src/libtls/keyproxy.c"
#endif

static void fuzz_ppc(const uint8_t *data, size_t size)
{
    int sv[2], i;
    ppc_t *ppc = NULL;
    klog_t *kl = NULL;
    server_t empty_server, srv;
    backend_t be;
    http_t http;
    vhost_t vh;
    vhost_list_t vlist;
    char buf[PPC_MAX_DATA_SIZE];
    unsigned char cmd;
    ssize_t n;

    signal(SIGPIPE, SIG_IGN);
    if(socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
        abort();
    {
        int big = 4 * FUZZ_MAX;
        (void) setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
        (void) setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    }
    if(size && write(sv[0], data, size) != (ssize_t) size)
        abort();
    close(sv[0]);   /* EOF after input; any ppc_write reply gets EPIPE */

    klog_args_t ka;
    if(ppc_create(&ppc))
        abort();
    memset(&ka, 0, sizeof ka);
    ka.type = KLOG_TYPE_MEM;
    ka.mlimit = 4;
    ka.threshold = KLOG_DEBUG;
    if(klog_open(&ka, &kl))
        abort();

    /* Keep ctx->server->bes empty so server_ppc_cb_fork_child never forks. */
    memset(&empty_server, 0, sizeof empty_server);
    LIST_INIT(&empty_server.bes);
    ctx->server = &empty_server;

    memset(&srv, 0, sizeof srv);
    memset(&be, 0, sizeof be);
    memset(&http, 0, sizeof http);
    memset(&vh, 0, sizeof vh);
    memset(&vlist, 0, sizeof vlist);

    LIST_INIT(&srv.bes);
    LIST_INIT(&vlist);
    vh.klog = kl;
    LIST_INSERT_HEAD(&vlist, &vh, np);
    http.vhosts = &vlist;
    be.id = 1;
    be.proto = "http";
    be.klog = kl;
    be.arg = &http;
    LIST_INSERT_HEAD(&srv.bes, &be, np);
    srv.ppc = ppc;
    srv.klog = kl;
    if(sv[1] < FD_SETSIZE)
        srv.ppc_backend[sv[1]] = &be;

    (void) ppc_register(ppc, PPC_CMD_NOP, server_ppc_cb_nop, &srv);
    (void) ppc_register(ppc, PPC_CMD_LOG_ADD, server_ppc_cb_log_add, &srv);
    (void) ppc_register(ppc, PPC_CMD_LOG_GET, server_ppc_cb_log_get, &srv);
    (void) ppc_register(ppc, PPC_CMD_ACCESS_LOG, server_ppc_cb_access_log, &srv);
    (void) ppc_register(ppc, PPC_CMD_FORK_CHILD, server_ppc_cb_fork_child, &empty_server);

    for(i = 0; i < 64; ++i)
    {
        n = ppc_read(ppc, sv[1], &cmd, buf, sizeof buf);
        if(n < 0)
            break;
        (void) ppc_dispatch(ppc, sv[1], cmd, buf, (size_t) n);
    }

    ctx->server = NULL;
    klog_close(kl);
    ppc_free(ppc);
    close(sv[1]);
}

#ifdef SSL_OPENSSL
static void fuzz_keyproxy(const uint8_t *data, size_t size)
{
    static EVP_PKEY *rsa_key = NULL;
    static EVP_PKEY *ec_key = NULL;
    kp_request_t req;
    size_t copy = size < sizeof req ? size : sizeof req;

    if(rsa_key == NULL)
    {
        rsa_key = EVP_RSA_gen(2048);
        ec_key = EVP_EC_gen("P-256");
        if(rsa_key == NULL || ec_key == NULL)
            abort();
    }

    memset(&req, 0, sizeof req);
    if(copy)
        memcpy(&req, data, copy);
    /* Mirror kp_sign()'s NUL termination of string fields before validation. */
    req.md[sizeof req.md - 1] = '\0';
    req.pad[sizeof req.pad - 1] = '\0';
    req.saltlen[sizeof req.saltlen - 1] = '\0';
    req.mgf1[sizeof req.mgf1 - 1] = '\0';

    (void) kp_request_allowed(rsa_key, &req, TLS1_2_VERSION);
    (void) kp_request_allowed(rsa_key, &req, TLS1_3_VERSION);
    (void) kp_request_allowed(ec_key, &req, TLS1_2_VERSION);
    (void) kp_request_allowed(ec_key, &req, TLS1_3_VERSION);
}
#endif

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size < 1 || size > FUZZ_MAX)
        return 0;

    if((data[0] & 1) == 0)
        fuzz_ppc(data + 1, size - 1);
#ifdef SSL_OPENSSL
    else
        fuzz_keyproxy(data + 1, size - 1);
#endif
    return 0;
}
