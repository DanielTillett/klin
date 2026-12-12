/*
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

/* WebSocket framing and upgrade handshake:
 *   - raw inputs (including existing seeds) feed ws_recv() directly
 *   - HTTP-like inputs (starting with an uppercase ASCII letter and containing
 *     a newline) also exercise request_parse_header(), ws_same_origin(),
 *     ws_choose_protocol(), ws_accept(), and trailing ws_recv() frames.
 */

#define FUZZ_REQUEST_NO_MAIN
#include "fuzz_request.c"
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
#include <klin/response.h>
#include "src/libpage/ws.c"

static void fuzz_ws_frames(const uint8_t *data, size_t size)
{
    int sv[2], type, rc, i;
    const char *msg;
    size_t len;
    ws_t ws;
    io_t *io = NULL;

    if(socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
        abort();
    /* a socket pair holds more than FUZZ_MAX bytes: this never blocks */
    {
        int big = 4 * FUZZ_MAX;
        (void) setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
        (void) setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    }
    if(size && write(sv[0], data, size) != (ssize_t) size)
        abort();
    close(sv[0]);   /* end of input; replies get EPIPE */

    if(io_fd_create(sv[1], IO_FD_CLOSE, &io))
        abort();
    memset(&ws, 0, sizeof ws);
    ws.io = io;
    ws.max = 16384;

    for(i = 0; i < 1000; ++i)
    {
        rc = ws_recv(&ws, &type, &msg, &len);
        if(rc == WS_CLOSED || rc < 0)
            break;
        if(rc == 0 && type == WS_TEXT && msg[len] != '\0')
            abort();    /* a text message is NUL-terminated */
    }

    U_FREE(ws.msg);
    io_free(io);
}

static void fuzz_ws_handshake(const uint8_t *data, size_t size)
{
    int sv[2], type, rc, i;
    const char *msg;
    size_t len;
    char proto[64];
    io_t *io = NULL;
    request_t *rq = NULL;
    response_t *rs = NULL;
    ws_t *ws = NULL;

    if(socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
        abort();
    {
        int big = 4 * FUZZ_MAX;
        (void) setsockopt(sv[0], SOL_SOCKET, SO_SNDBUF, &big, sizeof big);
        (void) setsockopt(sv[1], SOL_SOCKET, SO_RCVBUF, &big, sizeof big);
    }
    if(size && write(sv[0], data, size) != (ssize_t) size)
        abort();
    /* Half-close write end so sv[1] sees EOF after input while still
       accepting the 101 Switching Protocols reply without EPIPE. */
    (void) shutdown(sv[0], SHUT_WR);

    if(io_fd_create(sv[1], IO_FD_CLOSE, &io))
        abort();
    rq = fuzz_request(io);
    if(response_create(NULL, &rs))
        abort();

    if(request_parse_header(rq, NULL, NULL) == 0)
    {
        (void) ws_same_origin(rq);
        (void) ws_choose_protocol(rq, "chat, superchat", proto, sizeof proto);
        if(ws_accept(rq, rs, "chat, superchat", 0, &ws) != 0)
            (void) ws_accept(rq, rs, NULL, WS_ANY_ORIGIN, &ws);
        if(ws != NULL)
        {
            close(sv[0]);
            sv[0] = -1;
            ws->max = 16384;
            for(i = 0; i < 1000; ++i)
            {
                rc = ws_recv(ws, &type, &msg, &len);
                if(rc == WS_CLOSED || rc < 0)
                    break;
                if(rc == 0 && type == WS_TEXT && msg[len] != '\0')
                    abort();
            }
            ws_free(ws);
        }
    }

    if(sv[0] >= 0)
        close(sv[0]);
    (void) response_free(rs);
    (void) request_free(rq);    /* frees io */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if(size > FUZZ_MAX)
        return 0;
    signal(SIGPIPE, SIG_IGN);

    fuzz_ws_frames(data, size);
    if(size >= 4 && data[0] >= 'A' && data[0] <= 'Z' && memchr(data, '\n', size))
        fuzz_ws_handshake(data, size);
    return 0;
}
