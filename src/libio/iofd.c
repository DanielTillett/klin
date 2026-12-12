/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

#include "klin_conf.h"
#ifdef OS_WIN
#include <winsock2.h>
#include <limits.h>
#else
#include <sys/socket.h>
#if defined(MSG_DONTWAIT) && !defined(__APPLE__)
/* macOS ignores MSG_DONTWAIT on send. */
#ifdef MSG_NOSIGNAL
#define IO_SEND_FLAGS (MSG_DONTWAIT | MSG_NOSIGNAL)
#else
#define IO_SEND_FLAGS MSG_DONTWAIT
#endif
#endif
#endif
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/sendfile.h>
#endif
#include <u/libu.h>
#include <klin/io.h>
#include <klin/ioprv.h>
#include <klin/timer.h>

struct io_fd_s
{
    struct io_s io; /* must be the first item */
    int fd;
    int flags;
#ifdef OS_WIN
    int issock;     /* >0 if fd is a SOCKET */
#else
    int notsock;    /* send or recv returned ENOTSOCK */
#endif
};

typedef struct io_fd_s io_fd_t;

static ssize_t io_fd_read(io_t *io_, char *buf, size_t size);
static ssize_t io_fd_write(io_t *io_, const char *buf, size_t size);
static ssize_t io_fd_seek(io_t *io_, size_t off);
static ssize_t io_fd_tell(io_t *io_);
static int io_fd_close(io_t *io_);
static int io_fd_free(io_t *io_);

static ssize_t io_fd_read(io_t *io_, char *buf, size_t size)
{
    io_fd_t *ifd = (io_fd_t *) io_;
    ssize_t c;

    dbg_return_if (ifd == NULL, ~0);
    dbg_return_if (buf == NULL, ~0);
    
again:
    if(timerm_armed())
    {
#if !defined(OS_WIN) && defined(MSG_DONTWAIT)
        if(!ifd->notsock)
        {
            /* A due alarm may close even a ready socket. */
            (void) timerm_run();
            if(ifd->fd < 0)
                goto closed;
            c = recv(ifd->fd, buf, size, MSG_DONTWAIT);
            if(c >= 0)
                return c;
            if(errno == EINTR)
                goto again;
            if(errno == EAGAIN || errno == EWOULDBLOCK)
            {
                if(timerm_wait(&ifd->fd, TIMERM_WAIT_READ))
                    goto closed;
                goto again;
            }
            if(errno != ENOTSOCK)
                goto err;
            ifd->notsock = 1;
        }
#endif
        if(timerm_wait(&ifd->fd, TIMERM_WAIT_READ))
            goto closed;
    }
    if(ifd->fd < 0)
        goto closed;

#ifdef OS_WIN
    if(ifd->issock)
        c = recv(ifd->fd, buf, (int) U_MIN(size, (size_t) INT_MAX), 0);
    else
#endif
        c = read(ifd->fd, buf, size);
    if(c < 0 && errno == EINTR)
        goto again; 

    dbg_err_sif(c == -1); 

    return c;
closed:
    if(ifd->fd < 0 && (ifd->flags & IO_FD_EOF_ON_CLOSE))
        return 0;
err:
    return -1;
}

static ssize_t io_fd_write(io_t *io_, const char *buf, size_t size)
{
    io_fd_t *ifd = (io_fd_t *) io_;
    int64_t deadline = 0;
    ssize_t c;

    dbg_return_if (ifd == NULL, ~0);
    dbg_return_if (buf == NULL, ~0);

#ifdef IO_SEND_FLAGS
    if(!ifd->notsock && (io_->wr_timeout > 0 || timerm_armed()))
    {
        int have_deadline = 0;

        for(;;)
        {
            /* Run due alarms before sending, even if the socket is ready. */
            if(timerm_armed())
                (void) timerm_run();
            if(ifd->fd < 0)
                return -1;
            c = send(ifd->fd, buf, size, IO_SEND_FLAGS);
            if(c >= 0)
                return c;
            if(errno == ENOTSOCK)
            {
                ifd->notsock = 1;
                break;
            }
            if(errno == EINTR && !have_deadline)
                continue;
            if(errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                goto err;

            /* Start the timeout on the first wait and keep it across retries. */
            if(!have_deadline)
            {
                deadline = timerm_deadline(io_->wr_timeout);
                have_deadline = 1;
            }
            if(timerm_wait_until(&ifd->fd, TIMERM_WAIT_WRITE, deadline))
                goto wait_failed;
        }
    }
#endif

    /* Files, pipes and platforms without per-call nonblocking sends. */
    deadline = timerm_deadline(io_->wr_timeout);

again:
    if((io_->wr_timeout > 0 || timerm_armed()) &&
            timerm_wait_until(&ifd->fd, TIMERM_WAIT_WRITE, deadline))
        goto wait_failed;

#ifdef OS_WIN
    if(ifd->issock)
    {
        u_long mode = 1;
        int timed = io_->wr_timeout > 0 || timerm_armed();
        int saved = 0;

        /* Plain connections use blocking reads; switch only for this send. */
        dbg_err_if(timed && ioctlsocket(ifd->fd, FIONBIO, &mode));
        c = send(ifd->fd, buf, (int) U_MIN(size, (size_t) INT_MAX), 0);
        if(c == SOCKET_ERROR)
            saved = WSAGetLastError();
        mode = 0;
        if(timed && ioctlsocket(ifd->fd, FIONBIO, &mode))
        {
            (void) io_fd_close(io_);
            goto err;
        }
        if(saved == WSAEINTR || (timed && saved == WSAEWOULDBLOCK))
            goto again;
        dbg_err_if(c == SOCKET_ERROR);
        return c;
    }
#else
    /* with a deadline the write itself must not block: the wait above
       says only that some room is free (on macOS as little as 2048 bytes,
       SO_SNDLOWAT), and a blocking write waits for room for all of 'buf'.
       O_NONBLOCK for this write only (macOS ignores MSG_DONTWAIT on send,
       and the reads on this descriptor expect it blocking). The same holds
       while an alarm is armed (a CGI's timeout, say) with no deadline of
       our own: a blocked write would keep the alarm from running */
    if(io_->wr_timeout > 0 || timerm_armed())
    {
        int fl = fcntl(ifd->fd, F_GETFL), saved;

        dbg_err_sif(fl < 0);
        if(!(fl & O_NONBLOCK))
            dbg_err_sif(fcntl(ifd->fd, F_SETFL, fl | O_NONBLOCK) < 0);
        c = write(ifd->fd, buf, size);
        saved = errno;
        if(!(fl & O_NONBLOCK) && fcntl(ifd->fd, F_SETFL, fl) < 0)
        {
            (void) io_fd_close(io_);
            goto err;
        }
        errno = saved;
        if(c < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            goto again;
    } else
#endif
        c = write(ifd->fd, buf, size);
    if(c < 0 && errno == EINTR)
        goto again;

    dbg_err_sif(c == -1); 

    return c;
wait_failed:
    /* a stalled peer: later writes fail at once */
    if(errno == ETIMEDOUT && ifd->fd >= 0)
    {
        u_info("write timed out after %d s, closed", io_->wr_timeout);
        (void) io_fd_close(io_);
    }
err:
    return -1;
}

#ifdef __linux__
/* Send up to *left bytes from fd, updating both its offset and *left.
 * Return 0 on completion or EOF, 1 to copy the rest normally, -1 on error.
 * As in io_fd_write, an alarm may close the descriptor during a wait. */
int io_fd_sendfile(io_t *out, int fd, off_t *left)
{
    io_fd_t *ifd = (io_fd_t *)out;
    int flags, rc = 0;
    int64_t deadline;
    ssize_t n;

    if(io_type(out) != IO_TYPE_FD || io_has_codecs(out))
        return 1;
    if(io_flush(out) || (flags = fcntl(ifd->fd, F_GETFL)) < 0)
        return -1;

    /* Keep the socket nonblocking for the whole transfer, then restore
       its mode for the next request on this connection. */
    if(!(flags & O_NONBLOCK) &&
            fcntl(ifd->fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return -1;
    deadline = timerm_deadline(out->wr_timeout);
    while(*left > 0)
    {
        if(timerm_armed())
            (void) timerm_run();
        if(ifd->fd < 0)
            return -1;
        n = sendfile(ifd->fd, fd, NULL, (size_t) U_MIN(*left, 0x7ffff000));
        if(n > 0)
        {
            *left -= n;
            deadline = timerm_deadline(out->wr_timeout);
            continue;
        }
        if(n == 0)
            break;
        if(errno == EINVAL || errno == ENOSYS)
        {
            rc = 1;
            break;
        }
        if(errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
        {
            if(!timerm_wait_until(&ifd->fd, TIMERM_WAIT_WRITE, deadline))
                continue;
            if(errno == ETIMEDOUT)
                (void) io_fd_close(out);
        }
        rc = -1;
        break;
    }
    if(ifd->fd >= 0 && !(flags & O_NONBLOCK) &&
            fcntl(ifd->fd, F_SETFL, flags) < 0)
    {
        (void) io_fd_close(out);
        return -1;
    }
    return rc;
}
#endif

static ssize_t io_fd_seek(io_t *io_, size_t off)
{
    io_fd_t *ifd = (io_fd_t *) io_;
    dbg_return_if (ifd == NULL, -1);

    return lseek(ifd->fd, off, SEEK_SET);
}

static ssize_t io_fd_tell(io_t *io_)
{
    io_fd_t *ifd = (io_fd_t *) io_;
    dbg_return_if (ifd == NULL, -1);

    return lseek(ifd->fd, 0, SEEK_CUR);
}

/* close the underlaying fd (may be called more then once) */
static int io_fd_close(io_t *io_)
{
    io_fd_t *ifd = (io_fd_t *) io_;
    dbg_return_if (ifd == NULL, ~0);
    
    if(ifd->flags & IO_FD_CLOSE && ifd->fd != -1)
    {
#ifdef OS_WIN
        if(ifd->issock)
        {
            closesocket(ifd->fd);
        } else
            close(ifd->fd);
#else
            close(ifd->fd);
#endif
        ifd->fd = -1;
    }

    return 0;
}

static int io_fd_free(io_t *io_)
{
    io_fd_t *ifd = (io_fd_t *) io_;
    dbg_if(io_fd_close(io_));

    return 0;
}

int io_fd_get_d(io_t *io)
{
    io_fd_t *ifd = (io_fd_t*)io;
    dbg_err_if(io == NULL);
    dbg_err_if(ifd->io.type != IO_TYPE_FD);

    return ifd->fd;
err:
    return -1;
}

int io_fd_create(int fd, int flags, io_t **pio)
{
    io_fd_t *ifd = NULL;
    io_t *io = NULL;

    dbg_err_if (pio == NULL);

    /* create through an io_t pointer: storing one in 'ifd' via a cast
       (io_t**)&ifd breaks strict aliasing (LTO then miscompiled it) */
    dbg_err_if(io_create(io_fd_t, &io));
    ifd = (io_fd_t *) io;

    ifd->io.type = IO_TYPE_FD;

    ifd->fd = fd;
    ifd->flags = flags;
    ifd->io.read = io_fd_read;
    ifd->io.write = io_fd_write;
    ifd->io.seek = io_fd_seek;
    ifd->io.tell = io_fd_tell;
    ifd->io.close = io_fd_close; 
    ifd->io.free = io_fd_free; 
    
#ifdef OS_WIN
    u_long ret;
    if(ioctlsocket(fd, FIONREAD, &ret) == 0)
        ifd->issock++; /* is a socket, use recv/send instead of read/write  */
    _setmode(fd, _O_BINARY); /* we never want Windows CR/LF translation */
#endif

    *pio = (io_t*)ifd;

    return 0;
err:
    if(ifd)
        io_free((io_t*)ifd);
    return ~0;
}
