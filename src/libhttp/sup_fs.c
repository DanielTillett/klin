/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

#include "klin_conf.h"
#include <errno.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <fcntl.h>
#include <klin/supplier.h>
#include <klin/io.h>
#include <klin/ioprv.h>
#include <klin/utils.h>
#include <klin/http.h>
#include <klin/vhost.h>
#include "http_s.h"

#ifndef O_NONBLOCK
#define O_NONBLOCK 0
#endif

/* open a file to serve, with the vhost's symlink policy (doc/FILES.md); not
 * blocking on a FIFO, which is then refused as not a regular file */
static int fs_open(http_t *h, request_t *rq, const char *fqn, struct stat *st)
{
    vhost_t *vhost;
    int fd;

    /* fqn must be already normalized */
    if(strstr(fqn, ".."))
        return -1;

    /* serve_files no */
    if((vhost = http_get_vhost(h, rq)) == NULL || !vhost->serve_files)
        return -1;

    if((fd = http_open_file(h, rq, fqn, O_RDONLY | O_NONBLOCK)) < 0)
        return -1;

    if(fstat(fd, st) || !S_ISREG(st->st_mode))
    {
        close(fd);
        return -1;
    }

    return fd;
}

static int fs_is_valid_uri(http_t *h, request_t *rq, const char *uri,
        size_t len, void **handle, time_t *mtime)
{
    struct stat st;
    char fqn[U_FILENAME_MAX];
    int fd;

    dbg_return_if (uri == NULL, 0);
    dbg_return_if (mtime == NULL, 0);
    dbg_return_if (len + 1 > U_FILENAME_MAX, 0);

    memcpy(fqn, uri, len);
    fqn[len] = '\0';

    if((fd = fs_open(h, rq, fqn, &st)) < 0)
        return 0;
    close(fd);

    *mtime = st.st_mtime;
    *handle = NULL;

    return 1;
}

static int fs_copy(io_t *out, int fd, off_t *left)
{
    char buf[32768];
    ssize_t n;

    while(*left > 0)
    {
        n = read(fd, buf, (size_t) U_MIN((off_t) sizeof buf, *left));
        if(n < 0 && errno == EINTR)
            continue;
        if(n == 0)
            break;
        if(n < 0 || io_write(out, buf, (size_t) n) != n)
            return -1;
        *left -= n;
    }
    return 0;
}

static int fs_serve(request_t *rq, response_t *rs)
{
    io_t *out;
    const char *mime_type, *fqn;
    struct stat st;
    off_t left;
    int fd = -1;
    int rc = 1;

    dbg_err_if (rq == NULL);
    dbg_err_if (rs == NULL);

    /* output stream */
    out = response_io(rs);
    dbg_err_if(out == NULL);

    fqn = request_get_resolved_filename(rq);

    /* open the file first so the size sent is the size of what is read (it
       is checked again: it may have changed since fs_is_valid_uri) */
    dbg_err_if(fqn == NULL ||
            (fd = fs_open(request_get_http(rq), rq, fqn, &st)) < 0);
    dbg_err_if(response_set_content_length(rs, st.st_size));

    /* guess the mime type append a Content-Type field to the response*/
    mime_type = u_guess_mime_type(fqn);
    dbg_err_if(response_set_content_type(rs, mime_type));

    /* add a Last-Modified field */
    dbg_err_if(response_set_last_modified(rs, st.st_mtime));

    dbg_err_if(response_print_header_to_io(rs, out));

    /* Never send more than Content-Length, even if the file grows. */
    left = st.st_size;
    if(response_get_method(rs) != HM_HEAD && left > 0)
    {
#ifdef __linux__
        rc = io_fd_sendfile(out, fd, &left);
        dbg_err_if(rc < 0);
#endif
        if(rc)
            dbg_err_if(fs_copy(out, fd, &left));
        /* On premature EOF the client still expects the missing bytes. */
        if(left > 0)
            response_close_connection(rs);
    }

    close(fd);
    return 0;
err:
    if(fd >= 0)
        close(fd);
    return ~0;
}

static int fs_init(void)
{
    return 0;
}

static void fs_term(void)
{
    return;
}

supplier_t sup_fs = {
    "fs supplier",
    fs_init,
    fs_term,
    fs_is_valid_uri,
    fs_serve
};

