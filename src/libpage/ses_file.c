/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

#include "klin_conf.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <u/libu.h>
#include <klin/session.h>
#include <klin/request.h>
#include <klin/response.h>
#include <klin/vars.h>
#include <klin/utils.h>
#include <klin/ses_prv.h>

#ifndef OS_WIN
/* Re-evaluate after any startup privilege drop. Never follow a link or
   try to repair permissions on a pre-existing directory. */
int session_private_dir(session_opt_t *so, const char *base)
{
    struct stat st;
    uid_t uid = geteuid();

    dbg_err_if(!so || !base || *base != '/');
    dbg_err_if(u_snprintf(so->path, sizeof so->path, "%s/klin-sess-%lu",
                base, (unsigned long) uid));
    if(lstat(so->path, &st))
    {
        dbg_err_if(errno != ENOENT);
        dbg_err_if(mkdir(so->path, 0700) && errno != EEXIST);
        dbg_err_if(lstat(so->path, &st));
    }
    dbg_err_if(!S_ISDIR(st.st_mode) || st.st_uid != uid ||
            (st.st_mode & 0777) != 0700);
    return 0;
err:
    return ~0;
}

int session_private_path(session_opt_t *so)
{
    return session_private_dir(so, "/tmp");
}
#endif

static int session_file_flags(void)
{
    int flags = 0;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef OS_WIN
    flags |= _O_BINARY | _O_NOINHERIT;
#endif
    return flags;
}

static int session_file_save(session_t *ss)
{
    io_t *io = NULL;
    unsigned char random[16];
    char tmp[U_FILENAME_MAX], hex[2 * sizeof random + 1];
    int fd = -1, created = 0, rc;

    dbg_return_if (!ss || !*ss->filename, ~0);
    if(!vars_count(ss->vars))
        return ss->remove(ss);

    dbg_err_if(u_random_bytes(random, sizeof random));
    u_tohex(hex, (const char *) random, sizeof random);
    dbg_err_if(u_path_snprintf(tmp, sizeof tmp, U_PATH_SEPARATOR,
                "%s/.klin-%s.tmp", ss->so->path, hex));
    dbg_err_if((fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY |
                    session_file_flags(), 0600)) < 0);
    created = 1;
    dbg_err_if(io_fd_create(fd, IO_FD_NO_FLAGS, &io));
    dbg_err_if(session_prv_save_to_io(ss, io));
    io_free(io);
    io = NULL;
    rc = close(fd);
    fd = -1;
    dbg_err_if(rc);
#ifdef OS_WIN
    dbg_err_if(!MoveFileExA(tmp, ss->filename, MOVEFILE_REPLACE_EXISTING));
#else
    dbg_err_if(rename(tmp, ss->filename));
#endif
    return 0;
err:
    if(io)
        io_free(io);
    if(fd >= 0)
        close(fd);
    if(created)
        (void) unlink(tmp);
    return ~0;
}

static int session_file_load(session_t *ss)
{
    io_t *io = NULL;
    struct stat st;
    int fd = -1, flags = O_RDONLY | session_file_flags();

    dbg_return_if (!ss || !*ss->filename, ~0);
#ifdef O_NONBLOCK
    flags |= O_NONBLOCK;
#endif
    nop_err_if((fd = open(ss->filename, flags)) < 0);
    dbg_err_if(fstat(fd, &st) || !S_ISREG(st.st_mode));
#ifndef OS_WIN
    nop_err_if(st.st_uid != geteuid());
#endif
    ss->mtime = st.st_mtime;
    dbg_err_if(io_fd_create(fd, IO_FD_CLOSE, &io));
    fd = -1;
    dbg_err_if(session_prv_load_from_io(ss, io));
    io_free(io);
    return 0;
err:
    if(io)
        io_free(io);
    if(fd >= 0)
        close(fd);
    return ~0;
}

static int session_file_term(session_t *ss)
{
    u_unused_args(ss);
    return 0;
}

static int session_file_remove(session_t *ss)
{
    dbg_return_if (ss == NULL, ~0);

    dbg_if(u_remove(ss->filename));

    return 0;
}

int session_file_create(session_opt_t *so, request_t *rq, response_t *rs, 
        session_t **pss)
{
    session_t *ss = NULL;

    dbg_err_if (so == NULL);
    dbg_err_if (rq == NULL);
    dbg_err_if (rs == NULL);
    dbg_err_if (pss == NULL);

    ss = u_zalloc(sizeof(session_t));
    dbg_err_if(ss == NULL);

    ss->filename[0] = '\0';
    ss->load = session_file_load;
    ss->save = session_file_save;
    ss->remove = session_file_remove;
    ss->term = session_file_term;
    ss->so = so;

    dbg_err_if(session_prv_init(ss, rq, rs));

    dbg_err_if((ss->mtime = time(NULL)) == (time_t) -1);

    *pss = ss;

    return 0;
err:
    if(ss)
        session_free(ss);
    return ~0;
}

int session_file_module_init(u_config_t *config, session_opt_t *so)
{
    const char *v;

    dbg_return_if (so == NULL, ~0);
    if(config && (v = u_config_get_subkey_value(config, "file.path")) != NULL)
        return *v ? u_strlcpy(so->path, v, sizeof so->path) : ~0;
#ifdef OS_WIN
    {
        DWORD n = GetTempPathA(sizeof so->path, so->path);
        return n && n < sizeof so->path ? 0 : ~0;
    }
#else
    so->private_path = 1;
    return session_private_path(so);
#endif
}
