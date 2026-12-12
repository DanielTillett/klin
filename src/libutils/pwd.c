/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

#include "klin_conf.h"
#include <u/libu.h>
#include <klin/emb.h>
#include <klin/utils.h>

static int __emb_open (const char *fqn, void **pio);
static char *__emb_load (char *str, int size, void *io);
static void __emb_close (void *io);

/**
 *  \brief  Create a pwd instance from a master password db stored at \p fqn
 *
 *  \param  fqn         path name of the master password db (will be searched
 *                      in embfs and then in the file system 
 *  \param  hashed      must be zero (legacy MD5 databases are rejected)
 *  \param  in_memory   boolean to tell if a copy of the password db is also
 *                      kept in memory as an hash map (meaningful only for 
 *                      on-disk password db's)
 *  \param  ppwd        pwd instance as a result argument
 *
 *  \return \c 0 on success, \c ~0 on error
 */ 
int u_pwd_init_agnostic (const char *fqn, int hashed, int in_memory, 
        u_pwd_t **ppwd)
{
    int where;

    dbg_return_if (fqn == NULL, ~0); 
    dbg_return_if (ppwd == NULL, ~0); 

    /* The libu callback has no salt or stored hash input. Refuse the
       obsolete unsalted MD5 mode. HTTP Basic uses auth_password_verify. */
    nop_return_if (hashed, ~0);
    dbg_err_if (u_path_where_art_thou(fqn, &where));

    switch (where)
    {
        case U_PATH_IN_EMBFS:
            return u_pwd_init(fqn, __emb_open, __emb_load, __emb_close,
                    NULL, NULL, 0, in_memory, ppwd);
        case U_PATH_IN_FS:
            return u_pwd_init_file(fqn, NULL, 0, in_memory, ppwd);
        default:
            dbg_err("%s: resource not found !", fqn);
    }

    /* not reached */

err:
    return ~0;
}

static int __emb_open (const char *fqn, void **pio)
{
    io_t *io = NULL;

    dbg_err_if (emb_open(fqn, &io));

    *pio = (void *) io;

    return 0;
err:
    return ~0;
}

static void __emb_close (void *io)
{
    dbg_if (io_free((io_t *) io));
    return;
}

static char *__emb_load (char *str, int size, void *io)
{
    dbg_err_if (io_gets((io_t *) io, str, size) <= 0);

    return str;
err:
    return NULL;
}
