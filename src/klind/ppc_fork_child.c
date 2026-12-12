/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

#include "klin_conf.h"
#include <string.h>
#include <klin/klog.h>
#include <klin/context.h>
#include <klin/server.h>
#include <klin/backend.h>
#include <klin/ppc.h>
#include <klin/ppc_cmd.h>
#include <klin/server_ppc_cmd.h>
#include "server_s.h"

/* struct used for ppc command PPC_CMD_NOP */
struct ppc_fork_child_s
{
    int bid; /* backend id */
};

typedef struct ppc_fork_child_s ppc_fork_child_t;

/* client function */
int server_ppc_cmd_fork_child(server_t *s, backend_t *be)
{
    ppc_fork_child_t pfc;

    nop_err_if (s == NULL);
    nop_err_if (s->ppc == NULL);
    nop_err_if (be == NULL);

    memset(&pfc, 0, sizeof(ppc_fork_child_t));

    pfc.bid = be->id;

    /* send the command request */
    nop_err_if(ppc_write(s->ppc, ctx->pipc, PPC_CMD_FORK_CHILD, (char*)&pfc, 
        sizeof(ppc_fork_child_t)) < 0);

    return 0;
err:
    return ~0;
}

/* [parent] */
int server_ppc_cb_fork_child(ppc_t *ppc, int fd, unsigned char cmd, char *data, 
    size_t size, void *vso)
{
    backend_t *be = NULL;
    ppc_fork_child_t pfc;
    server_t *s = vso;

    u_unused_args(ppc, cmd);

    nop_err_if(data == NULL || size != sizeof pfc);
    memcpy(&pfc, data, sizeof pfc);
    nop_err_if(server_get_backend_by_ppc_fd(s, fd, &be) || pfc.bid != be->id);

    u_dbg("[parent] ppc spawn child");

    /* try to fork now, if we can't (resource limit or max_child exceeded) 
       then try later */
    if(server_spawn_child(s, be))
        be->fork_child++; /* increase # of child to spawn when possible */

    return 0;
err:
    return ~0;
}

