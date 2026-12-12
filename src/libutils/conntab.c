/*
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

/* The table of connections being served (klin/conntab.h). It is created by
 * the first conntab_class(), in the parent before any worker forks, in
 * memory shared with them (anonymous MAP_SHARED); a process without it
 * (e.g. klin run as a CGI) has no caps. Slots are taken with an atomic
 * compare-and-swap of the owner's pid; counts are a scan of the slots, so
 * two workers racing for the last place may both be refused, never both
 * let in. */

#include "klin_conf.h"
#include <string.h>
#include <unistd.h>
#include <u/libu.h>
#include <klin/conntab.h>

#ifdef OS_UNIX
#include <sys/mman.h>
#endif

/* As in timer.c, pthread_atfork() is in libc on these platforms. */
#if defined(OS_UNIX) && (defined(__GLIBC__) || defined(__APPLE__))
#include <pthread.h>
#define CONNTAB_PID_CACHE
#endif

enum { PEER_MAX = 128 };

typedef struct {
    pid_t pid;              /* owner, 0 if free, -1 while being filled */
    int cls;                /* class of the connection */
    int stream;             /* !0 for a long-lived response */
    char peer[PEER_MAX];    /* client address */
} ct_slot_t;

typedef struct {
    ct_slot_t slot[CONNTAB_SLOTS];
} ct_table_t;

/* Only the slots are shared. A worker cannot change another's limits. */
static int nclass;
static struct { int per_peer, streams; } caps[CONNTAB_CLASSES];
static int mine_cls;
static ct_table_t *ct = NULL;
static ct_slot_t *mine = NULL;  /* this process's slot */

#ifdef CONNTAB_PID_CACHE
static pid_t ct_pid = 0;
#endif

void conntab_after_fork(void)
{
#ifdef CONNTAB_PID_CACHE
    ct_pid = 0;
#endif
    mine = NULL;    /* a child must not release its parent's slot */
}

static pid_t ct_getpid(void)
{
#ifdef CONNTAB_PID_CACHE
    static int registered = 0;

    if(ct_pid == 0)
    {
        if(!registered)
        {
            if(pthread_atfork(NULL, NULL, conntab_after_fork))
                return getpid();
            registered = 1;
        }
        ct_pid = getpid();
    }

    return ct_pid;
#else
    return getpid();
#endif
}

int conntab_class(int per_peer, int streams)
{
    int cls;

    if(ct == NULL)
    {
#ifdef OS_UNIX
        void *p = mmap(NULL, sizeof *ct, PROT_READ | PROT_WRITE,
                MAP_SHARED | MAP_ANONYMOUS, -1, 0);

        dbg_err_if(p == MAP_FAILED);
        ct = p;
#else
        /* one process: nothing to share */
        dbg_err_if((ct = u_zalloc(sizeof *ct)) == NULL);
#endif
        memset(ct, 0, sizeof *ct);
    }

    dbg_err_if(nclass == CONNTAB_CLASSES);
    cls = nclass++;
    caps[cls].per_peer = U_MAX(0, per_peer);
    caps[cls].streams = U_MAX(0, streams);

    return cls;
err:
    return -1;
}

/* A scan that saw the old owner may overlap reuse of this slot. */
static int ct_same_peer(const ct_slot_t *s, const char *peer)
{
    int i;

    for(i = 0; i < PEER_MAX; ++i)
    {
        if(__atomic_load_n(&s->peer[i], __ATOMIC_RELAXED) != peer[i])
            return 0;
        if(!peer[i])
            return 1;
    }
    return 0;
}

/* Count published connections from this peer, or streams of this class. */
static int ct_count(int cls, const char *peer, int streams)
{
    int i, n = 0;
    ct_slot_t *s;

    for(i = 0; i < CONNTAB_SLOTS; ++i)
    {
        s = &ct->slot[i];
        if(__atomic_load_n(&s->pid, __ATOMIC_SEQ_CST) <= 0 ||
                __atomic_load_n(&s->cls, __ATOMIC_RELAXED) != cls)
            continue;
        if(streams ? __atomic_load_n(&s->stream, __ATOMIC_SEQ_CST) :
                ct_same_peer(s, peer))
            ++n;
    }

    return n;
}

int conntab_enter(int cls, const char *peer)
{
    pid_t none, me;
    int i, len;

    conntab_leave();
    if(ct == NULL || cls < 0 || cls >= nclass || peer == NULL)
        return 0;
    len = (int)strnlen(peer, PEER_MAX);
    if(len == PEER_MAX)
        return ~0;

    me = ct_getpid();
    for(i = 0; i < CONNTAB_SLOTS; ++i)
    {
        none = 0;
        if(__atomic_load_n(&ct->slot[i].pid, __ATOMIC_RELAXED) == 0 &&
                __atomic_compare_exchange_n(&ct->slot[i].pid, &none, -1, 0,
                    __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            break;
    }
    if(i == CONNTAB_SLOTS)
        return 0;   /* more workers than slots: no cap for this one */

    mine = &ct->slot[i];
    mine_cls = cls;
    __atomic_store_n(&mine->cls, cls, __ATOMIC_RELAXED);
    __atomic_store_n(&mine->stream, 0, __ATOMIC_RELAXED);
    for(i = 0; i < len; ++i)
        __atomic_store_n(&mine->peer[i], peer[i], __ATOMIC_RELAXED);
    __atomic_store_n(&mine->peer[i], '\0', __ATOMIC_RELAXED);
    /* Publication must precede our scan in the same order for all workers. */
    __atomic_store_n(&mine->pid, me, __ATOMIC_SEQ_CST);

    /* this connection counts too */
    if(caps[cls].per_peer && ct_count(cls, peer, 0) > caps[cls].per_peer)
    {
        conntab_leave();
        return ~0;
    }

    return 0;
}

int conntab_stream(void)
{
    int cls;

    if(mine == NULL)
        return 0;

    cls = mine_cls;  /* never index private caps with shared memory */
    __atomic_store_n(&mine->stream, 1, __ATOMIC_SEQ_CST);
    if(caps[cls].streams && ct_count(cls, NULL, 1) > caps[cls].streams)
    {
        __atomic_store_n(&mine->stream, 0, __ATOMIC_SEQ_CST);
        return ~0;
    }

    return 0;
}

void conntab_leave(void)
{
    if(mine == NULL)
        return;

    /* Do not clear fields under a reader or the next owner. */
    __atomic_store_n(&mine->pid, 0, __ATOMIC_SEQ_CST);
    mine = NULL;
}

void conntab_reap(pid_t pid)
{
    int i;

    if(ct == NULL || pid <= 0)
        return;

    for(i = 0; i < CONNTAB_SLOTS; ++i)
    {
        pid_t owner = pid;
        if(__atomic_load_n(&ct->slot[i].pid, __ATOMIC_RELAXED) != pid)
            continue;
        (void) __atomic_compare_exchange_n(&ct->slot[i].pid, &owner, 0,
                0, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED);
    }
}
