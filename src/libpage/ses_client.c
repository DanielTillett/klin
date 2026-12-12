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
#include <klin/emb.h>
#include <klin/ses_prv.h>
#include <klin/codecs.h>
#include <klin/crypto.h>

#define KL1_CLISES_DATA     "KL1_CLISES_DATA"
#define KL1_CLISES_MTIME    "KL1_CLISES_MTIME"
/* Only AES-256-GCM is accepted. The nonce, ciphertext and tag are
   hex encoded together, with the session id and mtime as AAD. */
static const char *const old_cookies[] = { "KL1_CLISES_HMAC", "KL1_CLISES_IV" };

enum { AEAD_EXTRA = KC_AEAD_NONCE + KC_AEAD_TAG, MTIME_SIZE = 32 };

/* Prepare every field before publishing any of them to the response. */
static int session_client_cookies(session_t *ss, const char *data,
        const char *mtime)
{
    header_t staged = { 0 }, *out = response_get_header(ss->rs);
    field_t *f;
    size_t i;

    TAILQ_INIT(&staged.fields);
    dbg_err_if(session_prv_add_cookie(ss, &staged, KL1_CLISES_DATA, data));
    dbg_err_if(session_prv_add_cookie(ss, &staged, KL1_CLISES_MTIME, mtime));

    /* the old format's cookies go */
    for(i = 0; i < sizeof old_cookies / sizeof *old_cookies; ++i)
        if(request_get_cookie(ss->rq, old_cookies[i]))
            dbg_err_if(session_prv_add_cookie(ss, &staged, old_cookies[i], NULL));
    if(!data || ss->id_pending)
        dbg_err_if(session_prv_add_cookie(ss, &staged, ss->so->name,
                    data ? ss->id : NULL));

    /* Moving the prepared fields needs no allocation. */
    while((f = TAILQ_FIRST(&staged.fields)) != NULL)
    {
        header_del_field(&staged, f);
        header_add_field(out, f);
    }
    ss->id_pending = 0;
    return 0;
err:
    header_clear(&staged);
    return ~0;
}

/* what the tag covers besides the data */
static int session_client_aad(session_t *ss, const char *mtime, char *aad,
        size_t size)
{
    return u_snprintf(aad, size, "klin-session-2|%s|%s", ss->id, mtime);
}

static int session_client_save(session_t *ss)
{
    unsigned char sealed[COOKIE_MAX_SIZE / 2];
    char hex[COOKIE_MAX_SIZE], mtime[MTIME_SIZE], aad[128];
    char *buf = NULL;
    size_t sz = 0;
    int rc = ~0;
    time_t now;

    dbg_err_if (ss == NULL);

    /* the session data, compressed if asked: this driver encrypts it */
    ss->raw = 1;
    dbg_err_if(session_prv_save_to_buf(ss, &buf, &sz));
    warn_err_ifm(sz >= sizeof sealed - AEAD_EXTRA,
                "session data too big for client-side sessions");

    dbg_err_sif ((now = time(NULL)) == (time_t) -1);
    dbg_err_if (u_snprintf(mtime, sizeof mtime, "%lld", (long long) now));
    dbg_err_if (session_client_aad(ss, mtime, aad, sizeof aad));

    /* a fresh nonce for every save */
    dbg_err_if(kc_random(sealed, KC_AEAD_NONCE));
    dbg_err_if(kc_aead_seal(ss->so->aead_key, sealed, aad, strlen(aad), buf, sz,
                sealed + KC_AEAD_NONCE, sealed + KC_AEAD_NONCE + sz));
    dbg_err_if(u_hexncpy_s(hex, sizeof hex, (const char *) sealed,
                sz + AEAD_EXTRA, HEXCPY_ENCODE) <= 0);

    /* The formatter checks the complete cookie, including attributes. */
    dbg_err_if(session_client_cookies(ss, hex, mtime));
    ss->mtime = now;
    rc = 0;
err:
    kc_cleanse(sealed, sizeof sealed);
    kc_cleanse(aad, sizeof aad);
    kc_cleanse(hex, sizeof hex);
    kc_cleanse(buf, sz);
    U_FREE(buf);
    return rc;
}

/* the current format: nothing is read unless the tag matches */
static int session_client_load_aead(session_t *ss, const char *data,
        const char *mtime)
{
    unsigned char sealed[COOKIE_MAX_SIZE + AEAD_EXTRA + 1];
    char plain[COOKIE_MAX_SIZE + 1], aad[128];
    ssize_t c;
    size_t n;
    time_t when;
    int rc = ~0;

    nop_err_if(session_prv_parse_time(mtime, &when));
    nop_err_if(strlen(data) > 2 * (COOKIE_MAX_SIZE + AEAD_EXTRA));
    nop_err_if((c = u_hexncpy_s((char *) sealed, sizeof sealed, data,
                    strlen(data), HEXCPY_DECODE)) <= AEAD_EXTRA);
    n = (size_t) c - AEAD_EXTRA;
    nop_err_if(n > COOKIE_MAX_SIZE);

    dbg_err_if(session_client_aad(ss, mtime, aad, sizeof aad));
    nop_err_if(kc_aead_open(ss->so->aead_key, sealed, aad, strlen(aad),
                sealed + KC_AEAD_NONCE, n, sealed + KC_AEAD_NONCE + n,
                (unsigned char *) plain));

    ss->mtime = when;
    ss->raw = 1;
    rc = session_prv_load_from_buf(ss, plain, n);
err:
    kc_cleanse(plain, sizeof plain);
    kc_cleanse(sealed, sizeof sealed);
    kc_cleanse(aad, sizeof aad);
    return rc;
}

static int session_client_load(session_t *ss)
{
    const char *data, *mtime;

    dbg_err_if (ss == NULL);

    data = request_get_cookie(ss->rq, KL1_CLISES_DATA);
    mtime = request_get_cookie(ss->rq, KL1_CLISES_MTIME);
    nop_err_if(data == NULL || mtime == NULL);

    return session_client_load_aead(ss, data, mtime);
err:
    return ~0;
}

static int session_client_term(session_t *ss)
{
    u_unused_args(ss);
    return 0;
}

static int session_client_remove(session_t *ss)
{
    dbg_return_if (ss == NULL, ~0);

    return session_client_cookies(ss, NULL, NULL);
}

int session_client_create(session_opt_t *so, request_t *rq, response_t *rs, 
        session_t **pss)
{
    session_t *ss = NULL;

    dbg_err_if (rq == NULL);
    dbg_err_if (rs == NULL);
    dbg_err_if (pss == NULL);
    dbg_err_if (so == NULL);

    ss = u_zalloc(sizeof(session_t));
    dbg_err_if(ss == NULL);

    ss->load = session_client_load;
    ss->save = session_client_save;
    ss->remove = session_client_remove;
    ss->term = session_client_term;
    ss->mtime = time(0);
    ss->so = so;

    dbg_err_if(session_prv_init(ss, rq, rs));

    *pss = ss;

    return 0;
err:
    if(ss)
        session_free(ss);
    return ~0;
}

/* this function will be called once by the server during startup */
int session_client_module_init(u_config_t *config, session_opt_t *so)
{
    u_unused_args(config);
    dbg_return_if (so == NULL, ~0);
    so->encrypt = 1;
    return 0;
}
