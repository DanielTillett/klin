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
#include <limits.h>
#include <stdlib.h>
#include <time.h>
#include <ctype.h>
#include <klin/crypto.h>
#include <u/libu.h>
#include <klin/session.h>
#include <klin/request.h>
#include <klin/response.h>
#include <klin/vars.h>
#include <klin/utils.h>
#include <klin/ses_prv.h>
#include <klin/codecs.h>

enum {
    DEFAULT_SESSION_EXPIRATION = 60*20,     /* idle: 20 minutes          */
    DEFAULT_SESSION_LIFETIME = 60*60*8,     /* absolute: 8 hours         */
    CSRF_TOKEN_BYTES = 32,
    SESSION_LINE_MAX = 64 * 1024,
    SESSION_VARS_MAX = 1024,
    SESSION_AEAD_EXTRA = KC_AEAD_NONCE + KC_AEAD_TAG,
    SESSION_SEALED_KEY = CIPHER_KEY_LEN + SESSION_AEAD_EXTRA,
    /* Include room for deflate overhead on incompressible input. */
    SESSION_WIRE_MAX = SESSION_VARS_MAX * SESSION_LINE_MAX * 9 / 8 + 256
};

enum {
    SESSION_COMMIT_SENT = 1,
    SESSION_COMMIT_FAILED,
    SESSION_COMMIT_REMOVE_FAILED
};

/* variables the session keeps for itself (doc/SESSIONS.md) */
static const char CREATED_VAR[] = "KLIN_SESSION_CREATED";
static const char CSRF_VAR[] = "KLIN_CSRF_TOKEN";
static const char SID_NAME[] = "klin_sid";
/* the cookie's name before KLone was renamed Klin: still read for one
   release, so an upgrade does not log every user out */
static const char SID_NAME_OLD[] = "klone_sid";

static int session_is_good_id(const char *id);
static int session_write_vars(session_t *ss, io_t *out);
static int session_set_internal(session_t *ss, const char *name,
        const char *value);
static int session_del_internal(session_t *ss, const char *name);

static int session_key_name(const char *name)
{
    return !strcasecmp(name, SESSION_KEY_VAR) ||
        !strcasecmp(name, SESSION_KEY_VAR_OLD) ||
        !strcasecmp(name, "KL1_CIPHER_KEY");
}

static int session_reserved(const char *name)
{
    return session_key_name(name) || !strcasecmp(name, CREATED_VAR) ||
        !strcasecmp(name, CSRF_VAR);
}

static void session_free_var(var_t *v)
{
    kc_cleanse(KLIN_UNCONST(var_get_value(v)), var_get_value_size(v));
    var_free(v);
}

/* a page written before KLone was renamed Klin may set the cipher key under
   its old name: give it the new one, so it is saved and found as the key */
static void session_adopt_old_key_var(session_t *ss)
{
    var_t *v;

    if((v = vars_get(ss->vars, SESSION_KEY_VAR_OLD)) == NULL)
        return;

    if(vars_get(ss->vars, SESSION_KEY_VAR) == NULL)
        dbg_if(var_set_name(v, SESSION_KEY_VAR));
    else if(!vars_del(ss->vars, v))     /* the new name wins */
        session_free_var(v);
}

int session_prv_add_cookie(session_t *ss, header_t *h, const char *name,
    const char *value)
{
    int flags = RESPONSE_COOKIE_HTTPONLY | RESPONSE_COOKIE_SAMESITE_LAX;
    dbg_return_if(ss == NULL, ~0);
    if (io_is_secure(request_io(ss->rq)))
        flags |= RESPONSE_COOKIE_SECURE;
    return response_cookie_add(h, name, value, 0, "/", NULL, flags);
}

static int session_set_cookie(session_t *ss, const char *name,
    const char *value)
{
    return session_prv_add_cookie(ss, response_get_header(ss->rs), name,
            value);
}

struct save_cb_params_s
{
    session_t *ss;
    io_t *io;
    int failed;
};

typedef struct save_cb_params_s save_cb_params_t;

int session_module_term(session_opt_t *so)
{
    if (so)
    {
        dbg_if(atoms_free(so->atoms));
        kc_cleanse(so, sizeof *so);
    }
    U_FREE(so);

    return 0;
}

/* a session time setting: minutes ("20"), or seconds ("90s"); 0 is
   allowed (no limit, where that means anything) */
static int session_conf_time(const char *v, int *psecs)
{
    char *end;
    long n;

    dbg_return_if (v == NULL || psecs == NULL, ~0);

    n = strtol(v, &end, 10);
    nop_return_if (end == v || n < 0 || n > 60L*24*366, ~0);
    if(*end == 's' || *end == 'S')
        ++end;
    else
        n *= 60;
    nop_return_if (*end != '\0', ~0);
    *psecs = (int) n;

    return 0;
}

int session_module_init(u_config_t *config, session_opt_t **pso)
{
    int iv;
    session_opt_t *so = NULL;
    u_config_t *c = NULL;
    const char *v;

    dbg_err_if (config == NULL);
    dbg_err_if (pso == NULL);

    dbg_err_sif ((so = u_zalloc(sizeof(session_opt_t))) == NULL);

    /* defaults values */
    so->type = SESSION_TYPE_FILE;
    so->max_age = DEFAULT_SESSION_EXPIRATION;
    so->max_life = DEFAULT_SESSION_LIFETIME;
    so->compress = 0;
    so->encrypt = 0;
    (void) u_strlcpy(so->name, SID_NAME, sizeof so->name);

    /* In case no 'session' subsection is found, defaults will be used. */

    if(!u_config_get_subkey(config, "session", &c))
    {
        /* set session type */
        if((v = u_config_get_subkey_value(c, "type")) != NULL)
        {
            if(!strcasecmp(v, "memory"))
                so->type = SESSION_TYPE_MEMORY;
            else if(!strcasecmp(v, "file"))
                so->type = SESSION_TYPE_FILE;
#ifdef SSL_ON
            else if(!strcasecmp(v, "client"))
                so->type = SESSION_TYPE_CLIENT;
#endif
            else
               warn_err("config error: bad session type \'%s\'", v);
        }

        /* idle timeout (max_age is its older name) and absolute timeout:
           minutes, or seconds with an 's' */
        if((v = u_config_get_subkey_value(c, "idle_timeout")) != NULL ||
                (v = u_config_get_subkey_value(c, "max_age")) != NULL)
        {
            warn_err_ifm (session_conf_time(v, &iv) || iv == 0,
                    "config error: bad session idle_timeout \'%s\'", v);
            so->max_age = iv;
        }
        if((v = u_config_get_subkey_value(c, "absolute_timeout")) != NULL)
            warn_err_ifm (session_conf_time(v, &so->max_life),
                    "config error: bad session absolute_timeout \'%s\'", v);

        /* set compression flag */
        dbg_err_if(u_config_get_subkey_value_b(c, "compress", 0,
            &so->compress));

        /* set encryption flag */
        dbg_err_if(u_config_get_subkey_value_b(c, "encrypt", 0, &so->encrypt));

        /* set cookie name */
        if ((v = u_config_get_subkey_value(c, "sid_name")) != NULL)
            dbg_err_if (u_strlcpy(so->name, v, sizeof so->name));

#ifndef HAVE_LIBZ
        if(so->compress)
            warn_err("config error: compression is enabled but libz is not "
                     "linked");
#endif

#ifndef SSL_ON
        if(so->encrypt)
            warn_err("config error: encryption is enabled but no SSL "
                     "lib is linked");
#endif
    } /* if "session" exists */

#ifdef SSL_ON
    /* Initialize secrets even when no session section was supplied.
       The legacy cipher and IV fields are never used for GCM. */
    so->cipher = KC_AES_256_CBC;
    dbg_err_if(kc_random(so->cipher_key, CIPHER_KEY_LEN));
    dbg_err_if(kc_random(so->cipher_iv, CIPHER_IV_LEN));
    dbg_err_if(kc_random(so->session_key, CIPHER_KEY_LEN));
    dbg_err_if(kc_random(so->session_iv, CIPHER_IV_LEN));
    dbg_err_if(kc_random(so->aead_key, sizeof so->aead_key));
#endif

    /* per-type configuration init */
    if(so->type == SESSION_TYPE_MEMORY)
        warn_err_ifm(session_mem_module_init(c, so), 
            "in-memory session engine init error");
    else if(so->type == SESSION_TYPE_FILE)
        warn_err_ifm(session_file_module_init(c, so), 
            "file session engine init error");
#ifdef SSL_ON
    else if(so->type == SESSION_TYPE_CLIENT)
        warn_err_ifm(session_client_module_init(c, so),
            "client-side session engine init error");
#endif

    *pso = so;

    return 0;
err:
    session_module_term(so);
    return ~0;
}

int session_prv_calc_maxsize(var_t *v, void *p)
{
    size_t *sz = p, n, len;
    const char *name = var_get_name(v);

    dbg_return_if (!name || !sz, ~0);
    n = strlen(name);
    len = var_get_value_size(v);
    if(n > SESSION_LINE_MAX || len > SESSION_LINE_MAX)
    {
        *sz = 0;
        return ~0;
    }
    /* URL encoding, '=' and newline. A sealed key is already hex. */
    len = session_key_name(name) ? 2 * SESSION_SEALED_KEY : 3 * len;
    *sz += U_MIN(3 * n + 2 + len, SESSION_LINE_MAX);
    return 0;
}

/* Both server-side envelopes use nonce || ciphertext || tag. The keys
   are independent, and both envelopes are bound to this session id. */
#ifdef SSL_ON
static int session_seal(session_t *ss, const unsigned char *key,
        const void *plain, size_t n, unsigned char *sealed)
{
    dbg_err_if(!session_is_good_id(ss->id));
    dbg_err_if(kc_random(sealed, KC_AEAD_NONCE));
    dbg_err_if(kc_aead_seal(key, sealed, ss->id, strlen(ss->id), plain, n,
                sealed + KC_AEAD_NONCE, sealed + KC_AEAD_NONCE + n));
    return 0;
err:
    return ~0;
}

#endif

static int session_open(session_t *ss, const unsigned char *key,
        const unsigned char *sealed, size_t n, unsigned char *plain)
{
    nop_return_if(!session_is_good_id(ss->id) || n <= SESSION_AEAD_EXTRA, ~0);
    n -= SESSION_AEAD_EXTRA;
    return kc_aead_open(key, sealed, ss->id, strlen(ss->id),
            sealed + KC_AEAD_NONCE, n, sealed + KC_AEAD_NONCE + n, plain);
}

int session_prv_load_from_buf(session_t *ss, char *buf, size_t size)
{
    io_t *io = NULL;

    dbg_err_if (ss == NULL);
    dbg_err_if (buf == NULL);

    /* build an io_t around the buffer */
    dbg_err_if(io_mem_create(buf, size, 0, &io));

    /* load data */
    dbg_err_if(session_prv_load_from_io(ss, io));

    io_free(io);

    return 0;
err:
    if(io)
        io_free(io);
    if(ss && ss->vars)
        (void) session_clean(ss);
    return ~0;
}

int session_prv_save_to_buf(session_t *ss, char **pbuf, size_t *psz)
{
    io_t *io = NULL;
    char *buf = NULL;
    size_t sz = 0;
    ssize_t written;

    dbg_err_if (ss == NULL);
    dbg_err_if (pbuf == NULL);
    dbg_err_if (psz == NULL);
 
    dbg_err_if(vars_count(ss->vars) > SESSION_VARS_MAX);
    session_adopt_old_key_var(ss);
    vars_foreach(ss->vars, session_prv_calc_maxsize, &sz);
    dbg_err_if(!sz);
    if(ss->so->compress)
        sz += sz / 8 + 128;

    /* Reserve the envelope around the serialized data for in-place GCM. */
    dbg_err_if((buf = u_malloc(sz + SESSION_AEAD_EXTRA)) == NULL);
    dbg_err_if(io_mem_create(buf + (ss->so->encrypt && !ss->raw ?
                    KC_AEAD_NONCE : 0), sz, 0, &io));
    dbg_err_if(session_write_vars(ss, io));
    dbg_err_if((written = io_tell(io)) <= 0);
    io_free(io);
    io = NULL;

    if(ss->so->encrypt && !ss->raw)
    {
#ifdef SSL_ON
        dbg_err_if(session_seal(ss, ss->so->cipher_key, buf + KC_AEAD_NONCE,
                    (size_t) written, (unsigned char *) buf));
        written += SESSION_AEAD_EXTRA;
#else
        goto err;
#endif
    }
    *pbuf = buf;
    *psz = (size_t) written;
    return 0;
err:
    if(io)
        io_free(io);
    kc_cleanse(buf, sz + SESSION_AEAD_EXTRA);
    U_FREE(buf);
    return ~0;
}

/* Supplied 'id' must be SESSION_ID_LENGTH long and made of hex digits only. */
static int session_is_good_id(const char *id)
{
    const char *p;

    dbg_return_if (id == NULL, 0);
    dbg_return_if (strlen(id) != SESSION_ID_LENGTH, 0);

    for (p = id; *p != '\0'; ++p)
    {
        if (!isxdigit((unsigned char) *p))
            return 0;
    }

    return 1; /* good */
}

static int session_set_filename(session_t *ss)
{
    const char *a, *name = ss->id;
#ifdef SSL_OPENSSL
    unsigned char md[KC_MD_MAX];
    char hex[2 * KC_MD_MAX + 1];
    size_t n;
#endif

    dbg_return_if (!session_is_good_id(ss->id), ~0);
    if(ss->so->type == SESSION_TYPE_CLIENT)
        return 0;
    dbg_err_if((a = request_get_addr(ss->rq)) == NULL);
#ifndef OS_WIN
    if(ss->so->private_path)
        dbg_err_if(session_private_path(ss->so));
#endif
#ifdef SSL_OPENSSL
    if(ss->so->type == SESSION_TYPE_FILE)
    {
        dbg_err_if(kc_digest(KC_SHA256, ss->id, strlen(ss->id), md, &n));
        u_tohex(hex, (const char *) md, n);
        name = hex;
    }
#endif
    return u_path_snprintf(ss->filename, sizeof ss->filename,
            U_PATH_SEPARATOR, "%s/klin_sess_%s_%s", ss->so->path, name, a);
err:
    return ~0;
}

static int session_gen_id(session_t *ss)
{
    unsigned char random[SESSION_ID_LENGTH / 2];

    dbg_err_if (ss == NULL);

    ss->id[0] = '\0';
    dbg_err_if(u_random_bytes(random, sizeof(random)));
    u_tohex(ss->id, (const char *)random, sizeof(random));

    /* A client id is sent only with the payload sealed for it. */
    if(ss->so->type == SESSION_TYPE_CLIENT)
    {
        ss->id_pending = 1;
        return 0;
    }

    /* Set the cookie ID. */
    dbg_err_if (session_set_cookie(ss, ss->so->name, ss->id));

    return 0;
err:
    return ~0;
}

int session_prv_set_id(session_t *ss, const char *sid)
{
    dbg_return_if (ss == NULL, ~0);

    /* set or generate a session id */
    if (sid && session_is_good_id(sid))
        dbg_err_if (u_snprintf(ss->id, sizeof ss->id, "%s", sid));
    else
        dbg_err_if (session_gen_id(ss));

    /* set the filename accordingly */
    dbg_err_if (session_set_filename(ss));

    return 0;
err:
    return ~0;
}

int session_priv_set_id(session_t *ss, const char *sid)
{
    return session_prv_set_id(ss, sid); /* backward compatibility */
}

/* does the session hold anything but the variables it keeps for itself? */
static int session_has_user_vars(session_t *ss)
{
    var_t *v;
    size_t i;

    for (i = 0; (v = vars_getn(ss->vars, i)) != NULL; ++i)
        if (strcasecmp(var_get_name(v), CREATED_VAR) &&
                strcasecmp(var_get_name(v), CSRF_VAR))
            return 1;

    return 0;
}

static int session_set_created(session_t *ss)
{
    char now[32];

    dbg_err_if (u_snprintf(now, sizeof now, "%lld", (long long) time(NULL)));
    dbg_err_if (session_set_internal(ss, CREATED_VAR, now));

    return 0;
err:
    return ~0;
}

int session_prv_parse_time(const char *s, time_t *out)
{
    long long n;
    time_t t;

    nop_return_if(!s || !*s || s[strspn(s, "0123456789")], ~0);
    errno = 0;
    n = strtoll(s, NULL, 10);
    t = (time_t) n;
    nop_return_if(errno == ERANGE || n <= 0 || (long long) t != n, ~0);
    *out = t;
    return 0;
}

static int session_expired(session_t *ss)
{
    var_t *v = vars_get(ss->vars, CREATED_VAR);
    const char *s = v ? var_get_value(v) : NULL;
    time_t created, now = time(NULL);
    double idle = difftime(now, ss->mtime);

    if(!s || session_prv_parse_time(s, &created) ||
            var_get_value_size(v) > strlen(s) + 1)
        return 1;
    return idle < -60 || idle > ss->so->max_age ||
        difftime(created, now) > 60 || (ss->so->max_life &&
        difftime(now, created) > ss->so->max_life);
}

/* drop the session id: the next save draws a new one */
static void session_forget(session_t *ss)
{
    (void) session_clean(ss);
    ss->id[0] = '\0';
    ss->id_pending = 0;
    ss->filename[0] = '\0';
}

/* an expired session: its stored copy and cookie go, and the request may
   start a new one */
static void session_expire(session_t *ss)
{
    u_dbg("session %s expired", ss->id);
    (void) session_remove(ss);
    ss->removed = 0;
    session_forget(ss);
}

/* Enforce the same validity checks on an explicit reload and at creation. */
int session_load(session_t *ss)
{
    dbg_return_if (!ss || !ss->load, ~0);
    if(ss->load(ss) || !session_has_user_vars(ss))
    {
        session_forget(ss);
        return ~0;
    }
    if(session_expired(ss))
    {
        session_expire(ss);
        return ~0;
    }
    return 0;
}

int session_save(session_t *ss)
{
    dbg_return_if (ss == NULL, ~0);
    dbg_return_if (ss->save == NULL, ~0);

    /* No vars set: if cookie empty it's a no-op, otherwise remove stored
     * cookies. */
    if (!session_has_user_vars(ss))
    {
        dbg_err_if(ss->id[0] != '\0' && session_remove(ss));
        return 0;
    }

    /* the start of the absolute timeout */
    if (session_get(ss, CREATED_VAR) == NULL)
        dbg_err_if (session_set_created(ss));

    /* new user, need to save some vars */
    if (ss->id[0] == '\0')
    {
        /* generate a new SID and set session filename accordingly */
        dbg_err_if (session_prv_set_id(ss, NULL)); 
    }

    dbg_err_if(ss->save(ss));
    return 0;
err:
    if(ss->so->type == SESSION_TYPE_CLIENT)
    {
        const char *path = request_get_filename(ss->rq);

        warn("could not save the client session for %s", path ? path : "");
    }
    return ~0;
}

int session_remove(session_t *ss)
{
    int rc;

    dbg_return_if (ss == NULL, ~0);
    dbg_return_if (ss->remove == NULL, ~0);

    /* remove the cookie */
    if(ss->so->type != SESSION_TYPE_CLIENT)
        (void) session_set_cookie(ss, ss->so->name, NULL);

    rc = ss->remove(ss);
    if(!rc && strcmp(ss->so->name, SID_NAME_OLD) &&
            request_get_cookie(ss->rq, SID_NAME_OLD))
        rc = session_set_cookie(ss, SID_NAME_OLD, NULL);
    if(rc == 0)
    {
        ss->removed = 1;
        if(ss->committed == SESSION_COMMIT_REMOVE_FAILED)
            ss->committed = 0;
    }
    else if(!ss->committed)
        /* Do not save the session over a failed removal. */
        ss->committed = SESSION_COMMIT_REMOVE_FAILED;

    return rc;
}

int session_prv_init(session_t *ss, request_t *rq, response_t *rs)
{
    const char *sid;

    dbg_err_if (ss == NULL);
    dbg_err_if (rq == NULL);
    dbg_err_if (rs == NULL);
    
    dbg_err_if(vars_create(&ss->vars));

    ss->rq = rq;
    ss->rs = rs;

    /* if the client has a SID set and it's a good one then use it */
    sid = request_get_cookie(ss->rq, ss->so->name);
    if(sid == NULL && !strcmp(ss->so->name, SID_NAME))
        sid = request_get_cookie(ss->rq, SID_NAME_OLD);
    if(sid && session_is_good_id(sid))
        dbg_err_if(session_prv_set_id(ss, sid));

    return 0;
err:
    return ~0;
}

/* Authenticate the complete envelope before decoding even the first
   variable or passing data to the decompressor. */
#ifdef SSL_ON
static int session_unseal_stream(session_t *ss, io_t *in, io_t **out,
        unsigned char **plain, size_t *len)
{
    u_buf_t *sealed = NULL;
    char block[8192];
    ssize_t n;
    int rc = ~0;

    dbg_err_if(u_buf_create(&sealed));
    while((n = io_read(in, block, sizeof block)) > 0)
    {
        nop_err_if(u_buf_len(sealed) + (size_t) n > SESSION_WIRE_MAX);
        dbg_err_if(u_buf_append(sealed, block, (size_t) n));
    }
    nop_err_if(n < 0 || u_buf_len(sealed) <= SESSION_AEAD_EXTRA);
    *len = u_buf_len(sealed) - SESSION_AEAD_EXTRA;
    dbg_err_if(!(*plain = u_malloc(*len)));
    nop_err_if(session_open(ss, ss->so->cipher_key,
                u_buf_ptr(sealed), (size_t) u_buf_len(sealed), *plain));
    dbg_err_if(io_mem_create((char *) *plain, *len, 0, out));
    rc = 0;
err:
    if(sealed)
        u_buf_free(sealed);
    return rc;
}
#endif

int session_prv_load_from_io(session_t *ss, io_t *io)
{
    u_string_t *line = NULL, *record = NULL;
    io_t *decrypted = NULL;
    codec_t *unzip = NULL;
    unsigned char key[CIPHER_KEY_LEN], sealed[SESSION_SEALED_KEY + 1];
    unsigned char *plain = NULL;
    size_t len = 0, count = 0;
    char first;
    ssize_t n;
    var_t *v;
    int rc = ~0;

    dbg_return_if (!ss || !ss->vars, ~0);
    dbg_err_if (!io);
    dbg_err_if(session_clean(ss));
    if(ss->so->encrypt && !ss->raw)
    {
#ifdef SSL_ON
        nop_err_if(session_unseal_stream(ss, io, &decrypted, &plain, &len));
        io = decrypted;
#else
        goto err;
#endif
    }
#ifdef HAVE_LIBZ
    if(ss->so->compress)
    {
        dbg_err_if(codec_gzip_create(GZIP_UNCOMPRESS, &unzip));
        dbg_err_if(io_codec_add_tail(io, unzip));
        unzip = NULL;
    }
#endif

    dbg_err_if(u_string_create(NULL, 0, &line));
    dbg_err_if(u_string_create(NULL, 0, &record));
    /* Only zero bytes before a new record is clean EOF. Once the first
       byte arrives, a complete newline-terminated record is mandatory. */
    while((n = io_getc(io, &first)) == 1)
    {
        nop_err_if(!first || first == '\n' || ++count > SESSION_VARS_MAX);
        nop_err_if(u_getline_limit(io, line, SESSION_LINE_MAX - 1));
        dbg_err_if(u_string_set(record, &first, 1));
        dbg_err_if(u_string_append(record, u_string_c(line), u_string_len(line)));
        nop_err_if(vars_add_urlvar(ss->vars, u_string_c(record), &v));
        if(session_key_name(var_get_name(v)))
            dbg_err_if(var_set_name(v, SESSION_KEY_VAR));
        if(session_reserved(var_get_name(v)))
            nop_err_if(vars_countn(ss->vars, var_get_name(v)) != 1);
        if(session_key_name(var_get_name(v)))
        {
            const char *hex = var_get_value(v);

            nop_err_if(!hex || var_get_value_size(v) != 2 * SESSION_SEALED_KEY ||
                    strspn(hex, "0123456789abcdefABCDEF") != 2 * SESSION_SEALED_KEY);
            nop_err_if(u_hexncpy_s((char *) sealed, sizeof sealed, hex,
                        2 * SESSION_SEALED_KEY, HEXCPY_DECODE) != SESSION_SEALED_KEY);
            nop_err_if(session_open(ss, ss->so->session_key, sealed,
                        SESSION_SEALED_KEY, key));
            dbg_err_if(var_set_bin_value(v, key, sizeof key));
            kc_cleanse(key, sizeof key);
        }
    }
    nop_err_if(n != 0 || count == 0);
    rc = 0;
err:
    if(io && io_codecs_remove(io))
        rc = ~0;
    if(decrypted)
        io_free(decrypted);
    if(unzip)
        codec_free(unzip);
    if(line)
    {
        kc_cleanse(KLIN_UNCONST(u_string_c(line)), u_string_len(line));
        u_string_free(line);
    }
    if(record)
    {
        kc_cleanse(KLIN_UNCONST(u_string_c(record)), u_string_len(record));
        u_string_free(record);
    }
    kc_cleanse(key, sizeof key);
    kc_cleanse(sealed, sizeof sealed);
    kc_cleanse(plain, len);
    U_FREE(plain);
    if(rc)
        (void) session_clean(ss);
    return rc;
}

/* FNV-1a over 'n' bytes of 'p' */
static void session_fp_add(unsigned long long *h, const void *p, size_t n)
{
    const unsigned char *c = p;

    while (n--)
        *h = (*h ^ *c++) * 1099511628211ULL;
}

static int session_fp_var(var_t *v, void *arg)
{
    size_t sz = var_get_value_size(v);

    session_fp_add(arg, var_get_name(v), strlen(var_get_name(v)) + 1);
    session_fp_add(arg, &sz, sizeof sz);
    if (var_get_value(v))
        session_fp_add(arg, var_get_value(v), sz);

    return 0;
}

/* a fingerprint of what a save would send: the id, the variables and
   whether the session was removed, or 0 if it holds nothing to save */
static unsigned long long session_fingerprint(session_t *ss)
{
    unsigned long long h = 14695981039346656037ULL;

    if (!session_has_user_vars(ss))
        return 0;

    session_fp_add(&h, &ss->removed, sizeof ss->removed);
    session_fp_add(&h, ss->id, strlen(ss->id));
    vars_foreach(ss->vars, session_fp_var, &h);

    return h ? h : 1;
}

/* The response filter (rsfilter.c) calls this as the headers are about to
 * go out, while the page may still be running. A server-side session only
 * needs its id cookie by then. A client session lives in its cookies, so
 * it is saved now; session_free() then warns if the page changes it
 * afterwards, as that change cannot reach the client. */
int session_prv_commit(session_t *ss)
{
    dbg_return_if (ss == NULL, ~0);

    if (ss->so->type != SESSION_TYPE_CLIENT)
    {
        if (ss->removed || !session_has_user_vars(ss))
            return 0;
        return ss->id[0] == '\0' ? session_prv_set_id(ss, NULL) : 0;
    }

    if (ss->committed == SESSION_COMMIT_REMOVE_FAILED)
        ss->committed = SESSION_COMMIT_FAILED;
    if (ss->committed)
        return 0;
    if (!ss->removed && session_save(ss))
        ss->committed = SESSION_COMMIT_FAILED;
    else
    {
        ss->sent = session_fingerprint(ss);
        ss->committed = SESSION_COMMIT_SENT;
    }

    return 0;
}

int session_free(session_t *ss)
{
    if (ss)
    {
        if (ss->committed == SESSION_COMMIT_SENT)
        {
            if (session_fingerprint(ss) != ss->sent)
                warn("%s: the client session changed after the response "
                        "headers were sent; the change is lost",
                        request_get_uri(ss->rq));
        }
        else if(!ss->committed && !ss->removed)
            dbg_if(session_save(ss));

        /* driver cleanup */
        dbg_if(ss->term(ss));

        if(ss->vars)
        {
            (void) session_clean(ss);
            vars_free(ss->vars);
        }

        U_FREE(ss);
    }

    return 0;
}

/** 
 * \ingroup session
 * \brief   Get session variables
 *  
 * Return a vars_t containing the session variables.
 *
 * \param ss  session object
 *  
 * \return the variables' list of the given \p ss (may be \c NULL)
 */
vars_t *session_get_vars(session_t *ss)
{
    dbg_return_if (ss == NULL, NULL);

    return ss->vars;
}

/**
 * \ingroup session
 * \brief   Get session variable with given name
 *
 * Return a string representation of variable in \p ss with given \p name.
 *
 * \param ss    session object
 * \param name  session variable name
 * 
 * \return the variable value corresponding to the given \p name (may be 
 *         \c NULL)
 */
const char *session_get(session_t *ss, const char *name)
{
    var_t *v;

    dbg_return_if (ss == NULL, NULL);
    dbg_return_if (name == NULL, NULL);
    
    v = vars_get(ss->vars, name);
    return v ? var_get_value(v): NULL;
}

/** 
 * \ingroup session
 * \brief   Get session id string
 *  
 * Return a string carrying the session id.
 *
 * \param ss  session object
 *  
 * \return a string carrying the session id of the given \p ss (may be \c NULL)
 */
const char *session_get_id (session_t *ss)
{
    dbg_return_if (ss == NULL, NULL);

    return ss->id;
}

/** 
 * \ingroup session
 * \brief   Set session variable with given name to a value
 *  
 * Put variable with \p name and \p value into \p ss.
 *
 * \param ss     session object
 * \param name   session variable name
 * \param value  session variable value
 *  
 * \return \c 0 if successful, non-zero on error
 */
int session_set(session_t *ss, const char *name, const char *value)
{
    nop_return_if(!name || session_reserved(name), ~0);
    return session_set_internal(ss, name, value);
}

static int session_set_internal(session_t *ss, const char *name,
        const char *value)
{
    var_t *v = NULL;

    dbg_err_if (ss == NULL);
    dbg_err_if (name == NULL);
    dbg_err_if (value == NULL);
    dbg_err_if (strlen(name) == 0);

    if((v = vars_get(ss->vars, name)) == NULL)
    {
        /* add a new session variable */
        dbg_err_if(var_create(name, value, &v));

        dbg_err_if(vars_add(ss->vars, v));
    } else {
        /* update an existing var */
        dbg_ifb(var_set_value(v, value))
            return ~0;
    }

    return 0;
err:
    if(v)
        var_free(v);
    return ~0;
}

/** 
 * \ingroup session
 * \brief   Get the amount of time a session has been inactive
 *  
 * Return the number of seconds since the session was last modified.
 *
 * \param ss  session object
 *  
 * \return
 *  - the number of seconds since last modification
 *  - \c -1 on error
 */
int session_age(session_t *ss)
{
    double age;

    dbg_return_if (ss == NULL, -1);

    age = difftime(time(NULL), ss->mtime);
    return age > INT_MAX ? INT_MAX : age < 0 ? 0 : (int) age;
}

/** 
 * \ingroup session
 * \brief   Remove all session variables
 *  
 * Remove all session variables from \p ss.
 *
 * \param ss  session object
 *  
 * \return \c 0 if successful, non-zero on error
 */
int session_clean(session_t *ss)
{
    var_t *v = NULL;

    dbg_err_if (ss == NULL);

    while((v = vars_getn(ss->vars, 0)) != NULL)
    {
        dbg_err_if(vars_del(ss->vars, v));
        session_free_var(v);
    }

    return 0;
err:
    return ~0;
}

/**
 * \ingroup session
 * \brief   Delete session variable given a name
 *  
 * Delete session variable \p name in \p ss.
 *
 * \param ss    session object
 * \param name  session variable name
 *  
 * \return
 *  - \c 0  if successful
 *  - \c ~0 on error
 */
int session_del(session_t *ss, const char *name)
{
    nop_return_if(!name || session_reserved(name), ~0);
    return session_del_internal(ss, name);
}

static int session_del_internal(session_t *ss, const char *name)
{
    var_t *v = NULL;

    dbg_err_if (ss == NULL);
    dbg_err_if (name == NULL);
    
    dbg_err_if((v = vars_get(ss->vars, name)) == NULL);
    dbg_err_if(vars_del(ss->vars, v));
    session_free_var(v);

    return 0;
err:
    return ~0;
}

#ifdef SSL_ON
/**
 * \ingroup session
 * \brief   Set the key used to decrypt encrypted embedded content resources
 *  
 * The provided key will be stored in the user session and it will be used to
 * decrypt all embedded encrypted content.
 *
 * The server will return HTTP status 430 to notify the client that a key is
 * needed. Use "error.430" in the config file to create a page the user will
 * use to provide the key.
 *
 * \param ss    session object
 * \param data  key binary buffer
 * \param sz    key size
 *  
 * \return
 *  - \c 0  if successful
 *  - \c ~0 on error
 */
int session_set_cipher_key(session_t *ss, const char *data, size_t sz)
{
    var_t *v = NULL;

    dbg_err_if(ss == NULL);
    dbg_err_if(ss->vars == NULL);
    dbg_err_if(data == NULL);
    dbg_err_if(sz == 0);

    /* Copy first, since data may point into the existing variable. */
    dbg_err_if(var_bin_create(SESSION_KEY_VAR, (const unsigned char *)data,
                sz, &v));
    if(vars_get(ss->vars, SESSION_KEY_VAR))
        dbg_err_if(session_del_internal(ss, SESSION_KEY_VAR));
    dbg_err_if(vars_add(ss->vars, v));
    v = NULL;

    return 0;
err:
    if(v)
        session_free_var(v);
    return ~0;
}

/**
 * \ingroup session
 * \brief   Return the key used to decrypt encrypted embedded content resources
 *  
 * Copies the key set with session_set_cipher_key to the given buffer.
 *
 * \p psz is a value-result and must be set to the size of the buffer before
 * calling the function; on return will contain the size of the key copied to
 * \p buf.
 *
 * \param ss    session object
 * \param buf   output buffer
 * \param psz   value-result; contains the size if \p buf on entrance and the written bytes on exit
 *  
 * \return
 *  - \c 0  if successful
 *  - \c ~0 on error
 */
int session_get_cipher_key(session_t *ss, char *buf, size_t *psz)
{
    var_t *v = NULL;
    size_t vsize;

    dbg_err_if(ss == NULL);
    dbg_err_if(ss->vars == NULL);
    dbg_err_if(buf == NULL);
    dbg_err_if(psz == 0);
    dbg_err_if(*psz == 0);

    session_adopt_old_key_var(ss);

    nop_err_if((v = vars_get(ss->vars, SESSION_KEY_VAR)) == NULL);

    vsize = var_get_value_size(v);

    dbg_err_if(vsize > *psz);

    memcpy(buf, var_get_value(v), vsize);

    *psz = vsize;

    return 0;
err:
    /* v (if any) belongs to ss->vars */
    return ~0;
}

#endif

int session_prv_save_to_io(session_t *ss, io_t *out)
{
    char *buf = NULL;
    size_t sz = 0;
    int rc = ~0;

    dbg_return_if (!ss || !out, ~0);
    if(!ss->so->encrypt || ss->raw)
        return session_write_vars(ss, out);
    dbg_err_if(session_prv_save_to_buf(ss, &buf, &sz));
    dbg_err_if(io_write(out, buf, sz) != (ssize_t) sz || io_flush(out));
    rc = 0;
err:
    kc_cleanse(buf, sz);
    U_FREE(buf);
    return rc;
}

static int session_write_vars(session_t *ss, io_t *out)
{
    save_cb_params_t prm;
    codec_t *zip = NULL;

    dbg_return_if(vars_count(ss->vars) > SESSION_VARS_MAX, ~0);
#ifdef HAVE_LIBZ
    if(ss->so->compress)
    {
        dbg_err_if(codec_gzip_create(GZIP_COMPRESS, &zip));
        dbg_err_if(io_codec_add_tail(out, zip));
        zip = NULL; /* io_t owns it after io_codec_add_tail */
    }
#endif

    /* pass io and session pointers to the callback function */
    prm.io = out;
    prm.ss = ss;
    prm.failed = 0;

    /* so a key set by an older page is saved (encrypted) as the key */
    session_adopt_old_key_var(ss);

    vars_foreach(ss->vars, session_prv_save_var, (void*)&prm);
    dbg_err_if(prm.failed);

    /* remove all codecs and flush */
    dbg_err_if(io_codecs_remove(out) || io_flush(out));

    return 0;
err:
    if(out)
        io_codecs_remove(out);
    if(zip)
        codec_free(zip);
    return ~0;
}

/* save a var_t (text or binary) to the session io_t */
int session_prv_save_var(var_t *v, void *vp)
{
    enum { NAMESZ = 256, VALSZ = 4096 };
    char sname[NAMESZ], svalue[VALSZ];
    char *uname = sname, *uvalue = svalue;
    save_cb_params_t *pprm = (save_cb_params_t*)vp;
#ifdef SSL_ON
    unsigned char sealed[SESSION_SEALED_KEY];
    char hex[2 * SESSION_SEALED_KEY + 1];
#endif
    const char *value;
    size_t nsz = 0, vsz = 0, value_size;
    int rc = ~0;

    dbg_return_if (vp == NULL, ~0);
    dbg_err_if (v == NULL);
    dbg_err_if(strlen(var_get_name(v)) > SESSION_LINE_MAX ||
            var_get_value_size(v) > SESSION_LINE_MAX);

    memset(sname, 0, NAMESZ);
    memset(svalue, 0, VALSZ);

    /* buffers must be at least three times the src data to URL-encode  */
    nsz = 1 + 3 * strlen(var_get_name(v));  /* name buffer size  */

    /* if the buffer on the stack is too small alloc a bigger one */
    if(NAMESZ <= nsz)
        dbg_err_if((uname = u_zalloc(nsz)) == NULL);

    /* url encode name */
    dbg_err_if(u_urlncpy_s(uname, nsz, var_get_name(v), strlen(var_get_name(v)),
        URLCPY_ENCODE) <= 0);

    if((value = var_get_value(v)) != NULL)
    {
        value_size = var_get_value_size(v);

#ifdef SSL_ON
        if(session_key_name(var_get_name(v)))
        {
            dbg_err_if(value_size != CIPHER_KEY_LEN);
            dbg_err_if(session_seal(pprm->ss, pprm->ss->so->session_key,
                        value, value_size, sealed));
            dbg_err_if(u_hexncpy_s(hex, sizeof hex, (const char *) sealed,
                        sizeof sealed, HEXCPY_ENCODE) != 2 * SESSION_SEALED_KEY);
            value = hex;
            value_size = sizeof hex - 1;
        }
#else
        dbg_err_if(session_key_name(var_get_name(v)));
#endif

        vsz = 1 + 3 * value_size;
        if(VALSZ <= vsz)
            dbg_err_if((uvalue = u_zalloc(vsz)) == NULL);
        dbg_err_if(u_urlncpy_s(uvalue, vsz, value, value_size, URLCPY_ENCODE) < 0);
    }
    dbg_err_if(strlen(uname) + strlen(uvalue) + 2 > SESSION_LINE_MAX);
    dbg_err_if(io_printf(pprm->io, "%s=%s\n", uname, uvalue) < 0);

    rc = 0; /* success */
err:
#ifdef SSL_ON
    kc_cleanse(sealed, sizeof sealed);
    kc_cleanse(hex, sizeof hex);
#endif
    kc_cleanse(uname, uname == sname ? sizeof sname : nsz);
    kc_cleanse(uvalue, uvalue == svalue ? sizeof svalue : vsz);
    /* free heap buffers */
    if(uname && uname != sname)
        u_free(uname);

    if(uvalue && uvalue != svalue)
        u_free(uvalue);

    pprm->failed = rc;
    return rc;
}

/**
 * \ingroup session
 * \brief   Give the session a new id
 *
 * The data is kept, the copy stored under the old id is removed, and the
 * absolute timeout starts again. Call it when a user logs in and at any
 * change of privilege, so that an id seen or set before (session
 * fixation) is worth nothing after; and before the page prints anything,
 * as the new id goes out in a cookie.
 *
 * \param ss  session object
 *
 * \return \c 0 if successful, non-zero on error
 */
int session_regenerate_id(session_t *ss)
{
    dbg_return_if (ss == NULL, ~0);

    if (ss->id[0] != '\0' && ss->so->type != SESSION_TYPE_CLIENT)
        (void) ss->remove(ss);
    ss->removed = 0;

    if(vars_get(ss->vars, CSRF_VAR))
        dbg_err_if(session_del_internal(ss, CSRF_VAR));
    dbg_err_if (session_gen_id(ss));
    dbg_err_if (session_set_filename(ss));
    dbg_err_if (session_set_created(ss));

    if(ss->committed == SESSION_COMMIT_REMOVE_FAILED)
        ss->committed = 0;

    return 0;
err:
    return ~0;
}

/**
 * \ingroup session
 * \brief   The session's CSRF token
 *
 * A random token kept in the session (made on first use): put it in each
 * form (a hidden "csrf_token" field) or send it as an X-CSRF-Token header,
 * and check requests with session_csrf_check().
 *
 * \param ss  session object
 *
 * \return the token (64 hex digits), or \c NULL on error
 */
const char *session_csrf_token(session_t *ss)
{
    unsigned char raw[CSRF_TOKEN_BYTES];
    char hex[2 * CSRF_TOKEN_BYTES + 1];
    const char *t;

    dbg_return_if (ss == NULL, NULL);

    if ((t = session_get(ss, CSRF_VAR)) != NULL)
        return t;

    dbg_err_if (u_random_bytes(raw, sizeof raw));
    dbg_err_if (u_hexncpy_s(hex, sizeof hex, (const char *) raw, sizeof raw,
                HEXCPY_ENCODE) <= 0);
    dbg_err_if (session_set_internal(ss, CSRF_VAR, hex));
    t = session_get(ss, CSRF_VAR);
err:
    kc_cleanse(raw, sizeof raw);
    kc_cleanse(hex, sizeof hex);
    return t;
}

/**
 * \ingroup session
 * \brief   Check a request's CSRF token
 *
 * GET and HEAD requests (which must change nothing) pass. Any other must
 * carry the session's token (session_csrf_token()) in an X-CSRF-Token
 * header field or a csrf_token argument.
 *
 * \param ss  session object
 * \param rq  the request
 *
 * \return \c 0 if the request may go ahead, non-zero otherwise (answer
 *         403)
 */
int session_csrf_check(session_t *ss, request_t *rq)
{
    const char *want, *got;
    size_t n;

    dbg_return_if (ss == NULL || rq == NULL, ~0);

    if (request_get_method(rq) == HM_GET || request_get_method(rq) == HM_HEAD)
        return 0;

    nop_return_if ((want = session_get(ss, CSRF_VAR)) == NULL, ~0);
    if ((got = request_get_field_value(rq, "X-CSRF-Token")) == NULL)
        got = request_get_postarg(rq, "csrf_token");
    nop_return_if (got == NULL, ~0);

    n = strlen(want);
    nop_return_if (n != 2 * CSRF_TOKEN_BYTES || strlen(got) != n ||
            !kc_memeq(want, got, n), ~0);

    return 0;
}

int session_create(session_opt_t *so, request_t *rq, response_t *rs,
    session_t **pss)
{
    session_t *ss = NULL;

    dbg_err_if (so == NULL);
    dbg_err_if (rq == NULL);
    dbg_err_if (rs == NULL);
    dbg_err_if (pss == NULL);

    switch(so->type)
    {
    case SESSION_TYPE_FILE:
        dbg_err_if(session_file_create(so, rq, rs, &ss));
        break;
    case SESSION_TYPE_MEMORY:
        dbg_err_if(session_mem_create(so, rq, rs, &ss));
        break;
#ifdef SSL_ON
    case SESSION_TYPE_CLIENT:
        dbg_err_if(session_client_create(so, rq, rs, &ss));
        break;
#endif
    default:
        warn_err("bad session type");
    }

    /* An unknown or expired id is forgotten. Draw another only on save. */
    if(ss->id[0] != '\0')
        (void) session_load(ss);

    *pss = ss;

    return 0;
err:
    if(ss)
        session_free(ss);
    return ~0;
}

