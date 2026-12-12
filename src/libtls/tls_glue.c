/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

/*
 * This product includes software developed by Ralf S. Engelschall 
 * <rse@engelschall.com> for use in the mod_ssl project (http://www.modssl.org/)
 * 
 * This product includes software developed by the OpenSSL Project
 * for use in the OpenSSL Toolkit (http://www.openssl.org/)"
 */

#include "klin_conf.h"
#include <u/libu.h>
#include <klin/io.h>
#include <klin/emb.h>
#include <klin/tlsprv.h>

#ifndef SSL_OPENSSL
int tls_dummy_decl_stub = 0;
#else
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/crypto.h>
#include <fcntl.h>
#include <unistd.h>
#include <klin/keyproxy.h>

/* map an emb resource to a OpenSSL memory BIO */
BIO *bio_from_emb (const char *res_name)
{
    int c;
    char buf[1024];
    io_t *tmp = NULL;
    BIO *b = NULL;

    dbg_return_if (res_name == NULL, NULL);

    dbg_err_if (emb_open(res_name, &tmp));
    /* secure memory: wiped when freed (it may hold a private key) */
    dbg_err_if (!(b = BIO_new(BIO_s_secmem())));

    for (;;)
    {
        c = io_read(tmp, buf, sizeof buf);

        if (c == 0)     /* EOF */
            break;
        else if (c < 0) /* read error */
            goto err;

        dbg_err_if (BIO_write(b, buf, c) != c);
    }

    io_free(tmp);
    OPENSSL_cleanse(buf, sizeof buf);
    return b;
err:
    OPENSSL_cleanse(buf, sizeof buf);
    if (tmp) 
        io_free(tmp);
    if (b)  
        BIO_free(b);

    return NULL;
}

/* a file of the file system in a secure memory BIO: read here rather
   than with BIO_new_file(), whose stdio buffer would keep a private key in
   freed memory that every worker inherits (see keyproxy.c) */
static BIO *bio_from_file(const char *path)
{
    enum { MAX = 1024 * 1024 };
    char buf[4096];
    BIO *b = NULL;
    ssize_t n;
    size_t total = 0;
    int fd;

    if((fd = open(path, O_RDONLY)) < 0)
        return NULL;
    dbg_err_if (!(b = BIO_new(BIO_s_secmem())));
    while((n = read(fd, buf, sizeof buf)) > 0)
    {
        dbg_err_if ((total += (size_t) n) > MAX);
        dbg_err_if (BIO_write(b, buf, (int) n) != (int) n);
    }
    dbg_err_if (n < 0);
    OPENSSL_cleanse(buf, sizeof buf);
    close(fd);
    return b;
err:
    OPENSSL_cleanse(buf, sizeof buf);
    close(fd);
    if (b)
        BIO_free(b);
    return NULL;
}

BIO* tls_get_file_bio(const char *res_name)
{
    BIO *b = NULL;

    /* load the cert from the embfs */
    if((b = bio_from_emb(res_name)) != NULL)
        return b;

    /* load the cert from the file system */
    if((b = bio_from_file(res_name)) != NULL)
        return b;

    /* no cert found */
    return NULL;
}


/* A duplicate in a CA bundle is harmless. All other store errors are fatal. */
static int tls_duplicate_in_store(void)
{
    unsigned long e = ERR_peek_last_error();

    if(ERR_GET_LIB(e) != ERR_LIB_X509 ||
            ERR_GET_REASON(e) != X509_R_CERT_ALREADY_IN_HASH_TABLE)
        return 0;
    ERR_clear_error();
    return 1;
}

int tls_load_verify_locations(SSL_CTX *c, const tls_ctx_args_t *args)
{
    int i, certs = 0, crls = 0, rc = ~0;
    BIO *b = NULL;
    X509_STORE *store;
    STACK_OF(X509_INFO) *info = NULL;

    dbg_return_if (!c || !args || !args->ca, ~0);
    dbg_err_if (!(store = SSL_CTX_get_cert_store(c)));
    dbg_err_if (!(b = tls_get_file_bio(args->ca)));
    ERR_clear_error();
    dbg_err_if (!(info = PEM_X509_INFO_read_bio(b, NULL,
                    tls_no_passphrase_cb, NULL)));

    for (i = 0; i < sk_X509_INFO_num(info); i++)
    {
        X509_INFO *tmp = sk_X509_INFO_value(info, i);

        if (tmp->x509)
        {
            ERR_clear_error();
            dbg_err_if(!X509_STORE_add_cert(store, tmp->x509) &&
                    !tls_duplicate_in_store());
            ++certs;
        }
        if (tmp->crl)
        {
            ERR_clear_error();
            dbg_err_if(!X509_STORE_add_crl(store, tmp->crl) &&
                    !tls_duplicate_in_store());
            ++crls;
        }
    }
    dbg_err_if(!certs);
    if(crls)
        dbg_err_if(!X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK |
                    args->crlopts));
    rc = 0;
err:
    BIO_free(b);
    sk_X509_INFO_pop_free(info, X509_INFO_free);
    return rc;
}

static int tls_pem_eof(void)
{
    unsigned long e = ERR_peek_last_error();

    return ERR_GET_LIB(e) == ERR_LIB_PEM &&
        ERR_GET_REASON(e) == PEM_R_NO_START_LINE;
}

static int tls_name_cmp(const X509_NAME *const *a, const X509_NAME *const *b)
{
    return X509_NAME_cmp(*a, *b);
}

/* reads certificates from file and returns a STACK_OF(X509_NAME) with
 * the subject names found */
STACK_OF(X509_NAME) *tls_load_client_CA_file (const char *res_name)
{
    BIO *b = NULL;
    X509 *x = NULL;
    X509_NAME *xn = NULL;
    STACK_OF(X509_NAME) *ret = NULL, *sk = NULL;

    ERR_clear_error();
    dbg_return_if (!res_name, NULL);

    dbg_err_if (!(ret = sk_X509_NAME_new_null()));
    dbg_err_if (!(sk = sk_X509_NAME_new(tls_name_cmp)));
    dbg_err_if (!(b = tls_get_file_bio(res_name)));

    ERR_clear_error();
    while ((x = PEM_read_bio_X509(b, NULL, tls_no_passphrase_cb, NULL)))
    {
        dbg_err_if (!(xn = X509_NAME_dup(X509_get_subject_name(x))));
        X509_free(x);
        x = NULL;
        if (sk_X509_NAME_find(sk, xn) >= 0)
            X509_NAME_free(xn);
        else
        {
            dbg_err_if (!sk_X509_NAME_push(sk, xn));
            dbg_err_if (!sk_X509_NAME_push(ret, xn));
        }
        xn = NULL;
    }
    dbg_err_if (!tls_pem_eof() || sk_X509_NAME_num(ret) <= 0);
    sk_X509_NAME_free(sk);
    BIO_free(b);
    ERR_clear_error();
    return ret;
err:
    X509_NAME_free(xn);
    sk_X509_NAME_pop_free(ret, X509_NAME_free);
    sk_X509_NAME_free(sk);
    BIO_free(b);
    X509_free(x);
    ERR_clear_error();
    return NULL;
}

/* basically a wrapper for SSL_CTX_use_certificate() */
int tls_use_certificate_file (SSL_CTX *ctx, const char *res_name, int type)
{
    BIO *b = NULL;
    int ret = 0;
    X509 *x = NULL;

    dbg_return_if (!ctx, 0);
    dbg_return_if (!res_name, 0);
    dbg_return_if (type != SSL_FILETYPE_PEM, 0);

    dbg_goto_if (!(b = tls_get_file_bio(res_name)), end);
    dbg_goto_if (!(x = PEM_read_bio_X509(b, NULL, NULL, NULL)), end);
    ret = SSL_CTX_use_certificate(ctx, x);
    /* fall through */
end:
    if (x)
        X509_free(x);
    if (b)
        BIO_free(b);

    return ret;
}

int tls_use_crls (SSL_CTX *ctx, tls_ctx_args_t *cargs)
{
#if OPENSSL_VERSION_NUMBER >= 0x00907000L
    int count;
    BIO *b = NULL;
    X509_CRL *crl = NULL;
    X509_STORE *store;

    dbg_return_if (cargs == NULL, ~0);
    dbg_return_if (cargs->crl == NULL, ~0);

    /* get X509 STORE i.e. client certificate verify context */
    dbg_err_if ((store = SSL_CTX_get_cert_store(ctx)) == NULL);

    /* read CRL from the resource (embfs or fs) */
    dbg_err_if ((b = tls_get_file_bio(cargs->crl)) == NULL);

    ERR_clear_error();
    /* get CRLs one by one out of 'cargs->crl' */
    for (count = 0; ; count++)
    {
        crl = PEM_read_bio_X509_CRL(b, NULL, NULL, NULL);

        if (crl == NULL)
        {
            if (tls_pem_eof() && count > 0)
            {
                ERR_clear_error();
                break;
            } 
            else if (count == 0)
                warn_err("no CRL found in file \'%s\'", cargs->crl);
            else
                warn_err("bad CRL (%d) in file \'%s\'", count, cargs->crl);
        }

        /* add CRL to the verify ctx */
        dbg_err_if (!X509_STORE_add_crl(store, crl) && !tls_duplicate_in_store());
        X509_CRL_free(crl);
        crl = NULL;
    }
 
    /* say to openssl how we want to check certificate revocation status:
     * every cert in chain or just the client certificate */
    dbg_err_if (!X509_STORE_set_flags(store, cargs->crlopts));

    BIO_free(b);

    return 0;
err:
    if (b)
        BIO_free(b);
    if (crl)
        X509_CRL_free(crl);

    return ~0;
#else
    u_unused_args(ctx, cargs);
    warn("OpenSSL too old (%d): CRL configuration directives won't be honoured",
            OPENSSL_VERSION_NUMBER);
    return 0;
#endif  
}

/* wrapper for SSL_CTX_use_PrivateKey(); with 'keymgr' the key goes to a
   key manager process and the context gets a proxy (doc/KEYMGR.md) */
int tls_use_PrivateKey_file (SSL_CTX *ctx, const tls_ctx_args_t *args)
{
    int ret = 0;
    BIO *b = NULL;
    EVP_PKEY *pkey = NULL;
    embres_t *er;
    const char *res_name;

    dbg_return_if (!ctx || !args || !args->key, 0);
    res_name = args->key;

    /* a key file goes to a key manager that reads it itself: klind never
       decodes it, so no copy is left in memory the workers inherit */
    if (args->keymgr && emb_lookup(res_name, &er) != 0)
        return (tls_keyproxy_use_key_file(ctx, args) == 0);

    dbg_goto_if (!(b = tls_get_file_bio(res_name)), end);
    dbg_goto_if (!(pkey = PEM_read_bio_PrivateKey(b, NULL,
                    tls_no_passphrase_cb, NULL)), end);
    if (args->keymgr)
    {
        /* built into klind, the key is in every process's memory anyway */
        warn("key_manager: %s is embedded in klind, so every process "
                "holds it; use a key file to keep it out of the "
                "workers", res_name);
        ret = (tls_keyproxy_use_key(ctx, pkey, args) == 0);
    }
    else
        ret = SSL_CTX_use_PrivateKey(ctx, pkey);
    EVP_PKEY_free(pkey);    /* wiped: the key manager has its own copy */
    /* fall through */
end:
    if (b)
        BIO_free(b);

    return ret;
}

/* Read a file that optionally contains the server certificate in PEM
 * format, possibly followed by a sequence of CA certificates that
 * should be sent to the peer in the SSL Certificate message.  */
int tls_use_certificate_chain (SSL_CTX *ctx, const char *res_name, 
        int skipfirst, int (*cb)(char *, int, int, void *)) 
{
    BIO *b = NULL;
    X509 *x = NULL;
    int n;

    dbg_return_if (!ctx, -1);
    dbg_return_if (!res_name, -1);

    dbg_err_if (!(b = tls_get_file_bio(res_name)));

    /* optionally skip a leading server certificate */
    if (skipfirst)
    {
        dbg_err_if (!(x = PEM_read_bio_X509(b, NULL, cb, NULL)));
        X509_free(x);
        x = NULL;
    }

    /* free a perhaps already configured extra chain */
    SSL_CTX_clear_extra_chain_certs(ctx);

    /* create new extra chain by loading the certs */
    ERR_clear_error();
    n = 0;
    while ((x = PEM_read_bio_X509(b, NULL, cb, NULL))) 
    {
        dbg_err_if (!SSL_CTX_add_extra_chain_cert(ctx, x));
        x = NULL; /* ownership transferred to ctx */
        n++;
    }

    dbg_err_if(!tls_pem_eof());
    ERR_clear_error();
    BIO_free(b);

    return n;
err:
    if (b)
        BIO_free(b);
    if (x)
        X509_free(x);

    return -1;
}

#endif /* SSL_OPENSSL */
