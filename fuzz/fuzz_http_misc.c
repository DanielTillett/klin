/*
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

/* Miscellaneous HTTP/network parsers that read untrusted client or script
 * data. The first byte selects the parser:
 *   0: Range and ETag list parsing (supemb_parse_range, supemb_etag_in)
 *   1: HTTP Basic Authorization credential parsing (auth_basic)
 *   2: IP / CIDR ACL parsing and matching (acl_peer_addr, acl_parse_net, ...)
 *   3: HTTP date parsing and RFC 822 formatting (u_httpdate_to_tt, ...)
 *   4: CGI response header merging (cgi_merge_header)
 */

#include "fuzz.h"
#include <limits.h>
#include <klin/utils.h>
#include "src/libhttp/sup_emb.c"
#include "src/libhttp/auth.c"
#include "src/libhttp/acl.c"
#include "src/libhttp/sup_cgi.c"

static void fuzz_range_etag(const char *s)
{
    static const size_t sizes[] = { 0, 1, 100, SIZE_MAX };
    size_t i, first, last;

    (void) supemb_etag_in(s, "\"deadbeef\"");
    (void) supemb_etag_in(s, "W/\"deadbeef\"");
    for(i = 0; i < sizeof sizes / sizeof sizes[0]; ++i)
    {
        first = 0;
        last = 0;
        if(supemb_parse_range(s, sizes[i], &first, &last) == 0)
        {
            if(sizes[i] == 0 || first > last || last >= sizes[i])
                abort();
        }
    }
}

#ifdef SSL_OPENSSL
static void fuzz_basic_auth(const char *s)
{
    static int inited = 0;
    static http_t h;
    static vhost_t vh;
    static u_config_t *auth_cfg = NULL;

    if(!inited)
    {
        char cfg_text[] =
            "user\n"
            "{\n"
            "    name bob\n"
            "    password pbkdf2-sha256$1$aa$bb\n"
            "}\n";
        memset(&h, 0, sizeof h);
        memset(&vh, 0, sizeof vh);
        memset(h.auth_secret, 0x42, sizeof h.auth_secret);
        if(u_config_load_from_buf(cfg_text, sizeof cfg_text - 1, &auth_cfg))
            abort();
        vh.auth = auth_cfg;
        inited = 1;
    }

    (void) auth_basic(&h, &vh, s);
}
#endif

static void fuzz_acl(const char *s, size_t len)
{
    acl_addr_t ad, net;
    unsigned bits = 0;
    size_t count = 0;

    memset(&ad, 0, sizeof ad);
    memset(&net, 0, sizeof net);
    (void) acl_peer_addr(s, &ad);
    if(acl_parse_net(s, len, &net, &bits) == 0)
    {
        if(bits > 128)
            abort();
        (void) acl_in_net(&ad, &net, bits);
    }
    (void) acl_list_add(s, 1, NULL, &count);
}

static void fuzz_dates(const char *s)
{
    time_t t = 0;
    char buf[64];

    (void) u_rfc822_to_tt(s, &t);
    (void) u_rfc850_to_tt(s, &t);
    (void) u_asctime_to_tt(s, &t);
    if(u_httpdate_to_tt(s, &t) == 0)
        (void) u_tt_to_rfc822(buf, t);
}

static void fuzz_cgi_headers(char *s, size_t len)
{
    response_t *rs = NULL;
    io_t *out = NULL, *cgi_in = NULL;
    char outbuf[8192];

    if(response_create(NULL, &rs))
        abort();
    if(io_mem_create(outbuf, sizeof outbuf, 0, &out))
        abort();
    response_bind(rs, out);
    if(io_mem_create(s, len, 0, &cgi_in))
        abort();

    (void) cgi_merge_header(NULL, rs, cgi_in);

    io_free(cgi_in);
    response_free(rs);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *s;

    if(size < 1 || size > FUZZ_MAX)
        return 0;

    s = fuzz_string(data + 1, size - 1);
    switch(data[0] % 5)
    {
    case 0:
        fuzz_range_etag(s);
        break;
    case 1:
#ifdef SSL_OPENSSL
        fuzz_basic_auth(s);
#endif
        break;
    case 2:
        fuzz_acl(s, size - 1);
        break;
    case 3:
        fuzz_dates(s);
        break;
    case 4:
        fuzz_cgi_headers(s, size - 1);
        break;
    }
    free(s);
    return 0;
}
