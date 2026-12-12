/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */
#include <time.h>
#include <u/libu.h>
#include <klin/klin.h>
#include <klin/context.h>
#include <klin/klog.h>
#include <klin/access.h>
#include <klin/server_ppc_cmd.h>

static inline const char *value_or_dash(const char *v)
{
    static const char dash[] = "-";

    return (v && v[0] != '\0') ? v : dash;
}

/* Keep each quoted field on one line and never truncate an escape. */
static void access_field(char *dst, size_t size, const char *value)
{
    static const char hex[] = "0123456789ABCDEF";
    const unsigned char *p = (const unsigned char *)value_or_dash(value);

    for(; *p && size > 1; ++p)
    {
        if(*p < 0x20 || *p >= 0x7f)
        {
            if(size <= 4)
                break;
            *dst++ = '\\';
            *dst++ = 'x';
            *dst++ = hex[*p >> 4];
            *dst++ = hex[*p & 15];
            size -= 4;
        } else {
            if(*p == '"' || *p == '\\')
            {
                if(size <= 2)
                    break;
                *dst++ = '\\';
                --size;
            }
            *dst++ = (char)*p;
            --size;
        }
    }
    *dst = '\0';
}

static long get_timezone(struct tm *tm)
{
#ifdef HAVE_STRUCT_TM_TM_GMTOFF
    long int off, h, m, sign;

    sign = (tm->tm_gmtoff < 0 ? -1 : 1);
    off = labs(tm->tm_gmtoff);
    h = off / 3600;
    m = (off % 3600) / 60;  /* minutes of half-hour zones, e.g. +1030 */

    return sign * (h * 100 + m);
#else
    return 0;
#endif
}

int access_log(http_t *h, u_config_t *config, request_t *rq, response_t *rs)
{
    static const char *months[] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    static const char default_prefix[] = "[access]";
    const char *fn, *value, *prefix, *addr;
    char buf[U_MAX_LOG_LENGTH], ip[128] = { '\0' };
    /* Leave space in a KLOG_LN_SZ record for the address, time and status. */
    char request[161], referer[97], agent[113];
    u_config_t *sub;
    vhost_t *vhost;
    struct timeval tv;
    struct tm tm;
    time_t now;
    int logrq, n;

    dbg_err_if(h == NULL);
    dbg_err_if(config == NULL);
    dbg_err_if(rq == NULL);
    dbg_err_if(rs == NULL);

    dbg_err_if((vhost = http_get_vhost(h, rq)) == NULL);

    /* exit if access logging is not configured */
    dbg_err_if(vhost->klog == NULL);

    fn = request_get_filename(rq);
    dbg_err_if(fn == NULL);

    logrq = 0;

    /* if the user specifies what to log */
    if(u_config_get_child_n(config, "log", 0))
    {
        for(n = 0; (sub = u_config_get_child_n(config, "log", n)) != NULL; ++n)
        {
            if((value = u_config_get_value(sub)) == NULL)
                continue;
            if(!fnmatch(value, fn, 0))
            {
                logrq++;
                break; /* log it */
            }
        }
    } else {
        /* no "log" key found, match all filenames */
        logrq++;
    }
    
    if(!logrq)
        return 0; /* don't log this request */

    /* the user specified what is NOT to be logged */
    for(n = 0; (sub = u_config_get_child_n(config, "dontlog", n)) != NULL; ++n)
    {
        if((value = u_config_get_value(sub)) == NULL)
            continue;
        if(fnmatch(value, fn, 0) == FNM_NOMATCH)
            continue;
        else 
            return 0; /* a "dontlog" item matches the filename, don't log */
    }

    gettimeofday(&tv, NULL);

    now = tv.tv_sec;
#ifdef HAVE_LOCALTIME_R
    localtime_r(&now, &tm);
#else
    tm = *localtime(&now);
#endif
    tm.tm_year += 1900;

    if((sub = u_config_get_child(config, "prefix")) == NULL || 
            (prefix = u_config_get_value(sub)) == NULL)
    {
        prefix = default_prefix;
    }

    addr = request_get_peer_addr(rq);

    access_field(request, sizeof request, request_get_client_request(rq));
    access_field(referer, sizeof referer, request_get_field_value(rq, "Referer"));
    access_field(agent, sizeof agent, request_get_field_value(rq, "User-Agent"));
    dbg_err_if(snprintf(buf, sizeof buf,
            "%s %s - - [%02d/%s/%4d:%02d:%02d:%02d %ld]"
            " \"%s\" %d %s \"%s\" \"%s\" \"-\"", 
            prefix,
            value_or_dash(u_addr_get_ip(addr, ip, sizeof ip)),
            /* date */ 
            tm.tm_mday, months[tm.tm_mon], tm.tm_year,
            /* time */ 
            tm.tm_hour, tm.tm_min, tm.tm_sec, get_timezone(&tm),
            /* uri */
            request,
            /* status */
            response_get_status(rs),
            /* bytes returned */
            value_or_dash(response_get_field_value(rs, "Content-Length")),
            /* referer and user-agent */
            referer, agent) < 0);

    /* syslog klog doesn't go through ppc */
    if(vhost->klog->type == KLOG_TYPE_SYSLOG || ctx->pipc == 0)
    {   /* syslog klog or parent context */
        if(vhost->klog)
            dbg_err_if(klog(vhost->klog, KLOG_INFO, "%s", buf));
    } else {
        /* children context */
        dbg_err_if(ctx->server == NULL);
        dbg_err_if(ctx->backend == NULL);
        dbg_err_if(server_ppc_cmd_access_log(ctx->server, ctx->backend->id, 
                    vhost->id, buf));
    }

    return 0;
err:
    return ~0;
}
