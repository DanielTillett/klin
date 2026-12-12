/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

#include "klin_conf.h"
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <ctype.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <u/libu.h>
#include <klin/os.h>
#include <klin/utils.h>

/**
 *  \addtogroup ut 
 *  \{
 */

static const char* days3[] = { 
    "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" 
};

static const char* months[] = { 
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", 
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" 
};

static int month_idx(const char *mon)
{
    int i;

    dbg_return_if (mon == NULL, -1);
    
    for(i = 0; i < 12; ++i)
        if(strcasecmp(months[i], mon) == 0)
            return i;

    return -1;
}

/* Gregorian days from civil (Howard Hinnant). Treat March as the first
 * month so leap day is last. No normalization or local timezone state. */
static int utc_time(unsigned year, int month, unsigned day, unsigned hour,
        unsigned min, unsigned sec, time_t *tp)
{
    static const unsigned mdays[] = { 31,28,31,30,31,30,31,31,30,31,30,31 };
    unsigned leap, era, yoe, doy, doe;
    int64_t seconds;
    time_t result;

    if(year == 0 || year > 9999 || month < 0 || month > 11 ||
            hour > 23 || min > 59 || sec > 59)
        return ~0;
    leap = !(year % 4) && (year % 100 || !(year % 400));
    if(!day || day > mdays[month] + (month == 1 && leap))
        return ~0;

    year -= month < 2;
    era = year / 400;
    yoe = year % 400;
    doy = (153 * (month < 2 ? month + 10 : month - 2) + 2) / 5 + day - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    seconds = ((int64_t)era * 146097 + doe - 719468) * 86400 +
        hour * 3600 + min * 60 + sec;
    result = (time_t)seconds;
    if((seconds < 0 && (time_t)-1 > 0) || (int64_t)result != seconds)
        return ~0;
    *tp = result;
    return 0;
}

/**
 * \brief   Convert an asctime(3) string to \c time_t
 *
 * Convert the asctime(3) string \p str to its \c time_t representation \p tp.
 *
 * \param   str     the string to be converted
 * \param   tp      the \c time_t conversion of \p str as a value-result 
 *                  argument
 * \return
 * - \c 0   successful
 * - \c ~0  failure
 */
int u_asctime_to_tt(const char *str, time_t *tp)
{
    enum { BUFSZ = 64 };
    char mon[4], year[5];
    unsigned day, hour, min, sec, y;
    int end = 0;

    dbg_return_if(!str || !tp || strlen(str) >= BUFSZ, ~0);
    if(sscanf(str, "%*s %3s %2u %2u:%2u:%2u %4[0-9] %n",
                mon, &day, &hour, &min, &sec, year, &end) != 6 || !end || str[end])
        return ~0;
    y = (unsigned)atoi(year);
    if(strlen(year) != 4)
        return ~0;
    return utc_time(y, month_idx(mon), day, hour, min, sec, tp);
}

/**
 * \brief   Convert an rfc850 time string to \c time_t
 *
 * Convert the rfc850 string \p str to its \c time_t representation \p tp.
 *
 * \param   str     the string to be converted
 * \param   tp      the \c time_t conversion of \p str as a value-result 
 *                  argument
 * \return
 * - \c 0   successful
 * - \c ~0  failure
 */
int u_rfc850_to_tt(const char *str, time_t *tp)
{
    enum { BUFSZ = 64 };
    char mon[4], year[5];
    unsigned day, hour, min, sec, y;
    int end = 0;

    dbg_return_if(!str || !tp || strlen(str) >= BUFSZ, ~0);
    if(sscanf(str, "%*[^,], %2u-%3[^-]-%4[0-9] %2u:%2u:%2u GMT %n",
                &day, mon, year, &hour, &min, &sec, &end) != 6 || !end || str[end])
        return ~0;
    y = (unsigned)atoi(year);
    /* Obsolete HTTP dates use two digits. Pick the most recent year
       with those digits at most 50 years in the future (RFC 9110). */
    if(strlen(year) == 2)
    {
        time_t now = time(NULL);
        struct tm tm;
        unsigned latest;
#ifdef OS_WIN
        struct tm *utc = gmtime(&now);
        if(!utc)
            return ~0;
        tm = *utc;
#else
        if(!gmtime_r(&now, &tm))
            return ~0;
#endif
        latest = (unsigned)(tm.tm_year + 1900 + 50);
        y += latest / 100 * 100;
        if(y > latest)
            y -= 100;
    } else if(strlen(year) != 4)
        return ~0;
    return utc_time(y, month_idx(mon), day, hour, min, sec, tp);
}

/**
 * \brief   Convert an rfc822 time string to \c time_t
 *
 * Convert the rfc822 string \p str to its \c time_t representation \p tp.
 *
 * \param   str     the string to be converted
 * \param   tp      the \c time_t conversion of \p str as a value-result 
 *                  argument
 * \return
 * - \c 0   successful
 * - \c ~0  failure
 */
int u_rfc822_to_tt(const char *str, time_t *tp)
{
    enum { BUFSZ = 64 };
    char mon[4], year[5];
    unsigned day, hour, min, sec, y;
    int end = 0;

    dbg_return_if(!str || !tp || strlen(str) >= BUFSZ, ~0);
    if(sscanf(str, "%*[^,], %2u %3s %4[0-9] %2u:%2u:%2u GMT %n",
                &day, mon, year, &hour, &min, &sec, &end) != 6 || !end || str[end])
        return ~0;
    y = (unsigned)atoi(year);
    if(strlen(year) != 4)
        return ~0;
    return utc_time(y, month_idx(mon), day, hour, min, sec, tp);
}

/**
 * \brief   Convert an HTTP time string to \c time_t
 *
 * Convert the HTTP time string \p str to its \c time_t representation \p tp.
 *
 * \param   str     the string to be converted
 * \param   tp      the \c time_t conversion of \p str as a value-result 
 *                  argument
 * \return
 * - \c 0   successful
 * - \c ~0  failure
 */
int u_httpdate_to_tt(const char *str, time_t *tp)
{
    dbg_return_if (str == NULL, ~0);
    dbg_return_if (tp == NULL, ~0);
    dbg_return_if (strlen(str) < 4, ~0);

    if(str[3] == ',')
        return u_rfc822_to_tt(str, tp);
    else if(str[3] == ' ')
        return u_asctime_to_tt(str, tp);

    return u_rfc850_to_tt(str, tp);
}

/**
 * \brief   Convert a \c time_t value to a rfc822 time string
 *
 * Convert the \c time_t value \p ts to a rfc822 time string
 *
 * \param   dst     placeholder for the rfc822 time string.  The buffer,
 *                  of at least RFC822_DATE_BUFSZ bytes, must be preallocated
 *                  by the caller.
 * \param   ts      the \c time_t value to be converted
 *
 * \return
 * - \c 0   successful
 * - \c ~0  failure
 */
int u_tt_to_rfc822(char dst[RFC822_DATE_BUFSZ], time_t ts)
{
    /* Each worker serves one request at a time. Keep room for both the
       current second and a file's modification time. */
    static struct {
        time_t ts;
        int valid;
        char str[RFC822_DATE_BUFSZ];
    } cache[2];
    static unsigned next_slot;
    unsigned i;
    struct tm tm;

    dbg_return_if (dst == NULL, ~0);

    for(i = 0; i < 2; ++i)
        if(cache[i].valid && cache[i].ts == ts)
        {
            memcpy(dst, cache[i].str, RFC822_DATE_BUFSZ);
            return 0;
        }

#ifdef OS_WIN
    {
        struct tm *utc = gmtime(&ts);
        dbg_err_if(utc == NULL);
        tm = *utc;
    }
#else
    dbg_err_if(gmtime_r(&ts, &tm) == NULL);
#endif

    dbg_err_if(tm.tm_wday > 6 || tm.tm_wday < 0);
    dbg_err_if(tm.tm_mon > 11 || tm.tm_mon < 0);

    i = next_slot;
    cache[i].valid = 0;
    dbg_err_if(u_snprintf(cache[i].str, RFC822_DATE_BUFSZ,
                "%s, %02u %s %02u %02u:%02u:%02u GMT",
                days3[tm.tm_wday], 
                tm.tm_mday, months[tm.tm_mon], tm.tm_year + 1900, 
                tm.tm_hour, tm.tm_min, tm.tm_sec));

    cache[i].ts = ts;
    cache[i].valid = 1;
    next_slot = 1 - i;
    memcpy(dst, cache[i].str, RFC822_DATE_BUFSZ);

    return 0;
err:
    return ~0;
}

/**
 *  \}
 */
