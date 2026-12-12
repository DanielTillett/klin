/* Copyright (c) 2026 Daniel Tillett. Part of Klin; see the LICENSE file. */

/* Byte-oriented fnmatch for platforms without a system implementation. */
#include <u/missing/fnmatch.h>
#include <ctype.h>
#include <string.h>

static unsigned char match_fold(unsigned char c, int flags)
{
    return (flags & FNM_CASEFOLD) ? (unsigned char) tolower(c) : c;
}

/* Return the first byte after a POSIX character class, or NULL if this
 * isn't a class. Each lookahead is bounded by a fixed class name. */
static const unsigned char *match_class(const unsigned char *p,
        unsigned char c, int flags, int *matched)
{
    static const struct {
        const char *name;
        int (*test)(int);
    } classes[] = {
        { "alnum:]", isalnum }, { "alpha:]", isalpha }, { "blank:]", isblank },
        { "cntrl:]", iscntrl }, { "digit:]", isdigit }, { "graph:]", isgraph },
        { "lower:]", islower }, { "print:]", isprint }, { "punct:]", ispunct },
        { "space:]", isspace }, { "upper:]", isupper }, { "xdigit:]", isxdigit }
    };
    size_t i;

    for(i = 0; i < sizeof classes / sizeof classes[0]; ++i)
    {
        size_t n = strlen(classes[i].name);
        if(!strncmp((const char *) p, classes[i].name, n))
        {
            if(classes[i].test(c) || ((flags & FNM_CASEFOLD) &&
                    (classes[i].test == isupper || classes[i].test == islower) &&
                    isalpha(c)))
                *matched = 1;
            return p + n;
        }
    }
    return NULL;
}

/* Parse through the closing ']' even after a hit. A ']' in the first
 * position is literal. An unclosed '[' is itself a literal. */
static int match_bracket(const unsigned char **pattern, unsigned char c, int flags)
{
    const unsigned char *p = *pattern + 1, *after;
    int negate = *p == '!' || *p == '^', matched = 0;
    unsigned char lo, hi, test = match_fold(c, flags);

    if(negate)
        ++p;
    do
    {
        if(!*p)
            return -1;
        if(p[0] == '[' && p[1] == ':' &&
                (after = match_class(p + 2, c, flags, &matched)) != NULL)
        {
            p = after;
            continue;
        }
        if(*p == '\\' && !(flags & FNM_NOESCAPE) && p[1])
            ++p;
        lo = hi = match_fold(*p++, flags);
        if(*p == '-' && p[1] && p[1] != ']')
        {
            ++p;
            if(*p == '\\' && !(flags & FNM_NOESCAPE) && p[1])
                ++p;
            hi = match_fold(*p++, flags);
        }
        if(lo <= test && test <= hi)
            matched = 1;
    } while(*p != ']');

    *pattern = p + 1;
    return matched != negate;
}

/* Only the latest star needs to grow. Each retry consumes one more byte
 * and rescans at most the pattern, for O(N*M) time and O(1) space. */
int fnmatch(const char *pattern, const char *string, int flags)
{
    const unsigned char *p = (const unsigned char *) pattern;
    const unsigned char *start = (const unsigned char *) string, *s = start;
    const unsigned char *retry = NULL, *star_end = NULL, *unclosed = NULL;
    int pathname = flags & FNM_PATHNAME;

    while(*s)
    {
        int slash = pathname && *s == '/';
        int period = (flags & FNM_PERIOD) && *s == '.' &&
                (s == start || (pathname && s[-1] == '/'));
        int matched;

        if(*p == '*')
        {
            if(period)
                return FNM_NOMATCH;
            retry = ++p;
            star_end = s;
            continue;
        }
        if(!*p && (flags & FNM_LEADING_DIR) && *s == '/')
            return 0;
        if(*p == '?')
        {
            matched = !slash && !period;
            ++p;
        }
        else if(*p == '[' && (!unclosed || p < unclosed))
        {
            matched = match_bracket(&p, *s, flags);
            if(matched < 0)
            {
                /* Avoid rescanning a suffix full of unmatched '[' bytes. */
                unclosed = p++;
                matched = *s == '[';
            }
            matched = matched && !slash && !period;
        }
        else
        {
            if(*p == '\\' && !(flags & FNM_NOESCAPE))
                ++p;
            matched = *p && match_fold(*p, flags) == match_fold(*s, flags);
            if(matched)
                ++p;
        }
        if(matched)
        {
            if(slash)
                retry = NULL;
            ++s;
        }
        else if(retry && !(pathname && *star_end == '/'))
        {
            p = retry;
            s = ++star_end;
        }
        else
            return FNM_NOMATCH;
    }
    while(*p == '*')
        ++p;
    return *p ? FNM_NOMATCH : 0;
}
