/*
 * Copyright (c) 2026 Daniel Tillett
 * This file is part of Klin. See the LICENSE file for licensing terms.
 */

#ifndef KLIN_FIELD_INTERNAL_H
#define KLIN_FIELD_INTERNAL_H

#include <klin/field.h>

/* RFC 9110 tchar, indexed by unsigned byte. The rest are zero. */
static const unsigned char field_tchar[256] = {
    /* 00-1f */ 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
                0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    /* 20-2f */ 0,1,0,1,1,1,1,1,0,0,1,1,0,1,1,0,
    /* 30-3f */ 1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0,
    /* 40-4f */ 0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    /* 50-5f */ 1,1,1,1,1,1,1,1,1,1,1,0,0,0,1,1,
    /* 60-6f */ 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,
    /* 70-7f */ 1,1,1,1,1,1,1,1,1,1,1,0,1,0,1,0
};

/* Internal only. The caller has validated both spans. */
int field_store(field_t *f, const char *name, size_t nlen,
        const char *value, size_t vlen);

#endif
