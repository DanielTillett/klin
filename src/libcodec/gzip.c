/*
 * Copyright (c) 2005-2012 by KoanLogic s.r.l. <http://www.koanlogic.com>
 * Copyright (c) 2026 Daniel Tillett
 * All rights reserved.
 *
 * This file is part of Klin (derived from KLone), and as such it is subject to the license stated
 * in the LICENSE file which you have received as part of this distribution.
 */

#include "klin_conf.h"
#include <limits.h>
#include <u/libu.h>
#include <klin/codec.h>
#include <klin/cgzip.h>
#include <klin/utils.h>

#define ZLIB_CONST  /* const next_in */
#include <zlib.h>

enum { GZIP_MAX_INFLATE = 64 * 1024 * 1024 };

struct codec_gzip_s
{
    codec_t codec;              /* parent structure block           */
    int action;                 /* GZIP_COMPRESS or GZIP_UNCOMPRESS */
    int err;                    /* last error code                  */
    size_t remaining;           /* decompressed bytes still allowed */
    z_stream zstr;              /* zlib internal structure          */
    int (*op)(z_streamp, int);  /* inflate or deflate               */
    int (*opEnd)(z_streamp);    /* inflateEnd or deflateEnd         */
    char dummy;                 /* ZLIB < 1.2 workaround dummy byte */
};

typedef struct codec_gzip_s codec_gzip_t;

/* zlib's counts are uInt, even on 64-bit hosts. Allow one probe byte
 * beyond the budget so a trailer alone can still finish the stream. */
static uInt gzip_output(codec_gzip_t *iz, char *dst, size_t size)
{
    if(iz->action == GZIP_UNCOMPRESS)
        size = U_MIN(size, iz->remaining + 1);
    iz->zstr.next_out = (Bytef *)dst;
    iz->zstr.avail_out = (uInt) U_MIN(size, UINT_MAX);
    return iz->zstr.avail_out;
}

static int gzip_written(codec_gzip_t *iz, uInt offered, size_t *dcount)
{
    *dcount = offered - iz->zstr.avail_out;
    if(iz->action == GZIP_UNCOMPRESS)
    {
        if(*dcount > iz->remaining)
        {
            *dcount = 0;
            iz->remaining = 0;
            iz->err = Z_DATA_ERROR;
            return ~0;
        }
        iz->remaining -= *dcount;
    }
    return 0;
}

static ssize_t gzip_flush(codec_t *codec, char *dst, size_t *dcount)
{
    codec_gzip_t *iz;
    uInt offered;

    dbg_return_if (codec == NULL, -1);
    dbg_return_if (dst == NULL, -1);
    dbg_return_if (dcount == NULL, -1);

    iz = (codec_gzip_t*)codec;
    
    dbg_err_if(iz->err < 0);
    iz->zstr.next_in = Z_NULL;
    iz->zstr.avail_in = 0;

#if !defined(ZLIB_VERNUM) || ZLIB_VERNUM < 0x1200
    /* zlib < 1.2.0 workaround: push a dummy byte at the end of the 
       stream when inflating (see zlib ChangeLog) */
    if(iz->action == GZIP_UNCOMPRESS && iz->dummy == 0)
    { 
        iz->zstr.next_in = &iz->dummy; /* dummy byte */
        iz->zstr.avail_in = 1; 
        iz->dummy++;
    }
#endif

    offered = gzip_output(iz, dst, *dcount);

    /* should be Z_STREAM_END while uncompressing */
    if(iz->err != Z_STREAM_END)
    {
        iz->err = iz->op(&iz->zstr, 
            iz->action == GZIP_COMPRESS ? Z_FINISH : Z_NO_FLUSH);
        dbg_err_if(iz->err != Z_OK && iz->err != Z_STREAM_END);
    } 

    dbg_err_if(gzip_written(iz, offered, dcount));

    return iz->err == Z_STREAM_END && *dcount == 0 ? 
        CODEC_FLUSH_COMPLETE : CODEC_FLUSH_CHUNK;
err:
    u_dbg("%s", zError(iz->err));
    return -1;
}

static ssize_t gzip_transform(codec_t *codec, char *dst, size_t *dcount, 
        const char *src, size_t src_sz)
{
    codec_gzip_t *iz;
    uInt offered, input;
 
    dbg_return_if (codec == NULL, -1);
    dbg_return_if (src == NULL, -1);
    dbg_return_if (dst == NULL, -1); 
    dbg_return_if (dcount == NULL || *dcount == 0, -1);
    dbg_return_if (src_sz == 0, -1);

    iz = (codec_gzip_t*)codec;
    
    dbg_err_if(iz->err < 0);
    offered = gzip_output(iz, dst, *dcount);
    input = (uInt) U_MIN(src_sz, UINT_MAX);
    iz->zstr.next_in = (const Bytef *)src;
    iz->zstr.avail_in = input;

    iz->err = iz->op(&iz->zstr, Z_NO_FLUSH);
    dbg_err_if(iz->err != Z_OK && iz->err != Z_STREAM_END);

    dbg_err_if(gzip_written(iz, offered, dcount));

    return input - iz->zstr.avail_in;
err:
    u_dbg("%s", zError(iz->err));
    return -1;
}

static int gzip_free(codec_t *codec)
{
    codec_gzip_t *iz;
    int err;

    nop_return_if (codec == NULL, 0);
    
    iz = (codec_gzip_t*)codec;
    err = iz->opEnd(&iz->zstr);
    U_FREE(iz);
    dbg_err_if(err != Z_OK);

    return 0;
err:
    u_dbg("%s", zError(err));
    return ~0;
}

/**
 *  \addtogroup filters
 *  \{
 */

/**
 * \brief   Create a cipher \c codec_t object 
 *  
 * Create a gzip \c codec_t object at \p *piz suitable for compression or
 * decompression (depending on \p op).  
 *  
 * \param   op      one of \c GZIP_COMPRESS or \c GZIP_UNCOMPRESS
 * \param   piz     the created codec as a value-result arguement
 *  
 * \return \c 0 on success, \c ~0 otherwise
 */
int codec_gzip_create(int op, codec_t **piz)
{
    enum { DEFLATE_WBITS = 13, DEFLATE_MEM_LEVEL = 6 };
    codec_gzip_t *iz = NULL;

    dbg_return_if (piz == NULL, ~0);

    iz = u_zalloc(sizeof(codec_gzip_t));
    dbg_err_if(iz == NULL);

    iz->codec.transform = gzip_transform;
    iz->codec.flush = gzip_flush;
    iz->codec.free = gzip_free;

    /* the action is compress or uncompress; the zlib formats differ only
       in the window bits (negative: raw deflate, no header) */
    switch(op)
    {
    case GZIP_COMPRESS:
    case ZLIB_COMPRESS:
        iz->action = GZIP_COMPRESS;
        iz->op = deflate;
        iz->opEnd = deflateEnd;
        dbg_err_if(deflateInit2(&iz->zstr, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
                    op == ZLIB_COMPRESS ? DEFLATE_WBITS : -DEFLATE_WBITS,
                    DEFLATE_MEM_LEVEL, Z_DEFAULT_STRATEGY) != Z_OK);
        break;
    case GZIP_UNCOMPRESS:
    case ZLIB_UNCOMPRESS:
        iz->action = GZIP_UNCOMPRESS;
        iz->remaining = GZIP_MAX_INFLATE;
        iz->op = inflate;
        iz->opEnd = inflateEnd;
        dbg_err_if(inflateInit2(&iz->zstr,
                    op == ZLIB_UNCOMPRESS ? MAX_WBITS : -MAX_WBITS) != Z_OK);
        break;
    default:
        dbg_err_if("bad gzip op");
    }

    *piz = (codec_t*)iz;

    return 0;
err:
    U_FREE(iz);
    return ~0;
}

/**
 *  \}
 */
