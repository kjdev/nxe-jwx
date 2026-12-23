/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * ngx_stub.c - implementation of the minimal nginx stub used by
 * nxe-jwx unit tests.  All allocations are tracked so ngx_destroy_pool
 * can release them at teardown.
 */

#include "ngx_stub.h"

#include <stdlib.h>


ngx_pool_t *
ngx_create_pool(size_t size, ngx_log_t *log)
{
    ngx_pool_t *pool;

    (void) size;

    pool = malloc(sizeof(ngx_pool_t));
    if (pool == NULL) {
        return NULL;
    }

    pool->large = NULL;
    pool->cleanup = NULL;
    pool->log = log;

    return pool;
}


void
ngx_destroy_pool(ngx_pool_t *pool)
{
    ngx_pool_large_t *l, *next;
    ngx_pool_cleanup_t *c, *cnext;

    if (pool == NULL) {
        return;
    }

    /* Run cleanup handlers in LIFO order, like nginx core. */
    for (c = pool->cleanup; c != NULL; c = cnext) {
        cnext = c->next;
        if (c->handler != NULL) {
            c->handler(c->data);
        }
        free(c);
    }

    for (l = pool->large; l != NULL; l = next) {
        next = l->next;
        free(l->alloc);
        free(l);
    }

    free(pool);
}


ngx_pool_cleanup_t *
ngx_pool_cleanup_add(ngx_pool_t *pool, size_t size)
{
    ngx_pool_cleanup_t *c;

    if (pool == NULL) {
        return NULL;
    }

    c = malloc(sizeof(ngx_pool_cleanup_t));
    if (c == NULL) {
        return NULL;
    }

    if (size > 0) {
        c->data = malloc(size);
        if (c->data == NULL) {
            free(c);
            return NULL;
        }
    } else {
        c->data = NULL;
    }

    c->handler = NULL;
    c->next = pool->cleanup;
    pool->cleanup = c;

    return c;
}


static int
ngx_stub_b64url_char(u_char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}


/*
 * base64url decoder.  Tolerates missing or trailing '=' padding and
 * the URL-safe '-' / '_' alphabet.  Rejects any other byte.
 */
ngx_int_t
ngx_decode_base64url(ngx_str_t *dst, ngx_str_t *src)
{
    size_t i;
    int v;
    u_char *out;
    int bits = 0;
    unsigned int buf = 0;    /* high bits are shifted out on purpose */

    out = dst->data;
    dst->len = 0;

    for (i = 0; i < src->len; i++) {
        u_char ch = src->data[i];
        if (ch == '=') {
            continue;
        }
        v = ngx_stub_b64url_char(ch);
        if (v < 0) {
            return NGX_ERROR;
        }
        buf = (buf << 6) | (unsigned int) v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            *out++ = (u_char) ((buf >> bits) & 0xff);
        }
    }

    dst->len = (size_t) (out - dst->data);
    return NGX_OK;
}


/*
 * base64url encoder.  URL-safe alphabet, no '=' padding -- matches the
 * production ngx_encode_base64url (basis64url, padding disabled), which
 * is the form JWS compact serialization expects.
 */
void
ngx_encode_base64url(ngx_str_t *dst, ngx_str_t *src)
{
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    u_char *s = src->data;
    u_char *d = dst->data;
    size_t len = src->len;

    while (len >= 3) {
        *d++ = (u_char) alphabet[s[0] >> 2];
        *d++ = (u_char) alphabet[((s[0] & 0x03) << 4) | (s[1] >> 4)];
        *d++ = (u_char) alphabet[((s[1] & 0x0f) << 2) | (s[2] >> 6)];
        *d++ = (u_char) alphabet[s[2] & 0x3f];
        s += 3;
        len -= 3;
    }

    if (len) {
        *d++ = (u_char) alphabet[s[0] >> 2];
        if (len == 1) {
            *d++ = (u_char) alphabet[(s[0] & 0x03) << 4];
        } else {
            *d++ = (u_char) alphabet[((s[0] & 0x03) << 4) | (s[1] >> 4)];
            *d++ = (u_char) alphabet[(s[1] & 0x0f) << 2];
        }
    }

    dst->len = (size_t) (d - dst->data);
}


void *
ngx_palloc(ngx_pool_t *pool, size_t size)
{
    void *p;
    ngx_pool_large_t *large;

    p = malloc(size);
    if (p == NULL) {
        return NULL;
    }

    large = malloc(sizeof(ngx_pool_large_t));
    if (large == NULL) {
        free(p);
        return NULL;
    }

    large->alloc = p;
    large->next = pool->large;
    pool->large = large;

    return p;
}


void *
ngx_pnalloc(ngx_pool_t *pool, size_t size)
{
    return ngx_palloc(pool, size);
}


void *
ngx_pcalloc(ngx_pool_t *pool, size_t size)
{
    void *p;

    p = ngx_palloc(pool, size);
    if (p != NULL) {
        ngx_memzero(p, size);
    }

    return p;
}


ngx_int_t
ngx_pfree(ngx_pool_t *pool, void *p)
{
    ngx_pool_large_t *l, **prev;

    if (pool == NULL) {
        return NGX_ERROR;
    }

    prev = &pool->large;
    for (l = pool->large; l != NULL; l = l->next) {
        if (l->alloc == p) {
            *prev = l->next;
            free(l->alloc);
            free(l);
            return NGX_OK;
        }
        prev = &l->next;
    }

    return NGX_ERROR;
}
