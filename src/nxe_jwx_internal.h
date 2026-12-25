/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * nxe_jwx_internal.h - declarations shared between nxe-jwx
 *                      translation units; not part of the public API.
 */

#ifndef _NXE_JWX_INTERNAL_H_INCLUDED_
#define _NXE_JWX_INTERNAL_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>

#include <openssl/evp.h>

#include "nxe_jwx.h"


/*
 * Resolve a log pointer from a pool, tolerating a NULL pool the way
 * nxe-json does.  When `pool` is NULL the caller is in a context
 * where ngx_log_error is a no-op.
 */
static ngx_inline ngx_log_t *
nxe_jwx_log(ngx_pool_t *pool)
{
    return pool != NULL ? pool->log : NULL;
}


#define NXE_JWX_LOG_VALUE_MAX  64

/* One byte expands to at most 4 ("\\xHH"); 3 more for "...". */
#define NXE_JWX_LOG_VALUE_SIZE (NXE_JWX_LOG_VALUE_MAX * 4 + 3)


/*
 * Make a string taken from a token or a key document safe to log.
 * Everything but printable ASCII, as well as '"' and '\', is written as
 * "\xHH", so that the value can neither forge log lines nor escape the
 * quotes around it.  Only the first NXE_JWX_LOG_VALUE_MAX bytes are kept,
 * followed by "..." if any were dropped.
 * The result points into `buf`, which must hold NXE_JWX_LOG_VALUE_SIZE bytes.
 */
static ngx_inline ngx_str_t
nxe_jwx_log_value(u_char *buf, const ngx_str_t *value)
{
    static const char hex[] = "0123456789ABCDEF";
    ngx_str_t out;
    u_char *p, c;
    size_t i, n;

    n = value->len < NXE_JWX_LOG_VALUE_MAX
        ? value->len : NXE_JWX_LOG_VALUE_MAX;
    p = buf;

    for (i = 0; i < n; i++) {
        c = value->data[i];

        if (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') {
            *p++ = c;
            continue;
        }

        *p++ = '\\';
        *p++ = 'x';
        *p++ = (u_char) hex[c >> 4];
        *p++ = (u_char) hex[c & 0x0f];
    }

    if (n < value->len) {
        ngx_memcpy(p, "...", 3);
        p += 3;
    }

    out.data = buf;
    out.len = (size_t) (p - buf);

    return out;
}


/* ngx_str_t equality, empty strings compare equal regardless of data. */
static ngx_inline ngx_flag_t
nxe_jwx_str_eq(const ngx_str_t *a, const ngx_str_t *b)
{
    if (a->len != b->len) {
        return 0;
    }
    if (a->len == 0) {
        return 1;
    }
    return ngx_memcmp(a->data, b->data, a->len) == 0 ? 1 : 0;
}


/* Base64url-encode `src` into a pool-allocated `dst` (defined in nxe_jwx_jws.c). */
ngx_int_t nxe_jwx_encode_b64url(ngx_str_t *dst, const ngx_str_t *src,
    ngx_pool_t *pool);


/*
 * pem_password_cb that supplies no passphrase (defined in nxe_jwx_jws.c).
 * Every PEM read must pass it: without a callback OpenSSL prompts for the
 * passphrase of an encrypted PEM, which would block the process on its
 * terminal or stdin.
 */
int nxe_jwx_no_passphrase_cb(char *buf, int size, int rwflag, void *userdata);


/*
 * Token internals (defined in nxe_jwx_decode.c).
 *
 * The signing-input buffer is the verbatim bytes "header_b64 . payload_b64"
 * fed to EVP_DigestVerify*; the signature buffer is the base64url-decoded
 * signature.
 */

/*
 * Like nxe_jwx_decode(), but does not retain the signing input, so a
 * decrypted JWE payload is not copied into the pool.  The resulting token
 * cannot be verified.
 */
nxe_jwx_token_t *nxe_jwx_decode_secret(const ngx_str_t *token_str,
    ngx_pool_t *pool);
ngx_str_t *nxe_jwx_token_signing_input(nxe_jwx_token_t *token);
ngx_str_t *nxe_jwx_token_signature(nxe_jwx_token_t *token);
ngx_flag_t nxe_jwx_token_invalid_kid(const nxe_jwx_token_t *token);


/*
 * JWKS internals (defined in nxe_jwx_jwks.c).
 *
 * The key structure is exposed here because the verifier walks the
 * keyset directly; we keep the definition opaque to the public API
 * while letting sibling translation units inspect it.
 */

typedef enum {
    NXE_JWX_KTY_UNKNOWN = 0,
    NXE_JWX_KTY_RSA,
    NXE_JWX_KTY_EC,
    NXE_JWX_KTY_OKP,
#if (NXE_JWX_HAVE_HMAC)
    NXE_JWX_KTY_OCT,
#endif
} nxe_jwx_kty_t;


struct nxe_jwx_key_s {
    nxe_jwx_kty_t  kty;
    ngx_str_t      kid;             /* may be empty */
    ngx_str_t      alg;             /* may be empty */
    ngx_str_t      crv;             /* may be empty */

    /* RFC 7638 thumbprint, base64url.  Empty if computation failed. */
    ngx_str_t      thumbprint;

    /* Public-key handle.  NULL for oct keys. */
    EVP_PKEY      *pkey;

#if (NXE_JWX_HAVE_HMAC)
    /* Raw symmetric secret (oct keys only). */
    ngx_str_t      hmac_secret;
#endif
};


ngx_uint_t            nxe_jwx_jwks_size_internal(const nxe_jwx_jwks_t *jwks);
/*
 * 1 for a keyset from nxe_jwx_jwks_parse_enc().  The verifiers refuse such a
 * keyset and the decryptor accepts no other.
 */
ngx_flag_t            nxe_jwx_jwks_for_enc(const nxe_jwx_jwks_t *jwks);
/* 1 when the public exponent of the RSA key is one a keyset accepts */
ngx_flag_t            nxe_jwx_rsa_pkey_exponent_ok(EVP_PKEY *pkey);
struct nxe_jwx_key_s *nxe_jwx_jwks_key_at(const nxe_jwx_jwks_t *jwks,
    ngx_uint_t i);

/* Key lookup, shared by nxe_jwx_jwks_has_{kid,thumbprint} and
 * nxe_jwx_jws.c's key-selection policy. */
struct nxe_jwx_key_s *nxe_jwx_jwks_find_by_kid(const nxe_jwx_jwks_t *jwks,
    const ngx_str_t *kid);
struct nxe_jwx_key_s *nxe_jwx_jwks_find_by_thumbprint(
    const nxe_jwx_jwks_t *jwks, const ngx_str_t *thumbprint);


#endif /* _NXE_JWX_INTERNAL_H_INCLUDED_ */
