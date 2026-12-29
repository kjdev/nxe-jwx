/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * nxe_jwx_jwe.c - JWE (RFC 7516) compact-serialization decryption.
 *
 * Supports OpenSSL 1.1.x and 3.0+ using only the EVP interfaces that
 * exist in both.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include "nxe_jwx_internal.h"
#include "nxe_jwx_jwe.h"


#define NXE_JWX_JWE_SEGMENTS    5
#define NXE_JWX_JWE_MAX_CEK     64


typedef enum {
    JWE_ALG_DIR = 0,
    JWE_ALG_KW,
    JWE_ALG_GCMKW,
    JWE_ALG_OAEP
} jwe_alg_type_t;


typedef struct {
    const char       *name;
    jwe_alg_type_t    type;
    size_t            key_len;          /* KW / GCMKW key size */
    const EVP_CIPHER *(*cipher)(void);  /* KW / GCMKW */
    const EVP_MD     *(*md)(void);      /* RSA-OAEP (also MGF1) */
} jwe_alg_t;


typedef struct {
    const char       *name;
    ngx_flag_t        cbc;
    size_t            cek_len;
    size_t            iv_len;
    size_t            tag_len;
    const EVP_CIPHER *(*cipher)(void);
    const EVP_MD     *(*md)(void);      /* CBC-HS only */
} jwe_enc_t;


static const jwe_alg_t jwe_algs[] = {
#if (NXE_JWX_HAVE_HMAC)
    { "dir",          JWE_ALG_DIR,   0,  NULL,               NULL },
    { "A128KW",       JWE_ALG_KW,    16, EVP_aes_128_wrap,   NULL },
    { "A192KW",       JWE_ALG_KW,    24, EVP_aes_192_wrap,   NULL },
    { "A256KW",       JWE_ALG_KW,    32, EVP_aes_256_wrap,   NULL },
    { "A128GCMKW",    JWE_ALG_GCMKW, 16, EVP_aes_128_gcm,    NULL },
    { "A192GCMKW",    JWE_ALG_GCMKW, 24, EVP_aes_192_gcm,    NULL },
    { "A256GCMKW",    JWE_ALG_GCMKW, 32, EVP_aes_256_gcm,    NULL },
#endif
    { "RSA-OAEP",     JWE_ALG_OAEP,  0,  NULL,               EVP_sha1 },
    { "RSA-OAEP-256", JWE_ALG_OAEP,  0,  NULL,               EVP_sha256 },
    { "RSA-OAEP-384", JWE_ALG_OAEP,  0,  NULL,               EVP_sha384 },
    { "RSA-OAEP-512", JWE_ALG_OAEP,  0,  NULL,               EVP_sha512 },
};

static const jwe_enc_t jwe_encs[] = {
    { "A128GCM",       0, 16, 12, 16, EVP_aes_128_gcm, NULL },
    { "A192GCM",       0, 24, 12, 16, EVP_aes_192_gcm, NULL },
    { "A256GCM",       0, 32, 12, 16, EVP_aes_256_gcm, NULL },
    { "A128CBC-HS256", 1, 32, 16, 16, EVP_aes_128_cbc, EVP_sha256 },
    { "A192CBC-HS384", 1, 48, 16, 24, EVP_aes_192_cbc, EVP_sha384 },
    { "A256CBC-HS512", 1, 64, 16, 32, EVP_aes_256_cbc, EVP_sha512 },
};


typedef struct {
    const jwe_alg_t *alg;
    const jwe_enc_t *enc;
    ngx_str_t        kid;
    ngx_str_t        aad;       /* protected header, base64url as sent */
    ngx_str_t        ek;
    ngx_str_t        iv;
    ngx_str_t        ct;
    ngx_str_t        tag;
    ngx_str_t        hdr_iv;    /* "iv" header, GCMKW only */
    ngx_str_t        hdr_tag;   /* "tag" header, GCMKW only */
} jwe_token_t;


static ngx_int_t
jwe_b64d(ngx_str_t *dst, const u_char *data, size_t len, ngx_pool_t *pool)
{
    ngx_str_t src;
    size_t i;

    dst->len = 0;
    dst->data = ngx_pnalloc(pool, ngx_base64_decoded_length(len) + 1);
    if (dst->data == NULL) {
        return NGX_ERROR;
    }
    if (len == 0) {
        return NGX_OK;
    }
    /* RFC 7516 2: no padding; ngx_decode_base64url stops at the first '=' */
    if (len % 4 == 1) {
        return NGX_DECLINED;
    }
    for (i = 0; i < len; i++) {
        u_char c = data[i];

        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9') || c == '-' || c == '_'))
        {
            return NGX_DECLINED;
        }
    }
    src.data = (u_char *) data;
    src.len = len;
    if (ngx_decode_base64url(dst, &src) != NGX_OK) {
        return NGX_DECLINED;
    }
    return NGX_OK;
}


static ngx_int_t
jwe_header_b64(nxe_json_t *hdr, const char *name, ngx_str_t *out,
    ngx_pool_t *pool)
{
    ngx_str_t s;
    ngx_int_t rc;

    rc = nxe_json_object_get_string(hdr, name, &s, pool);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (rc != NGX_OK || s.len == 0) {
        return NGX_DECLINED;
    }
    return jwe_b64d(out, s.data, s.len, pool);
}


static ngx_int_t
jwe_parse(const ngx_str_t *token, ngx_pool_t *pool, jwe_token_t *jt)
{
    ngx_log_t *log = nxe_jwx_log(pool);
    const u_char *seg[NXE_JWX_JWE_SEGMENTS];
    size_t seglen[NXE_JWX_JWE_SEGMENTS];
    const u_char *p, *end, *start;
    ngx_uint_t n = 0, i;
    ngx_str_t hdr_raw, alg_s, enc_s, kid_s;
    nxe_json_t *hdr;
    ngx_int_t rc;

    if (token == NULL || token->data == NULL || token->len == 0
        || token->len > NXE_JWX_MAX_JWT_SIZE)
    {
        ngx_log_error(NGX_LOG_DEBUG, log, 0,
                      "nxe_jwx: jwe: bad token size");
        return NGX_DECLINED;
    }

    start = p = token->data;
    end = token->data + token->len;
    for (;; p++) {
        if (p == end || *p == '.') {
            if (n >= NXE_JWX_JWE_SEGMENTS) {
                return NGX_DECLINED;
            }
            seg[n] = start;
            seglen[n] = (size_t) (p - start);
            n++;
            /* stop here so that no pointer past end is ever formed */
            if (p == end) {
                break;
            }
            start = p + 1;
        }
    }
    if (n != NXE_JWX_JWE_SEGMENTS) {
        ngx_log_error(NGX_LOG_DEBUG, log, 0,
                      "nxe_jwx: jwe: expected 5 segments");
        return NGX_DECLINED;
    }
    /*
     * header, iv and tag are mandatory.  The ciphertext may be empty for
     * AES-GCM (empty plaintext); CBC-HS rejects it in content decryption.
     */
    if (seglen[0] == 0 || seglen[0] > NXE_JWX_MAX_JWT_HEADER
        || seglen[2] == 0 || seglen[4] == 0)
    {
        return NGX_DECLINED;
    }

    jt->aad.data = (u_char *) seg[0];
    jt->aad.len = seglen[0];

    rc = jwe_b64d(&hdr_raw, seg[0], seglen[0], pool);
    if (rc != NGX_OK) {
        return rc;
    }

    /* No pool: keeps nxe-json from logging the input. */
    hdr = nxe_json_parse_untrusted(&hdr_raw, NULL);
    if (hdr == NULL) {
        ngx_log_error(NGX_LOG_DEBUG, log, 0,
                      "nxe_jwx: jwe: failed to parse JWE header as JSON "
                      "within nxe-json limits");
        return NGX_DECLINED;
    }
    if (nxe_json_type(hdr) != NXE_JSON_OBJECT) {
        nxe_json_free(hdr);
        return NGX_DECLINED;
    }

    rc = NGX_DECLINED;

    if (nxe_json_object_get(hdr, "zip") != NULL
        || nxe_json_object_get(hdr, "crit") != NULL)
    {
        ngx_log_error(NGX_LOG_DEBUG, log, 0,
                      "nxe_jwx: jwe: zip/crit not supported");
        goto done;
    }

    rc = nxe_json_object_get_string(hdr, "alg", &alg_s, pool);
    if (rc == NGX_OK) {
        rc = nxe_json_object_get_string(hdr, "enc", &enc_s, pool);
    }
    if (rc != NGX_OK) {
        rc = (rc == NGX_ERROR) ? NGX_ERROR : NGX_DECLINED;
        goto done;
    }

    for (i = 0; i < sizeof(jwe_algs) / sizeof(jwe_algs[0]); i++) {
        if (ngx_strlen(jwe_algs[i].name) == alg_s.len
            && ngx_memcmp(jwe_algs[i].name, alg_s.data, alg_s.len) == 0)
        {
            jt->alg = &jwe_algs[i];
            break;
        }
    }
    for (i = 0; i < sizeof(jwe_encs) / sizeof(jwe_encs[0]); i++) {
        if (ngx_strlen(jwe_encs[i].name) == enc_s.len
            && ngx_memcmp(jwe_encs[i].name, enc_s.data, enc_s.len) == 0)
        {
            jt->enc = &jwe_encs[i];
            break;
        }
    }
    if (jt->alg == NULL || jt->enc == NULL) {
        ngx_log_error(NGX_LOG_DEBUG, log, 0,
                      "nxe_jwx: jwe: unsupported alg/enc");
        rc = NGX_DECLINED;
        goto done;
    }

    if (nxe_json_object_get(hdr, "kid") != NULL) {
        rc = nxe_json_object_get_string(hdr, "kid", &kid_s, pool);
        if (rc != NGX_OK || kid_s.len == 0) {
            rc = (rc == NGX_ERROR) ? NGX_ERROR : NGX_DECLINED;
            goto done;
        }
        jt->kid = kid_s;
    }

    if (jt->alg->type == JWE_ALG_GCMKW) {
        rc = jwe_header_b64(hdr, "iv", &jt->hdr_iv, pool);
        if (rc == NGX_OK) {
            rc = jwe_header_b64(hdr, "tag", &jt->hdr_tag, pool);
        }
        if (rc != NGX_OK) {
            goto done;
        }
        if (jt->hdr_iv.len != 12 || jt->hdr_tag.len != 16) {
            rc = NGX_DECLINED;
            goto done;
        }
    }

    rc = jwe_b64d(&jt->ek, seg[1], seglen[1], pool);
    if (rc == NGX_OK) {
        rc = jwe_b64d(&jt->iv, seg[2], seglen[2], pool);
    }
    if (rc == NGX_OK) {
        rc = jwe_b64d(&jt->ct, seg[3], seglen[3], pool);
    }
    if (rc == NGX_OK) {
        rc = jwe_b64d(&jt->tag, seg[4], seglen[4], pool);
    }
    if (rc != NGX_OK) {
        goto done;
    }

    if (jt->iv.len != jt->enc->iv_len || jt->tag.len != jt->enc->tag_len) {
        ngx_log_error(NGX_LOG_DEBUG, log, 0,
                      "nxe_jwx: jwe: bad iv/tag length");
        rc = NGX_DECLINED;
        goto done;
    }
    if (jt->alg->type == JWE_ALG_DIR && jt->ek.len != 0) {
        rc = NGX_DECLINED;
        goto done;
    }
    if (jt->alg->type != JWE_ALG_DIR && jt->ek.len == 0) {
        rc = NGX_DECLINED;
        goto done;
    }

    rc = NGX_OK;

done:
    nxe_json_free(hdr);
    return rc;
}


/*
 * AES-GCM decrypt with tag check.  Returns NGX_OK on success, NGX_DECLINED
 * on authentication failure, NGX_ERROR on allocation failure.
 */
static ngx_int_t
jwe_gcm_decrypt(const EVP_CIPHER *cipher, const u_char *key,
    const u_char *iv, size_t iv_len, const u_char *aad, size_t aad_len,
    const u_char *in, size_t in_len, const u_char *tag, size_t tag_len,
    u_char *out)
{
    EVP_CIPHER_CTX *ctx;
    int l = 0, l2 = 0;
    ngx_int_t ok = NGX_DECLINED;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return NGX_ERROR;
    }
    /* key and IV sizes are validated by the caller, so an init failure is
     * an internal (allocation) error rather than a bad token */
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) {
        ok = NGX_ERROR;
        goto done;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int) iv_len,
                            NULL) != 1)
    {
        goto done;
    }
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        ok = NGX_ERROR;
        goto done;
    }
    if (aad_len > 0
        && EVP_DecryptUpdate(ctx, NULL, &l, aad, (int) aad_len) != 1)
    {
        goto done;
    }
    /* the AAD update reports the AAD length; the output offset restarts */
    l = 0;
    if (in_len > 0
        && EVP_DecryptUpdate(ctx, out, &l, in, (int) in_len) != 1)
    {
        goto done;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int) tag_len,
                            (void *) tag) != 1)
    {
        goto done;
    }
    if (EVP_DecryptFinal_ex(ctx, out + l, &l2) > 0) {
        ok = NGX_OK;
    }

done:
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}


#if (NXE_JWX_HAVE_HMAC)

/*
 * RFC 3394 key unwrap.  Sets *outlen to the CEK length and returns NGX_OK,
 * NGX_DECLINED on failure, or NGX_ERROR on allocation failure.
 */
static ngx_int_t
jwe_aes_unwrap(const jwe_alg_t *alg, const u_char *kek, const u_char *in,
    size_t in_len, u_char *out, size_t *outlen)
{
    EVP_CIPHER_CTX *ctx;
    int l = 0;
    ngx_int_t rv = NGX_DECLINED;

    if (in_len < 24 || in_len % 8 != 0
        || in_len - 8 > NXE_JWX_JWE_MAX_CEK)
    {
        return NGX_DECLINED;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return NGX_ERROR;
    }
    EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);

    if (EVP_DecryptInit_ex(ctx, alg->cipher(), NULL, kek, NULL) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return NGX_ERROR;
    }

    if (EVP_DecryptUpdate(ctx, out, &l, in, (int) in_len) == 1
        && (size_t) l == in_len - 8)
    {
        *outlen = (size_t) l;
        rv = NGX_OK;
    }

    EVP_CIPHER_CTX_free(ctx);
    return rv;
}

#endif /* NXE_JWX_HAVE_HMAC */


/*
 * Sets *cek_len and returns NGX_OK, NGX_DECLINED when the unwrap fails, or
 * NGX_ERROR on allocation failure.
 */
static ngx_int_t
jwe_rsa_oaep_unwrap(const jwe_alg_t *alg, EVP_PKEY *pkey, const ngx_str_t *ek,
    u_char *out, size_t *cek_len)
{
    EVP_PKEY_CTX *ctx;
    const EVP_MD *md = alg->md();
    u_char *tmp;
    size_t outlen = 0;
    ngx_int_t rv = NGX_DECLINED;
    size_t tmplen;

    tmplen = (size_t) EVP_PKEY_size(pkey);
    if (ek->len != tmplen) {
        /* RFC 8017 7.1.2 1.b: the ciphertext must be exactly k octets */
        return NGX_DECLINED;
    }
    tmp = OPENSSL_malloc(tmplen);
    if (tmp == NULL) {
        return NGX_ERROR;
    }

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if (ctx == NULL) {
        OPENSSL_free(tmp);
        return NGX_ERROR;
    }

    outlen = tmplen;
    ERR_clear_error();
    if (EVP_PKEY_decrypt_init(ctx) <= 0
        || EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0
        || EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) <= 0
        || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) <= 0)
    {
        /* provider or digest restriction: not a property of the token */
        rv = NGX_ERROR;
    } else if (EVP_PKEY_decrypt(ctx, tmp, &outlen, ek->data, ek->len) > 0
               && outlen <= NXE_JWX_JWE_MAX_CEK)
    {
        ngx_memcpy(out, tmp, outlen);
        *cek_len = outlen;
        rv = NGX_OK;
    } else {
        unsigned long e;

        /*
         * Scan the whole queue: providers append a generic decrypt error
         * after an allocation failure.  A padding rejection stays
         * NGX_DECLINED (random-CEK fallback).
         */
        while ((e = ERR_get_error()) != 0) {
            if (ERR_GET_REASON(e) == ERR_R_MALLOC_FAILURE) {
                rv = NGX_ERROR;
            }
        }
    }

    OPENSSL_cleanse(tmp, tmplen);
    OPENSSL_free(tmp);
    EVP_PKEY_CTX_free(ctx);
    return rv;
}


/*
 * Obtain the CEK for `jt` using `key`.  On NGX_OK `cek` holds the
 * enc-defined number of bytes; NGX_DECLINED if the key does not fit or the
 * unwrap fails; NGX_ERROR on allocation failure.  RSA-OAEP substitutes a
 * random CEK on unwrap failure.
 */
static ngx_int_t
jwe_get_cek(const jwe_token_t *jt, const struct nxe_jwx_key_s *key,
    u_char *cek)
{
    const jwe_alg_t *alg = jt->alg;
    size_t want = jt->enc->cek_len, n = 0;
    ngx_int_t rc;

    switch (alg->type) {
#if (NXE_JWX_HAVE_HMAC)
    case JWE_ALG_DIR:
        if (key->kty != NXE_JWX_KTY_OCT || key->hmac_secret.len != want) {
            return NGX_DECLINED;
        }
        ngx_memcpy(cek, key->hmac_secret.data, want);
        return NGX_OK;

    case JWE_ALG_KW:
        if (key->kty != NXE_JWX_KTY_OCT
            || key->hmac_secret.len != alg->key_len
            || jt->ek.len != want + 8)
        {
            return NGX_DECLINED;
        }
        rc = jwe_aes_unwrap(alg, key->hmac_secret.data, jt->ek.data,
                            jt->ek.len, cek, &n);
        if (rc != NGX_OK) {
            return rc;
        }
        return n == want ? NGX_OK : NGX_DECLINED;

    case JWE_ALG_GCMKW:
        if (key->kty != NXE_JWX_KTY_OCT
            || key->hmac_secret.len != alg->key_len
            || jt->ek.len != want)
        {
            return NGX_DECLINED;
        }
        return jwe_gcm_decrypt(alg->cipher(), key->hmac_secret.data,
                               jt->hdr_iv.data, jt->hdr_iv.len, NULL, 0,
                               jt->ek.data, jt->ek.len,
                               jt->hdr_tag.data, jt->hdr_tag.len, cek);
#endif /* NXE_JWX_HAVE_HMAC */

    case JWE_ALG_OAEP:
        if (key->kty != NXE_JWX_KTY_RSA || key->pkey == NULL) {
            return NGX_DECLINED;
        }
        rc = jwe_rsa_oaep_unwrap(alg, key->pkey, &jt->ek, cek, &n);
        if (rc == NGX_ERROR) {
            return NGX_ERROR;
        }
        if (rc != NGX_OK || n != want) {
            /*
             * Do not reveal an unwrap failure or a wrong CEK length early
             * (RFC 7516 11.5): continue with a random CEK so the failure
             * surfaces at content authentication.
             */
            if (RAND_bytes(cek, (int) want) != 1) {
                return NGX_ERROR;
            }
        }
        return NGX_OK;

    default:
        break;
    }

    return NGX_DECLINED;
}


static ngx_int_t
jwe_content_decrypt(const jwe_token_t *jt, const u_char *cek,
    ngx_pool_t *pool, ngx_str_t *out)
{
    const jwe_enc_t *enc = jt->enc;
    u_char *buf;
    size_t half;
    int ok = 0;

    buf = ngx_pnalloc(pool, jt->ct.len + 32);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    if (!enc->cbc) {
        ngx_int_t rc;

        rc = jwe_gcm_decrypt(enc->cipher(), cek, jt->iv.data, jt->iv.len,
                             jt->aad.data, jt->aad.len, jt->ct.data,
                             jt->ct.len, jt->tag.data, jt->tag.len, buf);
        if (rc != NGX_OK) {
            /* GCM writes unauthenticated plaintext before the tag check */
            OPENSSL_cleanse(buf, jt->ct.len);
            ngx_pfree(pool, buf);
            return rc;
        }
        out->data = buf;
        out->len = jt->ct.len;
        return NGX_OK;
    }

    /* AES_CBC_HMAC_SHA2 (RFC 7518 5.2): CEK = MAC_KEY || ENC_KEY. */
    half = enc->cek_len / 2;

    if (jt->ct.len == 0 || jt->ct.len % 16 != 0) {
        ngx_pfree(pool, buf);
        return NGX_DECLINED;
    }

    {
        size_t mlen = jt->aad.len + jt->iv.len + jt->ct.len + 8;
        u_char *m = ngx_pnalloc(pool, mlen);
        u_char mac[EVP_MAX_MD_SIZE];
        unsigned int maclen = 0;
        u_char *w;
        uint64_t al = (uint64_t) jt->aad.len * 8;
        int i;

        if (m == NULL) {
            ngx_pfree(pool, buf);
            return NGX_ERROR;
        }
        w = m;
        ngx_memcpy(w, jt->aad.data, jt->aad.len);
        w += jt->aad.len;
        ngx_memcpy(w, jt->iv.data, jt->iv.len);
        w += jt->iv.len;
        ngx_memcpy(w, jt->ct.data, jt->ct.len);
        w += jt->ct.len;
        for (i = 7; i >= 0; i--) {
            *w++ = (u_char) (al >> (i * 8));
        }

        if (HMAC(enc->md(), cek, (int) half, m, mlen, mac, &maclen) == NULL) {
            ngx_pfree(pool, m);
            ngx_pfree(pool, buf);
            return NGX_ERROR;
        }
        if (maclen < enc->tag_len
            || CRYPTO_memcmp(mac, jt->tag.data, enc->tag_len) != 0)
        {
            ngx_pfree(pool, m);
            ngx_pfree(pool, buf);
            return NGX_DECLINED;
        }
        ngx_pfree(pool, m);
    }

    {
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        int l = 0, l2 = 0;

        if (ctx == NULL) {
            ngx_pfree(pool, buf);
            return NGX_ERROR;
        }
        if (EVP_DecryptInit_ex(ctx, enc->cipher(), NULL, cek + half,
                               jt->iv.data) != 1)
        {
            EVP_CIPHER_CTX_free(ctx);
            OPENSSL_cleanse(buf, jt->ct.len + 32);
            ngx_pfree(pool, buf);
            return NGX_ERROR;
        }
        if (EVP_DecryptUpdate(ctx, buf, &l, jt->ct.data, (int) jt->ct.len) == 1
            && EVP_DecryptFinal_ex(ctx, buf + l, &l2) == 1)
        {
            ok = 1;
        }
        EVP_CIPHER_CTX_free(ctx);
        if (!ok) {
            OPENSSL_cleanse(buf, jt->ct.len + 32);
            ngx_pfree(pool, buf);
            return NGX_DECLINED;
        }
        out->data = buf;
        out->len = (size_t) (l + l2);
    }

    return NGX_OK;
}


static ngx_flag_t
jwe_key_alg_matches(const ngx_str_t *pin, const char *name)
{
    return pin->len == ngx_strlen(name)
           && ngx_memcmp(pin->data, name, pin->len) == 0;
}


/*
 * For "dir" the JWK has no key-management algorithm to pin, so RFC 7520
 * 5.6 style keys pin the content-encryption algorithm ("enc") instead.
 *
 * `rsa_trials` is shared by every key tried in one call and ends up above
 * NXE_JWX_MAX_JWE_RSA_TRIALS once an eligible key has been skipped.
 *
 * NGX_OK: decrypted; NGX_DECLINED: this key did not work; NGX_ERROR: OOM.
 */
static ngx_int_t
jwe_try_key(const jwe_token_t *jt, const struct nxe_jwx_key_s *key,
    ngx_uint_t *rsa_trials, ngx_pool_t *pool, ngx_str_t *out)
{
    u_char cek[NXE_JWX_JWE_MAX_CEK];
    ngx_int_t rc;

    if (key->alg.len > 0
        && !jwe_key_alg_matches(&key->alg, jt->alg->name)
        && !(jt->alg->type == JWE_ALG_DIR
             && jwe_key_alg_matches(&key->alg, jt->enc->name)))
    {
        return NGX_DECLINED;
    }

    /* only keys that would reach the private-key operation use the budget */
    if (jt->alg->type == JWE_ALG_OAEP
        && key->kty == NXE_JWX_KTY_RSA && key->pkey != NULL
        && jt->ek.len == (size_t) EVP_PKEY_size(key->pkey))
    {
        if (*rsa_trials >= NXE_JWX_MAX_JWE_RSA_TRIALS) {
            *rsa_trials = NXE_JWX_MAX_JWE_RSA_TRIALS + 1;
            return NGX_DECLINED;
        }
        (*rsa_trials)++;
    }

    rc = jwe_get_cek(jt, key, cek);
    if (rc != NGX_OK) {
        OPENSSL_cleanse(cek, sizeof(cek));
        return rc;
    }

    rc = jwe_content_decrypt(jt, cek, pool, out);
    OPENSSL_cleanse(cek, sizeof(cek));
    return rc;
}


ngx_int_t
nxe_jwx_jwe_decrypt(const ngx_str_t *token, const nxe_jwx_jwks_t *keys,
    ngx_pool_t *pool, ngx_str_t *plaintext)
{
    ngx_log_t *log = nxe_jwx_log(pool);
    jwe_token_t jt;
    ngx_uint_t i, n, rsa_trials = 0;
    ngx_flag_t kid_matched = 0, has_kid;
    ngx_int_t rc;
    ngx_str_t in = ngx_null_string;

    /* token and plaintext may alias: read the input before clearing */
    if (token != NULL) {
        in = *token;
    }

    if (plaintext != NULL) {
        plaintext->data = NULL;
        plaintext->len = 0;
    }

    if (token == NULL || (in.data == NULL && in.len > 0)
        || keys == NULL || pool == NULL || plaintext == NULL)
    {
        return NGX_ERROR;
    }

    if (!nxe_jwx_jwks_for_enc(keys)) {
        ngx_log_error(NGX_LOG_DEBUG, log, 0,
                      "nxe_jwx: jwe: not a decryption keyset");
        return NGX_DECLINED;
    }

    ngx_memzero(&jt, sizeof(jt));
    rc = jwe_parse(&in, pool, &jt);
    if (rc != NGX_OK) {
        return rc;
    }

    has_kid = jt.kid.len > 0;
    n = nxe_jwx_jwks_size_internal(keys);

    /* Same kid policy as nxe_jwx_jws_verify(): see nxe_jwx_jws.h. */
    if (has_kid) {
        for (i = 0; i < n; i++) {
            struct nxe_jwx_key_s *k = nxe_jwx_jwks_key_at(keys, i);

            if (k == NULL || k->kid.len == 0
                || !nxe_jwx_str_eq(&jt.kid, &k->kid))
            {
                continue;
            }
            kid_matched = 1;
            rc = jwe_try_key(&jt, k, &rsa_trials, pool, plaintext);
            if (rc != NGX_DECLINED) {
                return rc;
            }
        }
    }

    if (!(has_kid && kid_matched)) {
        for (i = 0; i < n; i++) {
            struct nxe_jwx_key_s *k = nxe_jwx_jwks_key_at(keys, i);

            if (k == NULL || (has_kid && k->kid.len > 0)) {
                continue;
            }
            rc = jwe_try_key(&jt, k, &rsa_trials, pool, plaintext);
            if (rc != NGX_DECLINED) {
                return rc;
            }
        }
    }

    if (rsa_trials > NXE_JWX_MAX_JWE_RSA_TRIALS) {
        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "nxe_jwx: jwe: RSA trial limit %ui reached, "
                      "remaining keys skipped",
                      (ngx_uint_t) NXE_JWX_MAX_JWE_RSA_TRIALS);
    }

    ngx_log_error(NGX_LOG_DEBUG, log, 0,
                  "nxe_jwx: jwe: no key could decrypt the token");
    return NGX_DECLINED;
}

ngx_int_t
nxe_jwx_jwe_decode(const ngx_str_t *token, const nxe_jwx_jwks_t *keys,
    ngx_pool_t *pool, nxe_jwx_token_t **out, ngx_str_t *plaintext)
{
    ngx_str_t plain, synth, enc, cty;
    nxe_json_t *cty_json;
    const u_char *dot;
    size_t hlen, elen;
    ngx_int_t rc;
    nxe_jwx_token_t *jwx;
    ngx_str_t in = ngx_null_string;

    /* token and plaintext may alias: read the input before clearing */
    if (token != NULL) {
        in = *token;
    }

    if (out != NULL) {
        *out = NULL;
    }

    if (plaintext != NULL) {
        plaintext->data = NULL;
        plaintext->len = 0;
    }

    if (out == NULL || token == NULL) {
        return NGX_ERROR;
    }

    rc = nxe_jwx_jwe_decrypt(&in, keys, pool, &plain);
    if (rc != NGX_OK) {
        return rc;
    }

    /* decrypt succeeded, so the first segment is a valid header */
    dot = memchr(in.data, '.', in.len);
    if (dot == NULL) {
        OPENSSL_cleanse(plain.data, plain.len);
        return NGX_ABORT;
    }
    hlen = (size_t) (dot - in.data);
    elen = ngx_base64_encoded_length(plain.len);

    /* "<header>.<payload>." reuses nxe_jwx_decode() for parsing and limits */
    synth.len = hlen + 1 + elen + 1;
    synth.data = ngx_pnalloc(pool, synth.len);
    if (synth.data == NULL) {
        OPENSSL_cleanse(plain.data, plain.len);
        return NGX_ERROR;
    }

    ngx_memcpy(synth.data, in.data, hlen);
    synth.data[hlen] = '.';
    enc.data = synth.data + hlen + 1;
    enc.len = elen;
    ngx_encode_base64url(&enc, &plain);
    synth.len = hlen + 1 + enc.len + 1;
    synth.data[synth.len - 1] = '.';

    jwx = nxe_jwx_decode_secret(&synth, pool);
    OPENSSL_cleanse(synth.data, synth.len);
    if (jwx == NULL || nxe_jwx_token_payload(jwx) == NULL
        || !nxe_json_is_object(nxe_jwx_token_payload(jwx)))
    {
        OPENSSL_cleanse(plain.data, plain.len);
        return NGX_ABORT;
    }

    /*
     * A nested JWT is not a claims object even when it happens to parse as
     * JSON; callers must take it from nxe_jwx_jwe_decrypt() instead.
     */
    /*
     * The non-allocating accessor keeps an allocation failure from being
     * read as "no cty"; a cty that is not a string is refused as well.
     */
    cty_json = nxe_json_object_get(nxe_jwx_token_header(jwx), "cty");
    if (cty_json != NULL
        && (nxe_json_string(cty_json, &cty) != NGX_OK
            || (cty.len == 3 && ngx_strncasecmp(cty.data, (u_char *) "JWT",
                                                3) == 0)
            || (cty.len == 15
                && ngx_strncasecmp(cty.data, (u_char *) "application/jwt", 15)
                == 0)))
    {
        OPENSSL_cleanse(plain.data, plain.len);
        return NGX_ABORT;
    }

    *out = jwx;

    if (plaintext != NULL) {
        *plaintext = plain;
    } else {
        OPENSSL_cleanse(plain.data, plain.len);
    }

    return NGX_OK;
}
