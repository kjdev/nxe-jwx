/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * test_crypto.c - cryptographic fixture helpers for nxe-jwx tests.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#endif

#include "test_crypto.h"


/* === base64url encoder === */

static const char b64url_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";


ngx_str_t
test_b64url(const u_char *src, size_t len, ngx_pool_t *pool)
{
    ngx_str_t r = { 0, NULL };
    size_t out_cap, i, o;
    u_char *out;

    out_cap = ((len + 2) / 3) * 4;
    if (out_cap == 0) {
        out_cap = 1;
    }
    out = ngx_pnalloc(pool, out_cap);
    if (out == NULL) {
        return r;
    }

    i = o = 0;
    while (i + 3 <= len) {
        u_char a = src[i];
        u_char b = src[i + 1];
        u_char c = src[i + 2];
        out[o++] = (u_char) b64url_alphabet[a >> 2];
        out[o++] = (u_char) b64url_alphabet[((a & 0x3) << 4) | (b >> 4)];
        out[o++] = (u_char) b64url_alphabet[((b & 0xf) << 2) | (c >> 6)];
        out[o++] = (u_char) b64url_alphabet[c & 0x3f];
        i += 3;
    }
    if (i < len) {
        u_char a = src[i];
        out[o++] = (u_char) b64url_alphabet[a >> 2];
        if (i + 1 < len) {
            u_char b = src[i + 1];
            out[o++] = (u_char) b64url_alphabet[((a & 0x3) << 4) | (b >> 4)];
            out[o++] = (u_char) b64url_alphabet[(b & 0xf) << 2];
        } else {
            out[o++] = (u_char) b64url_alphabet[(a & 0x3) << 4];
        }
    }

    r.data = out;
    r.len = o;
    return r;
}


/* === pool-backed printf === */

static ngx_str_t
test_pmprintf(ngx_pool_t *pool, const char *fmt, ...)
{
    ngx_str_t r = { 0, NULL };
    va_list ap, ap2;
    int n;
    char *buf;

    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);

    if (n < 0) {
        va_end(ap2);
        return r;
    }

    buf = ngx_pnalloc(pool, (size_t) n + 1);
    if (buf == NULL) {
        va_end(ap2);
        return r;
    }
    vsnprintf(buf, (size_t) n + 1, fmt, ap2);
    va_end(ap2);

    r.data = (u_char *) buf;
    r.len = (size_t) n;
    return r;
}


/* === JWT build helpers === */

ngx_str_t
test_jwt_build(const char *header_json, const char *payload_json,
    const u_char *sig, size_t sig_len, ngx_pool_t *pool)
{
    ngx_str_t header_b64, payload_b64, sig_b64, out;
    u_char *p;

    header_b64 = test_b64url((const u_char *) header_json,
                             strlen(header_json), pool);
    payload_b64 = test_b64url((const u_char *) payload_json,
                              strlen(payload_json), pool);
    sig_b64 = test_b64url(sig, sig_len, pool);

    out.len = header_b64.len + 1 + payload_b64.len + 1 + sig_b64.len;
    out.data = ngx_pnalloc(pool, out.len);
    if (out.data == NULL) {
        ngx_str_t empty = { 0, NULL };
        return empty;
    }

    p = out.data;
    memcpy(p, header_b64.data, header_b64.len); p += header_b64.len;
    *p++ = '.';
    memcpy(p, payload_b64.data, payload_b64.len); p += payload_b64.len;
    *p++ = '.';
    memcpy(p, sig_b64.data, sig_b64.len);
    return out;
}


ngx_str_t
test_signing_input(const char *header_json, const char *payload_json,
    ngx_pool_t *pool)
{
    ngx_str_t header_b64, payload_b64, out;
    u_char *p;

    header_b64 = test_b64url((const u_char *) header_json,
                             strlen(header_json), pool);
    payload_b64 = test_b64url((const u_char *) payload_json,
                              strlen(payload_json), pool);

    out.len = header_b64.len + 1 + payload_b64.len;
    out.data = ngx_pnalloc(pool, out.len);
    if (out.data == NULL) {
        ngx_str_t empty = { 0, NULL };
        return empty;
    }

    p = out.data;
    memcpy(p, header_b64.data, header_b64.len); p += header_b64.len;
    *p++ = '.';
    memcpy(p, payload_b64.data, payload_b64.len);
    return out;
}


/* === keygen === */

static EVP_PKEY *
test_gen_rsa_id(int id, int bits)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx;

    ctx = EVP_PKEY_CTX_new_id(id, NULL);
    if (ctx == NULL) {
        return NULL;
    }
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0)
    {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}


EVP_PKEY *
test_gen_rsa(int bits)
{
    return test_gen_rsa_id(EVP_PKEY_RSA, bits);
}


EVP_PKEY *
test_gen_rsa_pss(int bits)
{
    return test_gen_rsa_id(EVP_PKEY_RSA_PSS, bits);
}


EVP_PKEY *
test_gen_rsa_long_exponent(int bits)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx;
    BIGNUM *e;

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    e = BN_new();
    if (ctx == NULL || e == NULL
        || !BN_set_bit(e, 64) || !BN_set_bit(e, 0)
        || EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0)
    {
        goto done;
    }

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (EVP_PKEY_CTX_set1_rsa_keygen_pubexp(ctx, e) <= 0) {
        goto done;
    }
#else
    /* the context owns e once this succeeds */
    if (EVP_PKEY_CTX_set_rsa_keygen_pubexp(ctx, e) <= 0) {
        goto done;
    }
    e = NULL;
#endif

    if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }

done:
    BN_free(e);
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}


static EVP_PKEY *
test_rsa_from_numbers(BIGNUM *num[8])
{
    EVP_PKEY *pkey = NULL;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    static const char *const names[8] = {
        OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E,
        OSSL_PKEY_PARAM_RSA_D, OSSL_PKEY_PARAM_RSA_FACTOR1,
        OSSL_PKEY_PARAM_RSA_FACTOR2, OSSL_PKEY_PARAM_RSA_EXPONENT1,
        OSSL_PKEY_PARAM_RSA_EXPONENT2, OSSL_PKEY_PARAM_RSA_COEFFICIENT1
    };
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t i;

    if (bld == NULL) {
        return NULL;
    }
    for (i = 0; i < 8; i++) {
        if (!OSSL_PARAM_BLD_push_BN(bld, names[i], num[i])) {
            goto done;
        }
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (params == NULL || ctx == NULL
        || EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
    {
        pkey = NULL;
    }

done:
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
#else
    RSA *rsa = RSA_new();
    BIGNUM *dup[8] = { NULL };
    size_t i;

    for (i = 0; i < 8; i++) {
        dup[i] = BN_dup(num[i]);
        if (dup[i] == NULL) {
            goto done;
        }
    }
    /* each successful set0 call transfers ownership to rsa */
    if (rsa == NULL || !RSA_set0_key(rsa, dup[0], dup[1], dup[2])) {
        goto done;
    }
    dup[0] = dup[1] = dup[2] = NULL;
    if (!RSA_set0_factors(rsa, dup[3], dup[4])) {
        goto done;
    }
    dup[3] = dup[4] = NULL;
    if (!RSA_set0_crt_params(rsa, dup[5], dup[6], dup[7])) {
        goto done;
    }
    dup[5] = dup[6] = dup[7] = NULL;

    pkey = EVP_PKEY_new();
    if (pkey != NULL && EVP_PKEY_assign_RSA(pkey, rsa)) {
        rsa = NULL;
    } else {
        EVP_PKEY_free(pkey);
        pkey = NULL;
    }

done:
    for (i = 0; i < 8; i++) {
        BN_free(dup[i]);
    }
    RSA_free(rsa);
#endif
    return pkey;
}


EVP_PKEY *
test_gen_rsa_from_primes(int p_bits, int q_bits)
{
    EVP_PKEY *pkey = NULL;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *num[8] = { NULL };
    BIGNUM *p1 = BN_new(), *q1 = BN_new(), *phi = BN_new();
    BIGNUM *n, *e, *d, *p, *q;
    size_t i;

    for (i = 0; i < 8; i++) {
        num[i] = BN_new();
        if (num[i] == NULL) {
            goto done;
        }
    }
    if (ctx == NULL || p1 == NULL || q1 == NULL || phi == NULL) {
        goto done;
    }
    n = num[0];
    e = num[1];
    d = num[2];
    p = num[3];
    q = num[4];

    if (!BN_set_word(e, 65537)) {
        goto done;
    }
    /* retry until e is invertible modulo (p - 1)(q - 1) */
    do {
        if (!BN_generate_prime_ex(p, p_bits, 0, NULL, NULL, NULL)
            || !BN_generate_prime_ex(q, q_bits, 0, NULL, NULL, NULL)
            || !BN_sub(p1, p, BN_value_one())
            || !BN_sub(q1, q, BN_value_one()))
        {
            goto done;
        }
    } while (BN_mod_word(p, 65537) == 1 || BN_mod_word(q, 65537) == 1);

    if (BN_mul(n, p, q, ctx)
        && BN_mul(phi, p1, q1, ctx)
        && BN_mod_inverse(d, e, phi, ctx) != NULL
        && BN_mod(num[5], d, p1, ctx)
        && BN_mod(num[6], d, q1, ctx)
        && BN_mod_inverse(num[7], q, p, ctx) != NULL)
    {
        pkey = test_rsa_from_numbers(num);
    }

done:
    for (i = 0; i < 8; i++) {
        BN_free(num[i]);
    }
    BN_free(p1);
    BN_free(q1);
    BN_free(phi);
    BN_CTX_free(ctx);
    return pkey;
}


EVP_PKEY *
test_gen_ec(int nid)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx;

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (ctx == NULL) {
        return NULL;
    }
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0)
    {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}


EVP_PKEY *
test_gen_ed25519(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx;

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (ctx == NULL) {
        return NULL;
    }
    if (EVP_PKEY_keygen_init(ctx) <= 0
        || EVP_PKEY_keygen(ctx, &pkey) <= 0)
    {
        EVP_PKEY_free(pkey);
        EVP_PKEY_CTX_free(ctx);
        return NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}


/* === JWK builders === */

static ngx_str_t
extract_bn_b64url(const BIGNUM *bn, ngx_pool_t *pool)
{
    int n;
    u_char *raw;
    ngx_str_t empty = { 0, NULL };

    if (bn == NULL) {
        return empty;
    }
    n = BN_num_bytes(bn);
    if (n <= 0) {
        return empty;
    }
    raw = ngx_pnalloc(pool, (size_t) n);
    if (raw == NULL) {
        return empty;
    }
    BN_bn2bin(bn, raw);
    return test_b64url(raw, (size_t) n, pool);
}


ngx_str_t
test_jwk_rsa(EVP_PKEY *pkey, const char *kid, const char *alg,
    ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL };
    ngx_str_t n_b64 = { 0, NULL };
    ngx_str_t e_b64 = { 0, NULL };
    BIGNUM *n_bn = NULL, *e_bn = NULL;
    int owned = 0;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n_bn) <= 0
        || EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e_bn) <= 0)
    {
        BN_free(n_bn);
        BN_free(e_bn);
        return empty;
    }
    owned = 1;
#else
    {
        const RSA *rsa = EVP_PKEY_get0_RSA(pkey);
        const BIGNUM *nc = NULL, *ec = NULL;
        if (rsa == NULL) {
            return empty;
        }
        RSA_get0_key(rsa, &nc, &ec, NULL);
        n_bn = (BIGNUM *) nc;
        e_bn = (BIGNUM *) ec;
    }
#endif

    n_b64 = extract_bn_b64url(n_bn, pool);
    e_b64 = extract_bn_b64url(e_bn, pool);
    if (owned) {
        BN_free(n_bn);
        BN_free(e_bn);
    }
    if (n_b64.len == 0 || e_b64.len == 0) {
        return empty;
    }

    return test_pmprintf(pool,
                         "{\"kty\":\"RSA\""
                         "%s%s%s"
                         "%s%s%s"
                         ",\"n\":\"%.*s\",\"e\":\"%.*s\"}",
                         kid ? ",\"kid\":\"" : "", kid ? kid : "",
                         kid ? "\"" : "",
                         alg ? ",\"alg\":\"" : "", alg ? alg : "",
                         alg ? "\"" : "",
                         (int) n_b64.len, n_b64.data,
                         (int) e_b64.len, e_b64.data);
}


ngx_str_t
test_jwk_rsa_private(EVP_PKEY *pkey, const char *kid, const char *use,
    int with_crt, ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL };
    ngx_str_t part[8];
    BIGNUM *bn[8] = { NULL };
    static const char *names[8] = { "n", "e", "d", "p", "q", "dp", "dq",
                                    "qi" };
    int i, rc = 0;
    ngx_str_t out;
    u_char *buf, *w;
    size_t total = 64;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    static const char *pn[8] = { OSSL_PKEY_PARAM_RSA_N, OSSL_PKEY_PARAM_RSA_E,
                                 OSSL_PKEY_PARAM_RSA_D,
                                 OSSL_PKEY_PARAM_RSA_FACTOR1,
                                 OSSL_PKEY_PARAM_RSA_FACTOR2,
                                 OSSL_PKEY_PARAM_RSA_EXPONENT1,
                                 OSSL_PKEY_PARAM_RSA_EXPONENT2,
                                 OSSL_PKEY_PARAM_RSA_COEFFICIENT1 };
    for (i = 0; i < 8; i++) {
        if (i > 2 && !with_crt) {
            break;
        }
        if (EVP_PKEY_get_bn_param(pkey, pn[i], &bn[i]) <= 0) {
            goto done;
        }
    }
#else
    {
        const RSA *rsa = EVP_PKEY_get0_RSA(pkey);
        const BIGNUM *c[8];
        if (rsa == NULL) {
            return empty;
        }
        RSA_get0_key(rsa, &c[0], &c[1], &c[2]);
        RSA_get0_factors(rsa, &c[3], &c[4]);
        RSA_get0_crt_params(rsa, &c[5], &c[6], &c[7]);
        for (i = 0; i < 8; i++) {
            if (i > 2 && !with_crt) {
                break;
            }
            bn[i] = c[i] != NULL ? BN_dup(c[i]) : NULL;
        }
    }
#endif
    for (i = 0; i < 8; i++) {
        if (i > 2 && !with_crt) {
            part[i].len = 0;
            continue;
        }
        part[i] = extract_bn_b64url(bn[i], pool);
        if (part[i].len == 0) {
            goto done;
        }
        total += part[i].len + 8;
    }
    buf = ngx_pnalloc(pool, total + (kid ? ngx_strlen(kid) : 0)
                      + (use ? ngx_strlen(use) : 0));
    if (buf == NULL) {
        goto done;
    }
    w = buf + sprintf((char *) buf, "{\"kty\":\"RSA\"");
    if (kid) {
        w += sprintf((char *) w, ",\"kid\":\"%s\"", kid);
    }
    if (use) {
        w += sprintf((char *) w, ",\"use\":\"%s\"", use);
    }
    for (i = 0; i < 8; i++) {
        if (part[i].len == 0) {
            continue;
        }
        w += sprintf((char *) w, ",\"%s\":\"%.*s\"", names[i],
                     (int) part[i].len, part[i].data);
    }
    *w++ = '}';
    out.data = buf;
    out.len = (size_t) (w - buf);
    rc = 1;
done:
    for (i = 0; i < 8; i++) {
        BN_clear_free(bn[i]);
    }
    return rc ? out : empty;
}


/*
 * Returns 1 when d (big-endian bytes) is an in-range, odd private exponent
 * for pkey that is nevertheless wrong: 0 < d < n, e*d != 1 mod
 * lcm(p-1, q-1), and (2^e)^d != 2 mod n.  The last condition means the
 * first probe of the no-CRT exponent check (base 2) rejects it.
 */
int
test_rsa_d_is_in_range_but_wrong(EVP_PKEY *pkey, const u_char *d, size_t len)
{
    BIGNUM *n = NULL, *e = NULL, *p = NULL, *q = NULL, *dd = NULL;
    BIGNUM *p1 = NULL, *q1 = NULL, *g = NULL, *lam = NULL, *x = NULL;
    BN_CTX *ctx = BN_CTX_new();
    int ok = 0;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) <= 0
        || EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e) <= 0
        || EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR1, &p) <= 0
        || EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_FACTOR2, &q) <= 0)
    {
        goto done;
    }
#else
    {
        const RSA *rsa = EVP_PKEY_get0_RSA(pkey);
        const BIGNUM *cn, *ce, *cp, *cq;

        if (rsa == NULL) {
            goto done;
        }
        RSA_get0_key(rsa, &cn, &ce, NULL);
        RSA_get0_factors(rsa, &cp, &cq);
        n = BN_dup(cn);
        e = BN_dup(ce);
        p = BN_dup(cp);
        q = BN_dup(cq);
    }
#endif
    dd = BN_bin2bn(d, (int) len, NULL);
    p1 = BN_dup(p);
    q1 = BN_dup(q);
    g = BN_new();
    lam = BN_new();
    x = BN_new();
    if (ctx == NULL || n == NULL || e == NULL || p == NULL || q == NULL
        || dd == NULL || p1 == NULL || q1 == NULL || g == NULL
        || lam == NULL || x == NULL
        || !BN_sub_word(p1, 1) || !BN_sub_word(q1, 1)
        || !BN_gcd(g, p1, q1, ctx)
        || !BN_mul(lam, p1, q1, ctx)
        || !BN_div(lam, NULL, lam, g, ctx)
        || !BN_mod_mul(x, e, dd, lam, ctx)
        || !BN_set_word(g, 2)
        || !BN_mod_exp(lam, g, e, n, ctx)
        || !BN_mod_exp(lam, lam, dd, n, ctx))
    {
        goto done;
    }
    /* the base 2 round trip is the first probe of the parser */
    ok = !BN_is_zero(dd) && BN_cmp(dd, n) < 0 && BN_is_odd(dd)
         && !BN_is_one(x) && BN_cmp(lam, g) != 0;
done:
    BN_free(n);
    BN_free(e);
    BN_clear_free(p);
    BN_clear_free(q);
    BN_clear_free(dd);
    BN_clear_free(p1);
    BN_clear_free(q1);
    BN_free(g);
    BN_free(lam);
    BN_free(x);
    BN_CTX_free(ctx);
    return ok;
}


static int
ec_pub_xy(EVP_PKEY *pkey, size_t coord_len, u_char *x_out, u_char *y_out)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    BIGNUM *x = NULL, *y = NULL;
    int n;

    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_X, &x) <= 0
        || EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_EC_PUB_Y, &y) <= 0)
    {
        BN_free(x);
        BN_free(y);
        return -1;
    }
    memset(x_out, 0, coord_len);
    memset(y_out, 0, coord_len);
    n = BN_num_bytes(x);
    if (n > 0 && (size_t) n <= coord_len) {
        BN_bn2bin(x, x_out + (coord_len - (size_t) n));
    }
    n = BN_num_bytes(y);
    if (n > 0 && (size_t) n <= coord_len) {
        BN_bn2bin(y, y_out + (coord_len - (size_t) n));
    }
    BN_free(x);
    BN_free(y);
    return 0;
#else
    const EC_KEY *ec = EVP_PKEY_get0_EC_KEY(pkey);
    const EC_POINT *pt;
    const EC_GROUP *grp;
    BIGNUM *x = NULL, *y = NULL;
    int rc = -1;
    int n;

    if (ec == NULL) {
        return -1;
    }
    pt = EC_KEY_get0_public_key(ec);
    grp = EC_KEY_get0_group(ec);
    if (pt == NULL || grp == NULL) {
        return -1;
    }
    x = BN_new();
    y = BN_new();
    if (x == NULL || y == NULL) {
        goto out;
    }
    if (EC_POINT_get_affine_coordinates(grp, pt, x, y, NULL) != 1) {
        goto out;
    }
    memset(x_out, 0, coord_len);
    memset(y_out, 0, coord_len);
    n = BN_num_bytes(x);
    if (n > 0 && (size_t) n <= coord_len) {
        BN_bn2bin(x, x_out + (coord_len - (size_t) n));
    }
    n = BN_num_bytes(y);
    if (n > 0 && (size_t) n <= coord_len) {
        BN_bn2bin(y, y_out + (coord_len - (size_t) n));
    }
    rc = 0;
out:
    BN_free(x);
    BN_free(y);
    return rc;
#endif
}


ngx_str_t
test_jwk_ec(EVP_PKEY *pkey, const char *crv, size_t coord_len,
    const char *kid, const char *alg, ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL };
    u_char *x = ngx_pnalloc(pool, coord_len);
    u_char *y = ngx_pnalloc(pool, coord_len);
    ngx_str_t x_b64, y_b64;

    if (x == NULL || y == NULL || ec_pub_xy(pkey, coord_len, x, y) != 0) {
        return empty;
    }
    x_b64 = test_b64url(x, coord_len, pool);
    y_b64 = test_b64url(y, coord_len, pool);
    if (x_b64.len == 0 || y_b64.len == 0) {
        return empty;
    }

    return test_pmprintf(pool,
                         "{\"kty\":\"EC\",\"crv\":\"%s\""
                         "%s%s%s"
                         "%s%s%s"
                         ",\"x\":\"%.*s\",\"y\":\"%.*s\"}",
                         crv,
                         kid ? ",\"kid\":\"" : "", kid ? kid : "",
                         kid ? "\"" : "",
                         alg ? ",\"alg\":\"" : "", alg ? alg : "",
                         alg ? "\"" : "",
                         (int) x_b64.len, x_b64.data,
                         (int) y_b64.len, y_b64.data);
}


ngx_str_t
test_jwk_okp(EVP_PKEY *pkey, const char *crv, size_t key_len,
    const char *kid, const char *alg, ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL };
    u_char *raw = ngx_pnalloc(pool, key_len);
    size_t got = key_len;
    ngx_str_t x_b64;

    if (raw == NULL) {
        return empty;
    }
    if (EVP_PKEY_get_raw_public_key(pkey, raw, &got) != 1
        || got != key_len)
    {
        return empty;
    }
    x_b64 = test_b64url(raw, key_len, pool);
    if (x_b64.len == 0) {
        return empty;
    }

    return test_pmprintf(pool,
                         "{\"kty\":\"OKP\",\"crv\":\"%s\""
                         "%s%s%s"
                         "%s%s%s"
                         ",\"x\":\"%.*s\"}",
                         crv,
                         kid ? ",\"kid\":\"" : "", kid ? kid : "",
                         kid ? "\"" : "",
                         alg ? ",\"alg\":\"" : "", alg ? alg : "",
                         alg ? "\"" : "",
                         (int) x_b64.len, x_b64.data);
}


ngx_str_t
test_jwk_oct(const u_char *secret, size_t len, const char *kid,
    const char *alg, ngx_pool_t *pool)
{
    ngx_str_t k_b64 = test_b64url(secret, len, pool);
    ngx_str_t empty = { 0, NULL };

    if (k_b64.len == 0 && len > 0) {
        return empty;
    }

    return test_pmprintf(pool,
                         "{\"kty\":\"oct\""
                         "%s%s%s"
                         "%s%s%s"
                         ",\"k\":\"%.*s\"}",
                         kid ? ",\"kid\":\"" : "", kid ? kid : "",
                         kid ? "\"" : "",
                         alg ? ",\"alg\":\"" : "", alg ? alg : "",
                         alg ? "\"" : "",
                         (int) k_b64.len, k_b64.data);
}


ngx_str_t
test_jwks_build(const ngx_str_t *jwks, size_t njwks, ngx_pool_t *pool)
{
    ngx_str_t out;
    size_t total, i;
    u_char *p;
    static const char prefix[] = "{\"keys\":[";
    static const char suffix[] = "]}";

    total = sizeof(prefix) - 1 + sizeof(suffix) - 1;
    for (i = 0; i < njwks; i++) {
        total += jwks[i].len;
        if (i + 1 < njwks) {
            total += 1;     /* ',' */
        }
    }

    out.data = ngx_pnalloc(pool, total);
    if (out.data == NULL) {
        ngx_str_t empty = { 0, NULL };
        return empty;
    }
    out.len = total;

    p = out.data;
    memcpy(p, prefix, sizeof(prefix) - 1); p += sizeof(prefix) - 1;
    for (i = 0; i < njwks; i++) {
        memcpy(p, jwks[i].data, jwks[i].len); p += jwks[i].len;
        if (i + 1 < njwks) {
            *p++ = ',';
        }
    }
    memcpy(p, suffix, sizeof(suffix) - 1);
    return out;
}


/* === signing === */

static int
ecdsa_der_to_raw(const u_char *der, size_t der_len, size_t coord_len,
    u_char *out)
{
    const u_char *p = der;
    ECDSA_SIG *sig;
    const BIGNUM *r, *s;
    int rl, sl;

    sig = d2i_ECDSA_SIG(NULL, &p, (long) der_len);
    if (sig == NULL) {
        return -1;
    }
    ECDSA_SIG_get0(sig, &r, &s);
    rl = BN_num_bytes(r);
    sl = BN_num_bytes(s);
    if (rl < 0 || (size_t) rl > coord_len
        || sl < 0 || (size_t) sl > coord_len)
    {
        ECDSA_SIG_free(sig);
        return -1;
    }
    memset(out, 0, coord_len * 2);
    BN_bn2bin(r, out + (coord_len - (size_t) rl));
    BN_bn2bin(s, out + coord_len + (coord_len - (size_t) sl));
    ECDSA_SIG_free(sig);
    return 0;
}


ngx_int_t
test_sign(EVP_PKEY *pkey, const char *digest, int pss, size_t ec_coord_len,
    const u_char *msg, size_t msg_len,
    u_char **out, size_t *out_len, ngx_pool_t *pool)
{
    EVP_MD_CTX *ctx;
    EVP_PKEY_CTX *pctx = NULL;
    const EVP_MD *md = NULL;
    u_char *sig = NULL;
    size_t sig_len = 0;
    ngx_int_t rc = NGX_ERROR;

    *out = NULL;
    *out_len = 0;

    if (digest != NULL) {
        md = EVP_get_digestbyname(digest);
        if (md == NULL) {
            return NGX_ERROR;
        }
    }

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        return NGX_ERROR;
    }

    if (EVP_DigestSignInit(ctx, &pctx, md, NULL, pkey) != 1) {
        goto out;
    }

    if (pss) {
        if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) <= 0
            || EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST)
            <= 0
            || EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, md) <= 0)
        {
            goto out;
        }
    }

    if (EVP_DigestSign(ctx, NULL, &sig_len, msg, msg_len) != 1) {
        goto out;
    }
    sig = ngx_pnalloc(pool, sig_len);
    if (sig == NULL) {
        goto out;
    }
    if (EVP_DigestSign(ctx, sig, &sig_len, msg, msg_len) != 1) {
        goto out;
    }

    if (ec_coord_len > 0) {
        u_char *raw = ngx_pnalloc(pool, ec_coord_len * 2);
        if (raw == NULL) {
            goto out;
        }
        if (ecdsa_der_to_raw(sig, sig_len, ec_coord_len, raw) != 0) {
            goto out;
        }
        *out = raw;
        *out_len = ec_coord_len * 2;
    } else {
        *out = sig;
        *out_len = sig_len;
    }

    rc = NGX_OK;

out:
    EVP_MD_CTX_free(ctx);
    return rc;
}


ngx_int_t
test_hmac_sign(const u_char *key, size_t key_len, const char *digest,
    const u_char *msg, size_t msg_len,
    u_char **out, size_t *out_len, ngx_pool_t *pool)
{
    const EVP_MD *md;
    u_char tmp[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    u_char *buf;

    *out = NULL;
    *out_len = 0;

    md = EVP_get_digestbyname(digest);
    if (md == NULL) {
        return NGX_ERROR;
    }

    if (HMAC(md, key, (int) key_len, msg, msg_len, tmp, &n) == NULL) {
        return NGX_ERROR;
    }

    buf = ngx_pnalloc(pool, n);
    if (buf == NULL) {
        return NGX_ERROR;
    }
    memcpy(buf, tmp, n);
    *out = buf;
    *out_len = n;
    return NGX_OK;
}


ngx_str_t
test_pem_pubkey(EVP_PKEY *pkey, ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL };
    ngx_str_t out = { 0, NULL };
    BIO *bio;
    BUF_MEM *mem;
    u_char *buf;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return empty;
    }
    if (PEM_write_bio_PUBKEY(bio, pkey) != 1) {
        BIO_free(bio);
        return empty;
    }
    BIO_get_mem_ptr(bio, &mem);
    buf = ngx_pnalloc(pool, mem->length);
    if (buf == NULL) {
        BIO_free(bio);
        return empty;
    }
    memcpy(buf, mem->data, mem->length);
    out.data = buf;
    out.len = mem->length;
    BIO_free(bio);
    return out;
}


ngx_str_t
test_pem_privkey(EVP_PKEY *pkey, ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL };
    ngx_str_t out = { 0, NULL };
    BIO *bio;
    BUF_MEM *mem;
    u_char *buf;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return empty;
    }
    if (PEM_write_bio_PKCS8PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL)
        != 1)
    {
        BIO_free(bio);
        return empty;
    }
    BIO_get_mem_ptr(bio, &mem);
    buf = ngx_pnalloc(pool, mem->length);
    if (buf == NULL) {
        BIO_free(bio);
        return empty;
    }
    memcpy(buf, mem->data, mem->length);
    out.data = buf;
    out.len = mem->length;
    BIO_free(bio);
    return out;
}


ngx_str_t
test_pem_pubkey_encrypted(EVP_PKEY *pkey, const char *pass,
    ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL };
    ngx_str_t out = { 0, NULL };
    BIO *bio;
    BUF_MEM *mem;
    u_char *buf;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return empty;
    }
    if (PEM_ASN1_write_bio((i2d_of_void *) i2d_PUBKEY, PEM_STRING_PUBLIC,
                           bio, pkey, EVP_aes_256_cbc(),
                           (unsigned char *) pass, (int) strlen(pass),
                           NULL, NULL)
        != 1)
    {
        BIO_free(bio);
        return empty;
    }
    BIO_get_mem_ptr(bio, &mem);
    buf = ngx_pnalloc(pool, mem->length);
    if (buf == NULL) {
        BIO_free(bio);
        return empty;
    }
    memcpy(buf, mem->data, mem->length);
    out.data = buf;
    out.len = mem->length;
    BIO_free(bio);
    return out;
}


ngx_str_t
test_pem_privkey_encrypted(EVP_PKEY *pkey, const char *pass,
    ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL };
    ngx_str_t out = { 0, NULL };
    BIO *bio;
    BUF_MEM *mem;
    u_char *buf;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL) {
        return empty;
    }
    if (PEM_write_bio_PKCS8PrivateKey(bio, pkey, EVP_aes_256_cbc(), NULL, 0,
                                      NULL, (void *) pass)
        != 1)
    {
        BIO_free(bio);
        return empty;
    }
    BIO_get_mem_ptr(bio, &mem);
    buf = ngx_pnalloc(pool, mem->length);
    if (buf == NULL) {
        BIO_free(bio);
        return empty;
    }
    memcpy(buf, mem->data, mem->length);
    out.data = buf;
    out.len = mem->length;
    BIO_free(bio);
    return out;
}


/* === JWE builder (independent of the library under test) === */

static int
jwe_t_gcm_encrypt(const EVP_CIPHER *c, const u_char *key, const u_char *iv,
    size_t iv_len, const u_char *aad, size_t aad_len, const u_char *in,
    size_t in_len, u_char *out, u_char *tag, size_t tag_len)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int l = 0, l2 = 0, la = 0, ok;

    if (ctx == NULL) {
        return 0;
    }

    ok = EVP_EncryptInit_ex(ctx, c, NULL, NULL, NULL) == 1
         && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int) iv_len,
                                NULL) == 1
         && EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) == 1
         && (aad_len == 0
             || EVP_EncryptUpdate(ctx, NULL, &la, aad, (int) aad_len) == 1)
         && (in_len == 0
             || EVP_EncryptUpdate(ctx, out, &l, in, (int) in_len) == 1)
         && EVP_EncryptFinal_ex(ctx, out + l, &l2) == 1
         && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int) tag_len,
                                tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}


const char *test_jwe_extra_hdr = NULL;

/*
 * Replaces the generated protected header while the content is still
 * encrypted with the alg/enc arguments, so the AAD covers the header
 * under test and only header validation can reject the token.
 */
const char *test_jwe_hdr_override = NULL;

/*
 * When non-zero, RSA-OAEP wraps only this many bytes of the CEK so the
 * unwrapped key length disagrees with "enc" while the content stays
 * encrypted under the full CEK.
 */
size_t test_jwe_oaep_cek_len = 0;

/*
 * When non-zero, GCMKW wraps the CEK with a key-wrap iv / tag of this many
 * bytes (default 12 / 16).  The wrapped key authenticates under the shorter
 * values, so only the library's length check can reject the token.
 */
size_t test_jwe_gcmkw_iv_len = 0;
size_t test_jwe_gcmkw_tag_len = 0;

/*
 * When non-zero, the content is encrypted and authenticated with an iv of
 * this many bytes (default 12 for GCM, 16 for CBC-HS; at most 32), so only
 * the library's length check can reject the token.  CBC-HS needs at least 16:
 * the cipher always reads 16 bytes, so a shorter iv does not authenticate.
 */
size_t test_jwe_iv_len = 0;

ngx_str_t
test_jwe_build(const char *alg, const char *enc, const char *kid,
    const u_char *kek, size_t kek_len, EVP_PKEY *rsa_pub,
    const u_char *pt, size_t pt_len, ngx_pool_t *pool)
{
    ngx_str_t empty = { 0, NULL }, hdr_b64, ek_b64, iv_b64, ct_b64, tag_b64;
    u_char cek[64], iv[32], ek[600], tag[32], kiv[16], ktag[16];
    u_char *ct, *mac_in;
    size_t cek_len, ek_len = 0, tag_len, half = 0;
    size_t kiv_len = test_jwe_gcmkw_iv_len ? test_jwe_gcmkw_iv_len : 12;
    size_t ktag_len = test_jwe_gcmkw_tag_len ? test_jwe_gcmkw_tag_len : 16;
    size_t iv_len;
    int cbc = 0, l = 0, l2 = 0;
    const EVP_CIPHER *ec = NULL;
    const EVP_MD *md = NULL;
    char hdr[512], extra[160] = "";
    ngx_str_t kiv_b64, ktag_b64;

    if (strcmp(enc, "A128GCM") == 0) {
        cek_len = 16; ec = EVP_aes_128_gcm();
    } else if (strcmp(enc, "A192GCM") == 0) {
        cek_len = 24; ec = EVP_aes_192_gcm();
    } else if (strcmp(enc, "A256GCM") == 0) {
        cek_len = 32; ec = EVP_aes_256_gcm();
    } else if (strcmp(enc, "A128CBC-HS256") == 0) {
        cek_len = 32; cbc = 1; ec = EVP_aes_128_cbc(); md = EVP_sha256();
    } else if (strcmp(enc, "A192CBC-HS384") == 0) {
        cek_len = 48; cbc = 1; ec = EVP_aes_192_cbc(); md = EVP_sha384();
    } else {
        cek_len = 64; cbc = 1; ec = EVP_aes_256_cbc(); md = EVP_sha512();
    }
    tag_len = cbc ? cek_len / 2 : 16;
    half = cek_len / 2;

    iv_len = test_jwe_iv_len ? test_jwe_iv_len : cbc ? 16 : 12;

    if (iv_len > sizeof(iv) || RAND_bytes(iv, (int) sizeof(iv)) != 1) {
        return empty;
    }
    if (strstr(alg, "GCMKW") != NULL
        && (kiv_len > sizeof(kiv) || ktag_len > sizeof(ktag)
            || RAND_bytes(kiv, (int) kiv_len) != 1))
    {
        return empty;
    }

    if (strcmp(alg, "dir") == 0) {
        if (kek_len != cek_len) {
            return empty;
        }
        memcpy(cek, kek, cek_len);
    } else {
        /* the override may exceed cek_len; wrap only initialized bytes */
        if (RAND_bytes(cek, (int) (test_jwe_oaep_cek_len > cek_len
                                   ? test_jwe_oaep_cek_len : cek_len)) != 1)
        {
            return empty;
        }
        if (strncmp(alg, "RSA-OAEP", 8) == 0) {
            const EVP_MD *om = strcmp(alg, "RSA-OAEP") == 0 ? EVP_sha1()
                : strcmp(alg, "RSA-OAEP-256") == 0 ? EVP_sha256()
                : strcmp(alg, "RSA-OAEP-384") == 0 ? EVP_sha384()
                : EVP_sha512();
            EVP_PKEY_CTX *pc = EVP_PKEY_CTX_new(rsa_pub, NULL);
            size_t outl = sizeof(ek);
            int ok = pc != NULL && EVP_PKEY_encrypt_init(pc) > 0
                     && EVP_PKEY_CTX_set_rsa_padding(pc,
                                                     RSA_PKCS1_OAEP_PADDING) > 0
                     && EVP_PKEY_CTX_set_rsa_oaep_md(pc, om) > 0
                     && EVP_PKEY_CTX_set_rsa_mgf1_md(pc, om) > 0
                     && EVP_PKEY_encrypt(pc, ek, &outl, cek,
                                         test_jwe_oaep_cek_len
                                         ? test_jwe_oaep_cek_len
                                         : cek_len) > 0;
            EVP_PKEY_CTX_free(pc);
            if (!ok) {
                return empty;
            }
            ek_len = outl;
        } else if (strstr(alg, "GCMKW") != NULL) {
            const EVP_CIPHER *kc = kek_len == 16 ? EVP_aes_128_gcm()
                : kek_len == 24 ? EVP_aes_192_gcm() : EVP_aes_256_gcm();
            if (!jwe_t_gcm_encrypt(kc, kek, kiv, kiv_len, NULL, 0, cek,
                                   cek_len, ek, ktag, ktag_len))
            {
                return empty;
            }
            ek_len = cek_len;
            kiv_b64 = test_b64url(kiv, kiv_len, pool);
            ktag_b64 = test_b64url(ktag, ktag_len, pool);
            if (kiv_b64.data == NULL || ktag_b64.data == NULL) {
                return empty;
            }
            snprintf(extra, sizeof(extra), ",\"iv\":\"%.*s\",\"tag\":\"%.*s\"",
                     (int) kiv_b64.len, kiv_b64.data,
                     (int) ktag_b64.len, ktag_b64.data);
        } else {
            const EVP_CIPHER *kc = kek_len == 16 ? EVP_aes_128_wrap()
                : kek_len == 24 ? EVP_aes_192_wrap() : EVP_aes_256_wrap();
            EVP_CIPHER_CTX *cx = EVP_CIPHER_CTX_new();
            if (cx == NULL) {
                return empty;
            }
            EVP_CIPHER_CTX_set_flags(cx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
            if (EVP_EncryptInit_ex(cx, kc, NULL, kek, NULL) != 1
                || EVP_EncryptUpdate(cx, ek, &l, cek, (int) cek_len) != 1)
            {
                EVP_CIPHER_CTX_free(cx);
                return empty;
            }
            EVP_CIPHER_CTX_free(cx);
            ek_len = (size_t) l;
            l = 0;
        }
    }

    if (test_jwe_hdr_override != NULL) {
        snprintf(hdr, sizeof(hdr), "%s", test_jwe_hdr_override);
    } else {
        snprintf(hdr, sizeof(hdr),
                 "{\"alg\":\"%s\",\"enc\":\"%s\"%s%s%s%s%s}",
                 alg, enc, kid ? ",\"kid\":\"" : "", kid ? kid : "",
                 kid ? "\"" : "", extra,
                 test_jwe_extra_hdr ? test_jwe_extra_hdr : "");
    }
    hdr_b64 = test_b64url((u_char *) hdr, strlen(hdr), pool);
    if (hdr_b64.data == NULL) {
        return empty;
    }

    ct = ngx_pnalloc(pool, pt_len + 32);
    if (ct == NULL) {
        return empty;
    }

    if (!cbc) {
        if (!jwe_t_gcm_encrypt(ec, cek, iv, iv_len, hdr_b64.data, hdr_b64.len,
                               pt, pt_len, ct, tag, 16))
        {
            return empty;
        }
        l = (int) pt_len;
        l2 = 0;
        iv_b64 = test_b64url(iv, iv_len, pool);
    } else {
        EVP_CIPHER_CTX *cx = EVP_CIPHER_CTX_new();
        u_char macbuf[EVP_MAX_MD_SIZE];
        unsigned int ml = 0;
        size_t n, i;
        uint64_t al = (uint64_t) hdr_b64.len * 8;

        if (cx == NULL) {
            return empty;
        }
        if (EVP_EncryptInit_ex(cx, ec, NULL, cek + half, iv) != 1
            || EVP_EncryptUpdate(cx, ct, &l, pt, (int) pt_len) != 1
            || EVP_EncryptFinal_ex(cx, ct + l, &l2) != 1)
        {
            EVP_CIPHER_CTX_free(cx);
            return empty;
        }
        EVP_CIPHER_CTX_free(cx);
        n = hdr_b64.len + iv_len + (size_t) (l + l2) + 8;
        mac_in = ngx_pnalloc(pool, n);
        if (mac_in == NULL) {
            return empty;
        }
        memcpy(mac_in, hdr_b64.data, hdr_b64.len);
        memcpy(mac_in + hdr_b64.len, iv, iv_len);
        memcpy(mac_in + hdr_b64.len + iv_len, ct, (size_t) (l + l2));
        for (i = 0; i < 8; i++) {
            mac_in[n - 1 - i] = (u_char) (al >> (i * 8));
        }
        if (HMAC(md, cek, (int) half, mac_in, n, macbuf, &ml) == NULL
            || ml < tag_len)
        {
            return empty;
        }
        memcpy(tag, macbuf, tag_len);
        iv_b64 = test_b64url(iv, iv_len, pool);
    }

    ek_b64 = test_b64url(ek, ek_len, pool);
    ct_b64 = test_b64url(ct, (size_t) (l + l2), pool);
    tag_b64 = test_b64url(tag, tag_len, pool);
    if (iv_b64.data == NULL || ek_b64.data == NULL || ct_b64.data == NULL
        || tag_b64.data == NULL)
    {
        return empty;
    }

    return test_pmprintf(pool, "%.*s.%.*s.%.*s.%.*s.%.*s",
                         (int) hdr_b64.len, hdr_b64.data,
                         (int) ek_b64.len, ek_b64.data,
                         (int) iv_b64.len, iv_b64.data,
                         (int) ct_b64.len, ct_b64.data,
                         (int) tag_b64.len, tag_b64.data);
}
