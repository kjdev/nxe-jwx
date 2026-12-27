/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * nxe_jwx_jwks.c - JWKS document parsing and EVP_PKEY construction
 *
 * Supports OpenSSL 1.1.x and 3.0+.  The version split lives entirely
 * inside the build_*_key helpers; the rest of the file is identical
 * for both branches.
 *
 *   - JWKS:    {"keys": [{...}, ...]}        nxe_jwx_jwks_parse
 *   - keyval:  {"kid": "<PEM>", ...}         nxe_jwx_jwks_parse_keyval
 *
 * Each successfully decoded key produces an EVP_PKEY (or, with
 * NXE_JWX_HAVE_HMAC and a JWKS oct entry, a raw HMAC buffer) which is
 * freed by a pool cleanup handler.  The keyval parser only accepts
 * PEM public keys; HMAC secrets must be supplied via a JWKS oct entry
 * to avoid PEM->HMAC algorithm-confusion forgeries.
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#endif

#include <nxe_json.h>

#include "nxe_jwx.h"
#include "nxe_jwx_internal.h"
#include "nxe_jwx_thumbprint.h"


/* === Internal types === */

/* `struct nxe_jwx_key_s` and `nxe_jwx_kty_t` are defined in
 * nxe_jwx_internal.h so that nxe_jwx_jws.c can introspect keys
 * without exposing them through the public API. */

struct nxe_jwx_jwks_s {
    struct nxe_jwx_key_s *keys;     /* allocated on pool */
    ngx_uint_t            nkeys;

    /* Decryption keyset (parse_enc): never usable for verification. */
    ngx_flag_t            for_enc;

    /*
     * Pool cleanup handle registered by nxe_jwx_jwks_alloc.  Retained
     * so nxe_jwx_jwks_free can disarm it (handler := NULL) and release
     * the key material early without the pool teardown double-freeing.
     */
    ngx_pool_cleanup_t *cln;
};


/*
 * Which keys a document parse selects.  The two modes read the same
 * JWKS but never produce the same keyset: a verification keyset holds
 * public material only, while a decryption keyset holds the private
 * RSA keys and symmetric secrets that JWE needs.  Keeping them apart
 * means private key material never reaches the signature verifier.
 */
typedef enum {
    NXE_JWX_PARSE_SIG = 0,
    NXE_JWX_PARSE_ENC
} nxe_jwx_parse_mode_t;


/* === Curve table (EC keys) === */

typedef struct {
    const char *jwk_crv;            /* JWK "crv" */
    const char *ossl_name;          /* OpenSSL group name */
    size_t      coord_len;          /* expected length of x and y */
    int         nid;                /* OpenSSL NID (1.1.x path) */
} nxe_jwx_ec_curve_t;

static const nxe_jwx_ec_curve_t nxe_jwx_ec_curves[] = {
    { "P-256",     "prime256v1", 32, NID_X9_62_prime256v1 },
    { "P-384",     "secp384r1",  48, NID_secp384r1        },
    { "P-521",     "secp521r1",  66, NID_secp521r1        },
    { "secp256k1", "secp256k1",  32, NID_secp256k1        },
    { NULL, NULL, 0, 0 }
};


static const nxe_jwx_ec_curve_t *
nxe_jwx_lookup_ec_curve(const ngx_str_t *crv)
{
    const nxe_jwx_ec_curve_t *c;

    for (c = nxe_jwx_ec_curves; c->jwk_crv != NULL; c++) {
        size_t n = ngx_strlen(c->jwk_crv);
        if (crv->len == n
            && ngx_strncmp(crv->data, c->jwk_crv, n) == 0)
        {
            return c;
        }
    }
    return NULL;
}


/* === OKP curve table (Ed25519 / Ed448) === */

typedef struct {
    const char *jwk_crv;
    int         nid;
    size_t      key_len;            /* public-key octet length */
} nxe_jwx_okp_curve_t;

static const nxe_jwx_okp_curve_t nxe_jwx_okp_curves[] = {
    { "Ed25519", NID_ED25519, 32 },
    { "Ed448",   NID_ED448,   57 },
    { NULL, 0, 0 }
};


static const nxe_jwx_okp_curve_t *
nxe_jwx_lookup_okp_curve(const ngx_str_t *crv)
{
    const nxe_jwx_okp_curve_t *c;

    for (c = nxe_jwx_okp_curves; c->jwk_crv != NULL; c++) {
        size_t n = ngx_strlen(c->jwk_crv);
        if (crv->len == n
            && ngx_strncmp(crv->data, c->jwk_crv, n) == 0)
        {
            return c;
        }
    }
    return NULL;
}


/* === Common helpers === */

static ngx_int_t
nxe_jwx_b64url_field(nxe_json_t *parent, const char *name,
    ngx_str_t *out, ngx_pool_t *pool)
{
    nxe_json_t *node;
    ngx_str_t src;
    ngx_str_t src_mut;
    size_t decoded_max, i;

    out->data = NULL;
    out->len = 0;

    node = nxe_json_object_get(parent, name);
    if (node == NULL || nxe_json_type(node) != NXE_JSON_STRING) {
        return NGX_DECLINED;
    }

    if (nxe_json_string(node, &src) != NGX_OK || src.len == 0) {
        return NGX_DECLINED;
    }

    /*
     * ngx_decode_base64url stops at the first '=' and ignores the rest, so
     * the whole value is checked against the unpadded alphabet first.
     */
    for (i = 0; i < src.len; i++) {
        u_char ch = src.data[i];

        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z')
              || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'))
        {
            ngx_log_error(NGX_LOG_WARN, nxe_jwx_log(pool), 0,
                          "nxe_jwx: JWK field \"%s\" is not unpadded "
                          "base64url", name);
            return NGX_ERROR;
        }
    }

    decoded_max = ngx_base64_decoded_length(src.len);
    out->data = ngx_pnalloc(pool, decoded_max);
    if (out->data == NULL) {
        return NGX_ERROR;
    }
    src_mut.data = src.data;
    src_mut.len = src.len;

    if (ngx_decode_base64url(out, &src_mut) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, nxe_jwx_log(pool), 0,
                      "nxe_jwx: JWK field \"%s\" has an invalid base64url "
                      "length", name);
        return NGX_ERROR;
    }

    return NGX_OK;
}


static ngx_int_t
nxe_jwx_string_field(nxe_json_t *parent, const char *name, ngx_str_t *out)
{
    nxe_json_t *node;

    out->data = NULL;
    out->len = 0;

    node = nxe_json_object_get(parent, name);
    if (node == NULL || nxe_json_type(node) != NXE_JSON_STRING) {
        return NGX_DECLINED;
    }
    return nxe_json_string(node, out);
}


/*
 * nxe_json_string returns a zero-copy view into the parsed JSON.
 * After we free the JWKS root document the underlying buffer goes
 * away; copy the bytes into the pool so the keyset can outlive the
 * JSON node.
 */
static ngx_int_t
nxe_jwx_dup_str_to_pool(ngx_str_t *str, ngx_pool_t *pool)
{
    u_char *p;

    if (str->len == 0 || str->data == NULL) {
        str->data = NULL;
        str->len = 0;
        return NGX_OK;
    }
    p = ngx_pnalloc(pool, str->len);
    if (p == NULL) {
        return NGX_ERROR;
    }
    ngx_memcpy(p, str->data, str->len);
    str->data = p;
    return NGX_OK;
}


/* === Cleanup === */

static void
nxe_jwx_jwks_cleanup(void *data)
{
    nxe_jwx_jwks_t *jwks = data;
    ngx_uint_t i;

    if (jwks == NULL) {
        return;
    }

    for (i = 0; i < jwks->nkeys; i++) {
        struct nxe_jwx_key_s *k = &jwks->keys[i];

        if (k->pkey != NULL) {
            EVP_PKEY_free(k->pkey);
            k->pkey = NULL;
        }
#if (NXE_JWX_HAVE_HMAC)
        if (k->hmac_secret.data != NULL && k->hmac_secret.len > 0) {
            OPENSSL_cleanse(k->hmac_secret.data, k->hmac_secret.len);
            k->hmac_secret.len = 0;
        }
#endif
    }
}


void
nxe_jwx_jwks_free(nxe_jwx_jwks_t *jwks)
{
    if (jwks == NULL) {
        return;
    }

    /*
     * Disarm the pool cleanup handler before releasing the keys so the
     * eventual pool teardown becomes a no-op for this keyset.  nginx's
     * ngx_destroy_pool only invokes handlers that are non-NULL, so a
     * NULL handler is the supported way to cancel a registered cleanup
     * (the cleanup chain itself cannot be edited via the pool API).
     */
    if (jwks->cln != NULL) {
        jwks->cln->handler = NULL;
    }

    /*
     * Release the OpenSSL key material now.  nxe_jwx_jwks_cleanup is
     * idempotent (it NULLs each pkey and zeroes each secret length), so
     * a redundant call -- whether from a second nxe_jwx_jwks_free or a
     * cleanup handler that was somehow still armed -- is harmless.  The
     * pool-owned bookkeeping (keys array, kid/alg/crv copies) is left in
     * place; it is reclaimed when the parent pool is destroyed.
     */
    nxe_jwx_jwks_cleanup(jwks);
}


/* === Per-kty key construction === */

/*
 * Build an EVP_PKEY from RSA public components (n, e).
 *
 * Ownership contract: this helper does NOT take ownership of the
 * caller's BIGNUMs.  The 3.0+ path copies them into the OSSL_PARAM
 * structure; the 1.1.x path duplicates them via BN_dup before handing
 * the copies off to RSA_set0_key.  In both branches the caller is
 * responsible for freeing the original n_bn / e_bn after this returns.
 *
 * Returns NULL on failure.  Caller owns the returned EVP_PKEY.
 */
static EVP_PKEY *
nxe_jwx_build_rsa_key(const BIGNUM *n_bn, const BIGNUM *e_bn, ngx_log_t *log)
{
    EVP_PKEY *pkey = NULL;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;

    bld = OSSL_PARAM_BLD_new();
    if (bld == NULL) {
        goto out;
    }
    if (!OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n_bn)
        || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e_bn))
    {
        goto out;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    if (params == NULL) {
        goto out;
    }

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (ctx == NULL) {
        goto out;
    }
    if (EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
    {
        pkey = NULL;
        goto out;
    }

out:
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(ctx);
    if (pkey == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: EVP_PKEY_fromdata(RSA) failed");
    }
    return pkey;
#else
    RSA *rsa = NULL;
    BIGNUM *n_dup = NULL;
    BIGNUM *e_dup = NULL;

    /*
     * Duplicate the inputs so the caller does not need to know which
     * branch of OpenSSL we hit -- ownership stays with the caller for
     * both 1.1.x and 3.0+.
     */
    n_dup = BN_dup(n_bn);
    e_dup = BN_dup(e_bn);
    if (n_dup == NULL || e_dup == NULL) {
        goto err;
    }

    rsa = RSA_new();
    if (rsa == NULL) {
        goto err;
    }
    /* RSA_set0_key takes ownership of the duplicated BNs on success. */
    if (RSA_set0_key(rsa, n_dup, e_dup, NULL) != 1) {
        goto err;
    }
    n_dup = NULL;
    e_dup = NULL;

    pkey = EVP_PKEY_new();
    if (pkey == NULL) {
        goto err;
    }
    if (EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
        /*
         * EVP_PKEY_assign_RSA() does NOT take ownership of `rsa` on
         * failure, so we must free both pkey and rsa here.  The
         * subsequent goto-err path would only free pkey, leaving rsa
         * leaked.
         */
        EVP_PKEY_free(pkey);
        pkey = NULL;
        goto err;
    }
    /* On success the EVP_PKEY owns rsa; clear our local pointer. */
    rsa = NULL;
    return pkey;

err:
    if (pkey != NULL) {
        EVP_PKEY_free(pkey);
    }
    if (rsa != NULL) {
        RSA_free(rsa);
    }
    BN_free(n_dup);
    BN_free(e_dup);
    ngx_log_error(NGX_LOG_ERR, log, 0,
                  "nxe_jwx: failed to assemble RSA EVP_PKEY");
    return NULL;
#endif
}


/*
 * Build an RSA private-key EVP_PKEY for JWE decryption.
 *
 * bn[] is indexed by the NXE_JWX_RSA_* constants below.  n, e and d are
 * mandatory; the CRT parameters (p, q, dp, dq, qi) are either all set
 * or all NULL (RFC 7518 section 6.3.2 requires them to be given
 * together).  Like nxe_jwx_build_rsa_key, ownership of the BIGNUMs
 * stays with the caller on both OpenSSL branches.
 */
enum {
    NXE_JWX_RSA_N = 0, NXE_JWX_RSA_E, NXE_JWX_RSA_D,
    NXE_JWX_RSA_P, NXE_JWX_RSA_Q,
    NXE_JWX_RSA_DP, NXE_JWX_RSA_DQ, NXE_JWX_RSA_QI,
    NXE_JWX_RSA_NPARTS
};


static EVP_PKEY *
nxe_jwx_build_rsa_private_key(const BIGNUM *bn[NXE_JWX_RSA_NPARTS],
    ngx_log_t *log)
{
    EVP_PKEY *pkey = NULL;
    ngx_flag_t crt = bn[NXE_JWX_RSA_P] != NULL;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;

    bld = OSSL_PARAM_BLD_new();
    if (bld == NULL) {
        goto out;
    }
    if (!OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N,
                                bn[NXE_JWX_RSA_N])
        || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E,
                                   bn[NXE_JWX_RSA_E])
        || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_D,
                                   bn[NXE_JWX_RSA_D]))
    {
        goto out;
    }
    if (crt
        && (!OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR1,
                                    bn[NXE_JWX_RSA_P])
            || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR2,
                                       bn[NXE_JWX_RSA_Q])
            || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT1,
                                       bn[NXE_JWX_RSA_DP])
            || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT2,
                                       bn[NXE_JWX_RSA_DQ])
            || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_COEFFICIENT1,
                                       bn[NXE_JWX_RSA_QI])))
    {
        goto out;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    if (params == NULL) {
        goto out;
    }

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if (ctx == NULL) {
        goto out;
    }
    if (EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
    {
        pkey = NULL;
        goto out;
    }

out:
    /* The values hold d and the CRT values; OSSL_PARAM_free() keeps them. */
    if (params != NULL) {
        OSSL_PARAM *prm;

        for (prm = params; prm->key != NULL; prm++) {
            if (prm->data != NULL) {
                OPENSSL_cleanse(prm->data, prm->data_size);
            }
        }
    }
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(ctx);
    if (pkey == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: EVP_PKEY_fromdata(RSA private) failed");
    }
    return pkey;
#else
    RSA *rsa = NULL;
    BIGNUM *dup[NXE_JWX_RSA_NPARTS] = { NULL };
    int i;

    for (i = 0; i < NXE_JWX_RSA_NPARTS; i++) {
        if (bn[i] != NULL) {
            dup[i] = BN_dup(bn[i]);
            if (dup[i] == NULL) {
                goto err;
            }
            /* d, p, q and the CRT exponents are secret. */
            if (i >= NXE_JWX_RSA_D) {
                BN_set_flags(dup[i], BN_FLG_CONSTTIME);
            }
        }
    }

    rsa = RSA_new();
    if (rsa == NULL) {
        goto err;
    }
    /* Each set0 call takes ownership of the BNs it accepts. */
    if (RSA_set0_key(rsa, dup[NXE_JWX_RSA_N], dup[NXE_JWX_RSA_E],
                     dup[NXE_JWX_RSA_D]) != 1)
    {
        goto err;
    }
    dup[NXE_JWX_RSA_N] = dup[NXE_JWX_RSA_E] = dup[NXE_JWX_RSA_D] = NULL;

    if (crt) {
        if (RSA_set0_factors(rsa, dup[NXE_JWX_RSA_P], dup[NXE_JWX_RSA_Q])
            != 1)
        {
            goto err;
        }
        dup[NXE_JWX_RSA_P] = dup[NXE_JWX_RSA_Q] = NULL;

        if (RSA_set0_crt_params(rsa, dup[NXE_JWX_RSA_DP],
                                dup[NXE_JWX_RSA_DQ], dup[NXE_JWX_RSA_QI])
            != 1)
        {
            goto err;
        }
        dup[NXE_JWX_RSA_DP] = dup[NXE_JWX_RSA_DQ] = dup[NXE_JWX_RSA_QI] = NULL;
    }

    pkey = EVP_PKEY_new();
    if (pkey == NULL) {
        goto err;
    }
    if (EVP_PKEY_assign_RSA(pkey, rsa) != 1) {
        EVP_PKEY_free(pkey);
        pkey = NULL;
        goto err;
    }
    return pkey;

err:
    RSA_free(rsa);
    for (i = 0; i < NXE_JWX_RSA_NPARTS; i++) {
        BN_clear_free(dup[i]);
    }
    ngx_log_error(NGX_LOG_ERR, log, 0,
                  "nxe_jwx: failed to assemble RSA private EVP_PKEY");
    return NULL;
#endif
}


/*
 * Build an EVP_PKEY from EC public-key components (crv, x, y).
 *
 * `point` is the SEC1 uncompressed point: 0x04 || X || Y.
 */
static EVP_PKEY *
nxe_jwx_build_ec_key(const nxe_jwx_ec_curve_t *curve,
    const u_char *point, size_t point_len, ngx_log_t *log)
{
    EVP_PKEY *pkey = NULL;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_PKEY_CTX *ctx = NULL;
    OSSL_PARAM_BLD *bld = NULL;
    OSSL_PARAM *params = NULL;

    bld = OSSL_PARAM_BLD_new();
    if (bld == NULL) {
        goto out;
    }
    if (!OSSL_PARAM_BLD_push_utf8_string(bld,
                                         OSSL_PKEY_PARAM_GROUP_NAME,
                                         curve->ossl_name, 0))
    {
        goto out;
    }
    if (!OSSL_PARAM_BLD_push_octet_string(bld,
                                          OSSL_PKEY_PARAM_PUB_KEY, point,
                                          point_len))
    {
        goto out;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    if (params == NULL) {
        goto out;
    }

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (ctx == NULL) {
        goto out;
    }
    if (EVP_PKEY_fromdata_init(ctx) <= 0
        || EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_PUBLIC_KEY, params) <= 0)
    {
        pkey = NULL;
        goto out;
    }

out:
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(ctx);
    if (pkey == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: EVP_PKEY_fromdata(EC,%s) failed",
                      curve->ossl_name);
    }
    return pkey;
#else
    EC_KEY *ec = NULL;

    ec = EC_KEY_new_by_curve_name(curve->nid);
    if (ec == NULL) {
        goto err;
    }
    if (EC_KEY_oct2key(ec, point, point_len, NULL) != 1) {
        goto err;
    }

    pkey = EVP_PKEY_new();
    if (pkey == NULL) {
        goto err;
    }
    if (EVP_PKEY_assign_EC_KEY(pkey, ec) != 1) {
        /*
         * EVP_PKEY_assign_EC_KEY() does NOT take ownership of `ec` on
         * failure; free both pkey and ec here so the err path's single
         * cleanup branch does not leak the EC_KEY.
         */
        EVP_PKEY_free(pkey);
        pkey = NULL;
        goto err;
    }
    /* On success the EVP_PKEY owns ec; clear our local pointer. */
    ec = NULL;
    return pkey;

err:
    if (pkey != NULL) {
        EVP_PKEY_free(pkey);
    }
    if (ec != NULL) {
        EC_KEY_free(ec);
    }
    ngx_log_error(NGX_LOG_ERR, log, 0,
                  "nxe_jwx: failed to assemble EC EVP_PKEY (%s)",
                  curve->ossl_name);
    return NULL;
#endif
}


/*
 * Build an EVP_PKEY for an OKP (Ed25519 / Ed448) public key from raw
 * x bytes.  EVP_PKEY_new_raw_public_key() is supported on both 1.1.x
 * (>= 1.1.1) and 3.0+, so no version split is needed.
 */
static EVP_PKEY *
nxe_jwx_build_okp_key(const nxe_jwx_okp_curve_t *curve,
    const u_char *x, size_t x_len, ngx_log_t *log)
{
    EVP_PKEY *pkey;

    pkey = EVP_PKEY_new_raw_public_key(curve->nid, NULL, x, x_len);
    if (pkey == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: EVP_PKEY_new_raw_public_key(%s) failed",
                      curve->jwk_crv);
    }
    return pkey;
}


/*
 * JWE "alg" / "enc" names (RFC 7518).  Kept apart from the decryptor's
 * tables because a key carrying one of these must not verify signatures
 * even when this build cannot decrypt with it.
 */
typedef enum {
    NXE_JWX_ALG_USE_OTHER = 0,
    NXE_JWX_ALG_USE_JWE_RSA,
    NXE_JWX_ALG_USE_JWE_OCT,
    NXE_JWX_ALG_USE_JWE_UNSUPPORTED
} nxe_jwx_alg_use_t;


static nxe_jwx_alg_use_t
nxe_jwx_alg_use(const ngx_str_t *alg)
{
    static const struct {
        const char        *name;
        nxe_jwx_alg_use_t  use;
    } names[] = {
        { "RSA-OAEP",           NXE_JWX_ALG_USE_JWE_RSA },
        { "RSA-OAEP-256",       NXE_JWX_ALG_USE_JWE_RSA },
        { "RSA-OAEP-384",       NXE_JWX_ALG_USE_JWE_RSA },
        { "RSA-OAEP-512",       NXE_JWX_ALG_USE_JWE_RSA },
        { "dir",                NXE_JWX_ALG_USE_JWE_OCT },
        { "A128KW",             NXE_JWX_ALG_USE_JWE_OCT },
        { "A192KW",             NXE_JWX_ALG_USE_JWE_OCT },
        { "A256KW",             NXE_JWX_ALG_USE_JWE_OCT },
        { "A128GCMKW",          NXE_JWX_ALG_USE_JWE_OCT },
        { "A192GCMKW",          NXE_JWX_ALG_USE_JWE_OCT },
        { "A256GCMKW",          NXE_JWX_ALG_USE_JWE_OCT },
        { "A128GCM",            NXE_JWX_ALG_USE_JWE_OCT },
        { "A192GCM",            NXE_JWX_ALG_USE_JWE_OCT },
        { "A256GCM",            NXE_JWX_ALG_USE_JWE_OCT },
        { "A128CBC-HS256",      NXE_JWX_ALG_USE_JWE_OCT },
        { "A192CBC-HS384",      NXE_JWX_ALG_USE_JWE_OCT },
        { "A256CBC-HS512",      NXE_JWX_ALG_USE_JWE_OCT },
        { "RSA1_5",             NXE_JWX_ALG_USE_JWE_UNSUPPORTED },
        { "ECDH-ES",            NXE_JWX_ALG_USE_JWE_UNSUPPORTED },
        { "ECDH-ES+A128KW",     NXE_JWX_ALG_USE_JWE_UNSUPPORTED },
        { "ECDH-ES+A192KW",     NXE_JWX_ALG_USE_JWE_UNSUPPORTED },
        { "ECDH-ES+A256KW",     NXE_JWX_ALG_USE_JWE_UNSUPPORTED },
        { "PBES2-HS256+A128KW", NXE_JWX_ALG_USE_JWE_UNSUPPORTED },
        { "PBES2-HS384+A192KW", NXE_JWX_ALG_USE_JWE_UNSUPPORTED },
        { "PBES2-HS512+A256KW", NXE_JWX_ALG_USE_JWE_UNSUPPORTED },
    };
    ngx_uint_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (ngx_strlen(names[i].name) == alg->len
            && ngx_strncmp(alg->data, names[i].name, alg->len) == 0)
        {
            return names[i].use;
        }
    }
    return NXE_JWX_ALG_USE_OTHER;
}


/*
 * RFC 7517 "key_ops".  An absent member places no constraint; a present one
 * must be an array of strings naming an operation this keyset performs.
 */
static ngx_flag_t
nxe_jwx_key_ops_allow(nxe_json_t *jwk, nxe_jwx_parse_mode_t mode)
{
    nxe_json_t *ops, *op;
    ngx_str_t name;
    ngx_flag_t allowed = 0;
    size_t i, n;

    ops = nxe_json_object_get(jwk, "key_ops");
    if (ops == NULL) {
        return 1;
    }
    if (nxe_json_type(ops) != NXE_JSON_ARRAY) {
        return 0;
    }

    n = nxe_json_array_size(ops);
    for (i = 0; i < n; i++) {
        op = nxe_json_array_get(ops, i);
        if (op == NULL || nxe_json_type(op) != NXE_JSON_STRING
            || nxe_json_string(op, &name) != NGX_OK)
        {
            return 0;
        }
        if (mode == NXE_JWX_PARSE_SIG) {
            allowed |= name.len == 6
                       && ngx_strncmp(name.data, "verify", 6) == 0;
        } else {
            allowed |= (name.len == 7
                        && ngx_strncmp(name.data, "decrypt", 7) == 0)
                       || (name.len == 9
                           && ngx_strncmp(name.data, "unwrapKey", 9) == 0);
        }
    }

    return allowed;
}


/*
 * Exponent bounds for public and private keys alike: odd, at least 3, below
 * the modulus and at most NXE_JWX_MAX_RSA_EXPONENT_BITS.  e = 1 makes every
 * signature trivially forgeable.  A long e makes verification as slow as a
 * private-key operation, and OpenSSL cannot use one with a large modulus.
 */
static ngx_flag_t
nxe_jwx_rsa_exponent_ok(const BIGNUM *e, const BIGNUM *n)
{
    return BN_is_odd(e) && !BN_is_one(e) && !BN_is_negative(e)
           && BN_num_bits(e) <= NXE_JWX_MAX_RSA_EXPONENT_BITS
           && BN_cmp(e, n) < 0;
}


ngx_flag_t
nxe_jwx_rsa_pkey_exponent_ok(EVP_PKEY *pkey)
{
    ngx_flag_t ok = 0;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    BIGNUM *n = NULL, *e = NULL;

    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_N, &n) == 1
        && EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_E, &e) == 1)
    {
        ok = nxe_jwx_rsa_exponent_ok(e, n);
    }
    BN_free(n);
    BN_free(e);
#else
    const RSA *rsa;
    const BIGNUM *n = NULL, *e = NULL;

    /* EVP_PKEY_get1_RSA() returns NULL for RSA-PSS keys on 1.1.1 to 1.1.1d */
    rsa = EVP_PKEY_get0(pkey);
    if (rsa != NULL) {
        RSA_get0_key(rsa, &n, &e, NULL);
        ok = n != NULL && e != NULL && nxe_jwx_rsa_exponent_ok(e, n);
    }
#endif

    return ok;
}


/* === Per-kty parse: returns NGX_OK on success, NGX_DECLINED on
 * "unsupported / invalid skip-this-key", NGX_ERROR on hard error. === */

static ngx_int_t
nxe_jwx_parse_rsa(struct nxe_jwx_key_s *k, nxe_json_t *jwk,
    ngx_pool_t *pool, ngx_log_t *log)
{
    ngx_str_t n_bytes, e_bytes;
    BIGNUM *n_bn = NULL, *e_bn = NULL;
    ngx_int_t rc;

    /*
     * nxe_jwx_b64url_field distinguishes "field absent / empty" (NGX_DECLINED)
     * from internal failures such as allocation or malformed base64
     * (NGX_ERROR).  Surface the latter as a hard error so the caller can
     * reject the entire JWKS instead of silently skipping the key.
     */
    rc = nxe_jwx_b64url_field(jwk, "n", &n_bytes, pool);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: RSA jwk missing 'n'");
        return NGX_DECLINED;
    }
    rc = nxe_jwx_b64url_field(jwk, "e", &e_bytes, pool);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (rc != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: RSA jwk missing 'e'");
        return NGX_DECLINED;
    }

    n_bn = BN_bin2bn(n_bytes.data, (int) n_bytes.len, NULL);
    e_bn = BN_bin2bn(e_bytes.data, (int) e_bytes.len, NULL);
    if (n_bn == NULL || e_bn == NULL) {
        BN_free(n_bn);
        BN_free(e_bn);
        return NGX_ERROR;
    }

    /*
     * Bound the modulus length explicitly using BN_num_bits so the
     * check is independent of leading-zero stripping in the JWK
     * encoding.  A modulus below NXE_JWX_MIN_RSA_BITS is rejected as
     * insecure; one above NXE_JWX_MAX_RSA_BITS is rejected to bound
     * the cost of subsequent EVP_DigestVerify calls.
     */
    {
        int n_bits = BN_num_bits(n_bn);

        if (n_bits < NXE_JWX_MIN_RSA_BITS
            || n_bits > NXE_JWX_MAX_RSA_BITS)
        {
            ngx_log_error(NGX_LOG_ERR, log, 0,
                          "nxe_jwx: RSA modulus %d bits is outside "
                          "[%ui, %ui]",
                          n_bits,
                          (ngx_uint_t) NXE_JWX_MIN_RSA_BITS,
                          (ngx_uint_t) NXE_JWX_MAX_RSA_BITS);
            BN_free(n_bn);
            BN_free(e_bn);
            return NGX_DECLINED;
        }
    }

    if (!nxe_jwx_rsa_exponent_ok(e_bn, n_bn)) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: RSA jwk has an invalid \"e\"; skipped");
        BN_free(n_bn);
        BN_free(e_bn);
        return NGX_DECLINED;
    }

    /*
     * Build the EVP_PKEY without transferring ownership of n_bn / e_bn:
     * both 1.1.x and 3.0+ branches now copy the BNs internally so the
     * caller frees them unconditionally.
     */
    k->pkey = nxe_jwx_build_rsa_key(n_bn, e_bn, log);
    BN_free(n_bn);
    BN_free(e_bn);

    if (k->pkey == NULL) {
        return NGX_ERROR;
    }

    k->kty = NXE_JWX_KTY_RSA;
    return NGX_OK;
}


/*
 * Number of random bases tried after the fixed ones.  The bases a wrong d
 * round-trips form a proper subgroup (at most half of the group), so each
 * random base halves the chance of a false accept.
 */
#define NXE_JWX_RSA_CHECK_ROUNDS  8

/* NGX_OK: prime, NGX_DECLINED: composite, NGX_ERROR: OpenSSL failure */
static ngx_int_t
nxe_jwx_bn_is_prime(const BIGNUM *a, BN_CTX *ctx)
{
    int rc;

#if OPENSSL_VERSION_NUMBER < 0x30000000L
    rc = BN_is_prime_ex(a, BN_prime_checks, ctx, NULL);
#else
    rc = BN_check_prime(a, ctx, NULL);
#endif
    if (rc < 0) {
        return NGX_ERROR;
    }
    return rc == 1 ? NGX_OK : NGX_DECLINED;
}

/*
 * Checks that d inverts e for n, i.e. (m^e)^d == m (mod n).  OpenSSL imports
 * n, e and d without testing that they belong together, and a key without
 * CRT parameters has nothing else to catch a d copied from another key,
 * which would load fine and only fail when a token is decrypted.
 *
 * A single base is not enough: d may round-trip 2 when e*d == 1 only modulo
 * the (small) order of 2.  With p and q the relation is checked exactly
 * (p, q distinct primes, p*q == n, e*d == 1 mod lcm(p-1, q-1)); composite
 * factors would make that relation insufficient, so they are rejected.
 * Without p and q the bases 2 and n-1 plus random ones are tried.
 *
 * NGX_OK: consistent, NGX_DECLINED: not an RSA private key triple,
 * NGX_ERROR: allocation or OpenSSL failure.
 */
static ngx_int_t
nxe_jwx_rsa_check_private_exp(const BIGNUM *n, const BIGNUM *e,
    const BIGNUM *d, const BIGNUM *p, const BIGNUM *q)
{
    BN_CTX *ctx;
    BIGNUM *m, *c, *r, *p1, *q1, *g;
    ngx_int_t ret = NGX_ERROR, rc;
    int round;

    /* the constant-time exponentiation below needs an odd modulus */
    if (!BN_is_odd(n)) {
        return NGX_DECLINED;
    }

    /*
     * An even e cannot be coprime to the group order, and the random-base
     * probe below only means something for a valid public exponent.
     */
    if (!nxe_jwx_rsa_exponent_ok(e, n)) {
        return NGX_DECLINED;
    }

    ctx = BN_CTX_new();
    m = BN_new();
    c = BN_new();
    r = BN_new();
    p1 = BN_new();
    q1 = BN_new();
    g = BN_new();
    if (ctx == NULL || m == NULL || c == NULL || r == NULL
        || p1 == NULL || q1 == NULL || g == NULL)
    {
        goto done;
    }

    if (p != NULL && q != NULL) {
        /* r = p*q, g = gcd(p-1, q-1), c = lcm = (p-1)*(q-1)/g */
        if (!BN_mul(r, p, q, ctx)) {
            goto done;
        }
        if (BN_cmp(r, n) != 0) {
            ret = NGX_DECLINED;
            goto done;
        }
        if (!BN_sub(p1, p, BN_value_one()) || !BN_sub(q1, q, BN_value_one())) {
            goto done;
        }
        /* p or q == 1 is a malformed key, not an internal failure */
        if (BN_is_zero(p1) || BN_is_zero(q1) || BN_cmp(p, q) == 0) {
            ret = NGX_DECLINED;
            goto done;
        }

        /* the lcm relation below is exact only for distinct primes */
        rc = nxe_jwx_bn_is_prime(p, ctx);
        if (rc == NGX_OK) {
            rc = nxe_jwx_bn_is_prime(q, ctx);
        }
        if (rc != NGX_OK) {
            ret = rc;
            goto done;
        }

        if (!BN_gcd(g, p1, q1, ctx)
            || !BN_mul(c, p1, q1, ctx)
            || !BN_div(c, NULL, c, g, ctx)
            || !BN_mod_mul(r, e, d, c, ctx))
        {
            goto done;
        }
        ret = BN_is_one(r) ? NGX_OK : NGX_DECLINED;
        goto done;
    }

    /* round 0: m = 2, round 1: m = n-1, then random m in [2, n-2] */
    for (round = 0; round < 2 + NXE_JWX_RSA_CHECK_ROUNDS; round++) {
        if (round == 0) {
            if (!BN_set_word(m, 2)) {
                goto done;
            }
        } else if (round == 1) {
            if (!BN_sub(m, n, BN_value_one())) {
                goto done;
            }
        } else {
            if (!BN_sub(p1, n, BN_value_one())
                || !BN_rand_range(m, p1))
            {
                goto done;
            }
            if (BN_cmp(m, BN_value_one()) <= 0 && !BN_set_word(m, 3)) {
                goto done;
            }
        }
        if (!BN_mod_exp(c, m, e, n, ctx)
            || !BN_mod_exp_mont_consttime(r, c, d, n, ctx, NULL))
        {
            goto done;
        }
        if (BN_cmp(r, m) != 0) {
            ret = NGX_DECLINED;
            goto done;
        }
    }
    ret = NGX_OK;

done:
    if (ret == NGX_ERROR) {
        ERR_clear_error();
    }

    BN_clear_free(g);
    BN_clear_free(q1);
    BN_clear_free(p1);
    BN_clear_free(r);
    BN_clear_free(c);
    BN_clear_free(m);
    BN_CTX_free(ctx);

    return ret;
}


/*
 * Checks dp == d mod (p-1), dq == d mod (q-1), qi * q == 1 mod p and
 * qi < p.
 * OpenSSL imports the CRT values without relating them to p, q and d, so
 * an inconsistent set would load and only fail when a token is decrypted.
 *
 * NGX_OK: consistent, NGX_DECLINED: inconsistent, NGX_ERROR: failure.
 */
static ngx_int_t
nxe_jwx_rsa_check_crt(const BIGNUM *bn[NXE_JWX_RSA_NPARTS])
{
    BN_CTX *ctx;
    BIGNUM *t, *m;
    ngx_int_t ret = NGX_ERROR;

    ctx = BN_CTX_new();
    t = BN_new();
    m = BN_new();
    if (ctx == NULL || t == NULL || m == NULL) {
        goto done;
    }

    if (!BN_sub(m, bn[NXE_JWX_RSA_P], BN_value_one())
        || !BN_nnmod(t, bn[NXE_JWX_RSA_D], m, ctx))
    {
        goto done;
    }
    if (BN_cmp(t, bn[NXE_JWX_RSA_DP]) != 0) {
        ret = NGX_DECLINED;
        goto done;
    }

    if (!BN_sub(m, bn[NXE_JWX_RSA_Q], BN_value_one())
        || !BN_nnmod(t, bn[NXE_JWX_RSA_D], m, ctx))
    {
        goto done;
    }
    if (BN_cmp(t, bn[NXE_JWX_RSA_DQ]) != 0) {
        ret = NGX_DECLINED;
        goto done;
    }

    /* RFC 8017 3.2: qi + p would satisfy the congruence but is out of range */
    if (BN_cmp(bn[NXE_JWX_RSA_QI], bn[NXE_JWX_RSA_P]) >= 0) {
        ret = NGX_DECLINED;
        goto done;
    }

    if (!BN_mod_mul(t, bn[NXE_JWX_RSA_QI], bn[NXE_JWX_RSA_Q],
                    bn[NXE_JWX_RSA_P], ctx))
    {
        goto done;
    }
    ret = BN_is_one(t) ? NGX_OK : NGX_DECLINED;

done:
    if (ret == NGX_ERROR) {
        ERR_clear_error();
    }
    BN_clear_free(m);
    BN_clear_free(t);
    BN_CTX_free(ctx);
    return ret;
}


/*
 * Parse an RSA JWK that carries private material, for the decryption
 * keyset.  A JWK without "d" is a public key and is skipped: it cannot
 * decrypt anything.  The CRT parameters are optional but all-or-none.
 */
static ngx_int_t
nxe_jwx_parse_rsa_private(struct nxe_jwx_key_s *k, nxe_json_t *jwk,
    ngx_pool_t *pool, ngx_log_t *log)
{
    static const char *names[NXE_JWX_RSA_NPARTS] = {
        "n", "e", "d", "p", "q", "dp", "dq", "qi"
    };
    BIGNUM *bn[NXE_JWX_RSA_NPARTS] = { NULL };
    ngx_str_t bytes;
    ngx_uint_t present_crt = 0;
    ngx_int_t rc, ret = NGX_DECLINED;
    int i, n_bits;

    /* multi-prime keys cannot be rebuilt from p, q only */
    if (nxe_json_object_get(jwk, "oth") != NULL) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: multi-prime RSA jwk ('oth') is not supported");
        return NGX_DECLINED;
    }

    /*
     * Checked before any field is decoded so that a malformed public-only
     * entry is skipped instead of failing the whole document.
     */
    if (nxe_json_object_get(jwk, "d") == NULL) {
        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "nxe_jwx: RSA jwk has no private exponent 'd'; "
                      "skipped for decryption");
        return NGX_DECLINED;
    }

    for (i = 0; i < NXE_JWX_RSA_NPARTS; i++) {
        rc = nxe_jwx_b64url_field(jwk, names[i], &bytes, pool);
        if (rc == NGX_ERROR) {
            ret = NGX_ERROR;
            goto out;
        }
        if (rc != NGX_OK) {
            /* the helper returns DECLINED for absent and invalid alike */
            if (i >= NXE_JWX_RSA_P
                && nxe_json_object_get(jwk, names[i]) != NULL)
            {
                ngx_log_error(NGX_LOG_WARN, log, 0,
                              "nxe_jwx: RSA jwk has an invalid CRT "
                              "parameter '%s'", names[i]);
                goto out;
            }
            continue;
        }

        bn[i] = BN_bin2bn(bytes.data, (int) bytes.len, NULL);
        /* The decoded bytes live in the pool; do not leave secrets there. */
        OPENSSL_cleanse(bytes.data, bytes.len);
        if (bn[i] == NULL) {
            ret = NGX_ERROR;
            goto out;
        }
        if (i >= NXE_JWX_RSA_D) {
            BN_set_flags(bn[i], BN_FLG_CONSTTIME);
        }
        if (i >= NXE_JWX_RSA_P) {
            present_crt++;
        }
    }

    if (bn[NXE_JWX_RSA_N] == NULL || bn[NXE_JWX_RSA_E] == NULL
        || bn[NXE_JWX_RSA_D] == NULL)
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: RSA jwk missing or invalid 'n', 'e' or 'd'");
        goto out;
    }
    if (present_crt != 0 && present_crt != 5) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: RSA jwk has an incomplete set of CRT "
                      "parameters (p, q, dp, dq, qi)");
        goto out;
    }

    n_bits = BN_num_bits(bn[NXE_JWX_RSA_N]);
    if (n_bits < NXE_JWX_MIN_RSA_BITS || n_bits > NXE_JWX_MAX_RSA_BITS) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: RSA modulus %d bits is outside [%ui, %ui]",
                      n_bits,
                      (ngx_uint_t) NXE_JWX_MIN_RSA_BITS,
                      (ngx_uint_t) NXE_JWX_MAX_RSA_BITS);
        goto out;
    }

    /* 0 < d < n, the same bound OpenSSL's private key check applies */
    if (BN_is_zero(bn[NXE_JWX_RSA_D]) || BN_is_negative(bn[NXE_JWX_RSA_D])
        || BN_cmp(bn[NXE_JWX_RSA_D], bn[NXE_JWX_RSA_N]) >= 0)
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: RSA jwk private exponent 'd' is out of "
                      "range (0 < d < n)");
        goto out;
    }

    rc = nxe_jwx_rsa_check_private_exp(bn[NXE_JWX_RSA_N], bn[NXE_JWX_RSA_E],
                                       bn[NXE_JWX_RSA_D],
                                       bn[NXE_JWX_RSA_P],
                                       bn[NXE_JWX_RSA_Q]);
    if (rc != NGX_OK) {
        if (rc == NGX_DECLINED) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "nxe_jwx: RSA jwk private exponent 'd' does not "
                          "match 'n' and 'e'");
        } else {
            ret = NGX_ERROR;
        }
        goto out;
    }

    if (present_crt == 5) {
        rc = nxe_jwx_rsa_check_crt((const BIGNUM **) bn);
        if (rc != NGX_OK) {
            if (rc == NGX_DECLINED) {
                ngx_log_error(NGX_LOG_WARN, log, 0,
                              "nxe_jwx: RSA jwk CRT parameters do not match "
                              "'p', 'q' and 'd'");
            } else {
                ret = NGX_ERROR;
            }
            goto out;
        }
    }

    k->pkey = nxe_jwx_build_rsa_private_key((const BIGNUM **) bn, log);
    if (k->pkey == NULL) {
        ret = NGX_ERROR;
        goto out;
    }

    k->kty = NXE_JWX_KTY_RSA;
    ret = NGX_OK;

out:
    for (i = 0; i < NXE_JWX_RSA_NPARTS; i++) {
        BN_clear_free(bn[i]);
    }
    return ret;
}


static ngx_int_t
nxe_jwx_parse_ec(struct nxe_jwx_key_s *k, nxe_json_t *jwk,
    ngx_pool_t *pool, ngx_log_t *log)
{
    const nxe_jwx_ec_curve_t *curve;
    ngx_str_t x_bytes, y_bytes;
    u_char *point;
    size_t point_len;
    ngx_int_t rc;

    if (k->crv.len == 0) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: EC jwk missing 'crv'");
        return NGX_DECLINED;
    }
    curve = nxe_jwx_lookup_ec_curve(&k->crv);
    if (curve == NULL) {
        u_char log_buf[NXE_JWX_LOG_VALUE_SIZE];
        ngx_str_t crv = nxe_jwx_log_value(log_buf, &k->crv);

        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: unsupported EC crv \"%V\"", &crv);
        return NGX_DECLINED;
    }

    rc = nxe_jwx_b64url_field(jwk, "x", &x_bytes, pool);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (rc != NGX_OK || x_bytes.len != curve->coord_len) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: EC jwk x has unexpected length");
        return NGX_DECLINED;
    }
    rc = nxe_jwx_b64url_field(jwk, "y", &y_bytes, pool);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (rc != NGX_OK || y_bytes.len != curve->coord_len) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: EC jwk y has unexpected length");
        return NGX_DECLINED;
    }

    point_len = 1 + curve->coord_len * 2;
    point = ngx_pnalloc(pool, point_len);
    if (point == NULL) {
        return NGX_ERROR;
    }
    point[0] = 0x04;            /* uncompressed */
    ngx_memcpy(point + 1, x_bytes.data, curve->coord_len);
    ngx_memcpy(point + 1 + curve->coord_len, y_bytes.data, curve->coord_len);

    k->pkey = nxe_jwx_build_ec_key(curve, point, point_len, log);
    if (k->pkey == NULL) {
        return NGX_ERROR;
    }

    k->kty = NXE_JWX_KTY_EC;
    return NGX_OK;
}


static ngx_int_t
nxe_jwx_parse_okp(struct nxe_jwx_key_s *k, nxe_json_t *jwk,
    ngx_pool_t *pool, ngx_log_t *log)
{
    const nxe_jwx_okp_curve_t *curve;
    ngx_str_t x_bytes;
    ngx_int_t rc;

    if (k->crv.len == 0) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: OKP jwk missing 'crv'");
        return NGX_DECLINED;
    }
    curve = nxe_jwx_lookup_okp_curve(&k->crv);
    if (curve == NULL) {
        u_char log_buf[NXE_JWX_LOG_VALUE_SIZE];
        ngx_str_t crv = nxe_jwx_log_value(log_buf, &k->crv);

        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: unsupported OKP crv \"%V\"", &crv);
        return NGX_DECLINED;
    }

    rc = nxe_jwx_b64url_field(jwk, "x", &x_bytes, pool);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (rc != NGX_OK || x_bytes.len != curve->key_len) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: OKP jwk x has unexpected length");
        return NGX_DECLINED;
    }

    k->pkey = nxe_jwx_build_okp_key(curve, x_bytes.data, x_bytes.len, log);
    if (k->pkey == NULL) {
        return NGX_ERROR;
    }

    k->kty = NXE_JWX_KTY_OKP;
    return NGX_OK;
}


#if (NXE_JWX_HAVE_HMAC)
static ngx_int_t
nxe_jwx_parse_oct(struct nxe_jwx_key_s *k, nxe_json_t *jwk,
    ngx_pool_t *pool, ngx_log_t *log)
{
    ngx_int_t rc;

    rc = nxe_jwx_b64url_field(jwk, "k", &k->hmac_secret, pool);
    if (rc == NGX_ERROR) {
        return NGX_ERROR;
    }
    if (rc != NGX_OK || k->hmac_secret.len == 0) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: oct jwk missing 'k'");
        return NGX_DECLINED;
    }

    k->kty = NXE_JWX_KTY_OCT;
    return NGX_OK;
}
#endif


/*
 * Parse a single JWK object into k.  On success k holds a usable
 * pkey/secret.  Returns NGX_DECLINED if the key should be skipped
 * (unknown kty, unsupported crv, missing fields).  NGX_ERROR is for
 * hard internal errors (allocation, OpenSSL).
 */
static ngx_int_t
nxe_jwx_parse_one_key(struct nxe_jwx_key_s *k, nxe_json_t *jwk,
    ngx_pool_t *pool, ngx_log_t *log, nxe_jwx_parse_mode_t mode)
{
    ngx_str_t kty;
    ngx_str_t use;
    ngx_int_t rc;

    ngx_memzero(k, sizeof(*k));

    if (nxe_jwx_string_field(jwk, "kty", &kty) != NGX_OK) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: jwk missing 'kty'");
        return NGX_DECLINED;
    }

    /*
     * An absent RFC 7517 "use" places no constraint.  A present one must
     * name this keyset's purpose; an unknown or non-string value could
     * stand for any other purpose.
     */
    if (nxe_json_object_get(jwk, "use") != NULL
        && (nxe_jwx_string_field(jwk, "use", &use) != NGX_OK
            || use.len != 3
            || ngx_strncmp(use.data,
                           mode == NXE_JWX_PARSE_SIG ? "sig" : "enc", 3) != 0))
    {
        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "nxe_jwx: skipping JWK whose \"use\" does not allow "
                      "this use");
        return NGX_DECLINED;
    }

    if (!nxe_jwx_key_ops_allow(jwk, mode)) {
        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "nxe_jwx: skipping JWK whose \"key_ops\" does not "
                      "allow this use");
        return NGX_DECLINED;
    }

    /*
     * "kid" and "alg" are optional, but a present one that is not a
     * non-empty string must not be read as absent: the key would become a
     * kid-less fallback candidate or lose its algorithm pin.
     */
    rc = nxe_jwx_string_field(jwk, "kid", &k->kid);
    if (nxe_json_object_get(jwk, "kid") != NULL
        && (rc != NGX_OK || k->kid.len == 0))
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: JWK has an invalid \"kid\"; skipped");
        return NGX_DECLINED;
    }
    rc = nxe_jwx_string_field(jwk, "alg", &k->alg);
    if (nxe_json_object_get(jwk, "alg") != NULL
        && (rc != NGX_OK || k->alg.len == 0))
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: JWK has an invalid \"alg\"; skipped");
        return NGX_DECLINED;
    }
    if (k->alg.len > 0) {
        nxe_jwx_alg_use_t alg_use = nxe_jwx_alg_use(&k->alg);
        ngx_flag_t fits;

        if (mode == NXE_JWX_PARSE_SIG) {
            fits = alg_use == NXE_JWX_ALG_USE_OTHER;
        } else if (kty.len == 3 && ngx_strncmp(kty.data, "RSA", 3) == 0) {
            fits = alg_use == NXE_JWX_ALG_USE_JWE_RSA;
        } else {
            fits = alg_use == NXE_JWX_ALG_USE_JWE_OCT;
        }
        if (!fits) {
            u_char log_buf[NXE_JWX_LOG_VALUE_SIZE];
            ngx_str_t alg = nxe_jwx_log_value(log_buf, &k->alg);

            ngx_log_error(NGX_LOG_INFO, log, 0,
                          "nxe_jwx: skipping JWK whose \"alg\" \"%V\" is "
                          "for another use", &alg);
            return NGX_DECLINED;
        }
    }
#if (NXE_JWX_HAVE_HMAC)
    /*
     * An unpinned secret would serve dir, AES key wrap and AES-GCM key
     * wrap alike.
     */
    if (mode == NXE_JWX_PARSE_ENC && k->alg.len == 0
        && kty.len == 3 && ngx_strncmp(kty.data, "oct", 3) == 0)
    {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: oct JWK for decryption has no \"alg\"; "
                      "skipped");
        return NGX_DECLINED;
    }
#endif
    (void) nxe_jwx_string_field(jwk, "crv", &k->crv);

    /*
     * The above accessors return zero-copy views into the JSON
     * document; copy them into the pool so the keyset survives the
     * eventual nxe_json_free(root).
     */
    if (nxe_jwx_dup_str_to_pool(&k->kid, pool) != NGX_OK
        || nxe_jwx_dup_str_to_pool(&k->alg, pool) != NGX_OK
        || nxe_jwx_dup_str_to_pool(&k->crv, pool) != NGX_OK)
    {
        return NGX_ERROR;
    }

    if (mode == NXE_JWX_PARSE_ENC
        && !(kty.len == 3 && ngx_strncmp(kty.data, "RSA", 3) == 0)
#if (NXE_JWX_HAVE_HMAC)
        && !(kty.len == 3 && ngx_strncmp(kty.data, "oct", 3) == 0)
#endif
        )
    {
        /* No supported JWE key management algorithm uses EC / OKP keys. */
        u_char log_buf[NXE_JWX_LOG_VALUE_SIZE];
        ngx_str_t value = nxe_jwx_log_value(log_buf, &kty);

        ngx_log_error(NGX_LOG_INFO, log, 0,
                      "nxe_jwx: kty \"%V\" is not usable for decryption",
                      &value);
        return NGX_DECLINED;
    }

    if (kty.len == 3 && ngx_strncmp(kty.data, "RSA", 3) == 0) {
        rc = mode == NXE_JWX_PARSE_ENC
             ? nxe_jwx_parse_rsa_private(k, jwk, pool, log)
             : nxe_jwx_parse_rsa(k, jwk, pool, log);
    } else if (kty.len == 2 && ngx_strncmp(kty.data, "EC", 2) == 0) {
        rc = nxe_jwx_parse_ec(k, jwk, pool, log);
    } else if (kty.len == 3 && ngx_strncmp(kty.data, "OKP", 3) == 0) {
        rc = nxe_jwx_parse_okp(k, jwk, pool, log);
#if (NXE_JWX_HAVE_HMAC)
    } else if (kty.len == 3 && ngx_strncmp(kty.data, "oct", 3) == 0) {
        rc = nxe_jwx_parse_oct(k, jwk, pool, log);
#endif
    } else {
        u_char log_buf[NXE_JWX_LOG_VALUE_SIZE];
        ngx_str_t value = nxe_jwx_log_value(log_buf, &kty);

        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: unsupported kty \"%V\"", &value);
        return NGX_DECLINED;
    }

    if (rc == NGX_OK && nxe_jwx_jwk_thumbprint(k, pool) == NGX_ERROR) {
        ngx_log_error(NGX_LOG_WARN, log, 0,
                      "nxe_jwx: failed to compute JWK thumbprint");
    }

    return rc;
}


/* === Top-level parse functions === */

static nxe_jwx_jwks_t *
nxe_jwx_jwks_alloc(ngx_pool_t *pool, ngx_uint_t capacity)
{
    nxe_jwx_jwks_t *jwks;
    ngx_pool_cleanup_t *cln;

    jwks = ngx_pcalloc(pool, sizeof(*jwks));
    if (jwks == NULL) {
        return NULL;
    }
    jwks->keys = ngx_pcalloc(pool, sizeof(*jwks->keys) * capacity);
    if (jwks->keys == NULL) {
        return NULL;
    }
    jwks->nkeys = 0;

    cln = ngx_pool_cleanup_add(pool, 0);
    if (cln == NULL) {
        return NULL;
    }
    cln->handler = nxe_jwx_jwks_cleanup;
    cln->data = jwks;
    jwks->cln = cln;

    return jwks;
}


static nxe_jwx_jwks_t *
nxe_jwx_jwks_parse_doc(const ngx_str_t *jwks_json, ngx_pool_t *pool,
    nxe_jwx_parse_mode_t mode)
{
    nxe_jwx_jwks_t *jwks;
    nxe_json_t *root, *keys_node, *jwk;
    ngx_str_t input;
    ngx_log_t *log;
    size_t nkeys;
    ngx_uint_t i;

    if (pool == NULL || jwks_json == NULL || jwks_json->data == NULL) {
        return NULL;
    }
    log = nxe_jwx_log(pool);

    if (jwks_json->len == 0 || jwks_json->len > NXE_JWX_MAX_JWKS_SIZE) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: JWKS document size out of range");
        return NULL;
    }

    input.data = jwks_json->data;
    input.len = jwks_json->len;
    /* No pool: nxe-json would log fragments of the key material. */
    root = nxe_json_parse_untrusted(&input, NULL);
    if (root == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: failed to parse JWKS as JSON "
                      "within nxe-json limits");
        return NULL;
    }
    if (nxe_json_type(root) != NXE_JSON_OBJECT) {
        ngx_log_error(NGX_LOG_ERR, log, 0, "nxe_jwx: JWKS root is not object");
        nxe_json_free(root);
        return NULL;
    }

    keys_node = nxe_json_object_get(root, "keys");
    if (keys_node == NULL || nxe_json_type(keys_node) != NXE_JSON_ARRAY) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: JWKS missing 'keys' array");
        nxe_json_free(root);
        return NULL;
    }

    nkeys = nxe_json_array_size(keys_node);
    if (nkeys > NXE_JWX_MAX_JWKS_KEYS) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: JWKS contains more than %ui keys",
                      (ngx_uint_t) NXE_JWX_MAX_JWKS_KEYS);
        nxe_json_free(root);
        return NULL;
    }

    jwks = nxe_jwx_jwks_alloc(pool, nkeys ? (ngx_uint_t) nkeys : 1);
    if (jwks == NULL) {
        nxe_json_free(root);
        return NULL;
    }
    jwks->for_enc = mode == NXE_JWX_PARSE_ENC;

    for (i = 0; i < nkeys; i++) {
        ngx_int_t rc;

        jwk = nxe_json_array_get(keys_node, i);
        if (jwk == NULL || nxe_json_type(jwk) != NXE_JSON_OBJECT) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "nxe_jwx: JWKS keys[%ui] is not an object", i);
            continue;
        }

        rc = nxe_jwx_parse_one_key(&jwks->keys[jwks->nkeys], jwk, pool, log,
                                   mode);
        if (rc == NGX_OK) {
            jwks->nkeys++;
        } else if (rc == NGX_ERROR) {
            nxe_json_free(root);
            nxe_jwx_jwks_free(jwks);
            return NULL;
        }
        /* NGX_DECLINED: skip this key, keep going. */
    }

    nxe_json_free(root);

    if (jwks->nkeys == 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: JWKS produced zero usable keys");
        return NULL;
    }

    return jwks;
}


nxe_jwx_jwks_t *
nxe_jwx_jwks_parse(const ngx_str_t *jwks_json, ngx_pool_t *pool)
{
    return nxe_jwx_jwks_parse_doc(jwks_json, pool, NXE_JWX_PARSE_SIG);
}


nxe_jwx_jwks_t *
nxe_jwx_jwks_parse_enc(const ngx_str_t *jwks_json, ngx_pool_t *pool)
{
    return nxe_jwx_jwks_parse_doc(jwks_json, pool, NXE_JWX_PARSE_ENC);
}


/*
 * Helper for nxe_jwx_jwks_parse_keyval: try to interpret a value as an
 * unencrypted PEM public key.  Returns an EVP_PKEY on success, NULL
 * otherwise (no logging at info level; PEM-vs-raw is a normal
 * try-and-fall-through).
 */
static EVP_PKEY *
nxe_jwx_load_pem_pubkey(const ngx_str_t *pem)
{
    BIO *bio;
    EVP_PKEY *pkey;

    bio = BIO_new_mem_buf(pem->data, (int) pem->len);
    if (bio == NULL) {
        ERR_clear_error();
        return NULL;
    }
    pkey = PEM_read_bio_PUBKEY(bio, NULL, nxe_jwx_no_passphrase_cb, NULL);
    BIO_free(bio);
    if (pkey == NULL) {
        ERR_clear_error();
    }
    return pkey;
}


/*
 * Map an EVP_PKEY's base id back into the nxe_jwx_kty_t enum so the
 * verifier's compatibility check accepts EC / OKP PEMs as well as RSA.
 * Returns NXE_JWX_KTY_UNKNOWN if the key type is not supported.
 */
static nxe_jwx_kty_t
nxe_jwx_kty_from_pkey(EVP_PKEY *pkey)
{
    switch (EVP_PKEY_base_id(pkey)) {
    case EVP_PKEY_RSA:
    case EVP_PKEY_RSA_PSS:
        return NXE_JWX_KTY_RSA;
    case EVP_PKEY_EC:
        return NXE_JWX_KTY_EC;
    case EVP_PKEY_ED25519:
    case EVP_PKEY_ED448:
        return NXE_JWX_KTY_OKP;
    default:
        return NXE_JWX_KTY_UNKNOWN;
    }
}


/*
 * Reverse-lookup an EC EVP_PKEY's curve entry so a PEM-only keyval
 * source (which has no "crv" JSON field to read) can still populate
 * k->crv for RFC 7638 thumbprint computation.
 */
static const nxe_jwx_ec_curve_t *
nxe_jwx_ec_curve_from_pkey(EVP_PKEY *pkey)
{
    const nxe_jwx_ec_curve_t *c;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    char name[80];
    size_t name_len = 0;

    if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
                                       name, sizeof(name), &name_len)
        != 1)
    {
        return NULL;
    }
    for (c = nxe_jwx_ec_curves; c->jwk_crv != NULL; c++) {
        if (ngx_strcmp(c->ossl_name, name) == 0) {
            return c;
        }
    }
    return NULL;
#else
    EC_KEY *ec;
    const EC_GROUP *group;
    int nid = NID_undef;

    ec = EVP_PKEY_get1_EC_KEY(pkey);
    if (ec == NULL) {
        return NULL;
    }
    group = EC_KEY_get0_group(ec);
    if (group != NULL) {
        nid = EC_GROUP_get_curve_name(group);
    }
    EC_KEY_free(ec);

    if (nid == NID_undef) {
        return NULL;
    }
    for (c = nxe_jwx_ec_curves; c->jwk_crv != NULL; c++) {
        if (c->nid == nid) {
            return c;
        }
    }
    return NULL;
#endif
}


/*
 * Reverse-lookup an OKP EVP_PKEY's curve entry.  EVP_PKEY_base_id
 * already distinguishes Ed25519 from Ed448, so no version-specific
 * introspection is required here.
 */
static const nxe_jwx_okp_curve_t *
nxe_jwx_okp_curve_from_pkey(EVP_PKEY *pkey)
{
    const nxe_jwx_okp_curve_t *c;
    int nid;

    nid = EVP_PKEY_base_id(pkey);
    for (c = nxe_jwx_okp_curves; c->jwk_crv != NULL; c++) {
        if (c->nid == nid) {
            return c;
        }
    }
    return NULL;
}


nxe_jwx_jwks_t *
nxe_jwx_jwks_parse_keyval(const ngx_str_t *keyval_json, ngx_pool_t *pool)
{
    nxe_jwx_jwks_t *jwks;
    nxe_json_t *root;
    nxe_json_iter_t *it;
    ngx_str_t input;
    ngx_log_t *log;
    size_t nkeys;

    /*
     * Keyval document layout:  { "<kid>": "<PEM>", ... }
     *
     * Each value must be a PEM-encoded public key (RSA / EC / OKP).
     * Successful PEM load determines the key type via the underlying
     * EVP_PKEY; any value that does not parse as PEM is skipped with
     * a warning, as is an RSA key whose modulus is outside
     * [NXE_JWX_MIN_RSA_BITS, NXE_JWX_MAX_RSA_BITS].
     *
     * HMAC (oct) secrets are NOT accepted here even when the library
     * is built with NXE_JWX_HAVE_HMAC: a fall-through to "treat the
     * raw bytes as an HMAC secret" would let a typo'd PEM value be
     * used to forge tokens via the classic RSA/EC -> HS* algorithm-
     * confusion attack, because the operator's "public" PEM text is
     * itself public.  Operators that need HMAC must use a proper
     * JWKS document with `kty: "oct"` entries.
     *
     * The iteration is driven by nxe_json_object_iter*; the document
     * size and key count are bounded by the same DoS limits used for
     * proper JWKS documents.
     */

    if (pool == NULL || keyval_json == NULL || keyval_json->data == NULL) {
        return NULL;
    }
    log = nxe_jwx_log(pool);

    if (keyval_json->len == 0 || keyval_json->len > NXE_JWX_MAX_JWKS_SIZE) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: keyval document size out of range");
        return NULL;
    }

    input.data = keyval_json->data;
    input.len = keyval_json->len;
    /* No pool: nxe-json would log fragments of the key material. */
    root = nxe_json_parse_untrusted(&input, NULL);
    if (root == NULL) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: failed to parse keyval as JSON "
                      "within nxe-json limits");
        return NULL;
    }
    if (nxe_json_type(root) != NXE_JSON_OBJECT) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: keyval root is not object");
        nxe_json_free(root);
        return NULL;
    }

    nkeys = nxe_json_object_size(root);
    if (nkeys == 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: keyval document is empty");
        nxe_json_free(root);
        return NULL;
    }
    if (nkeys > NXE_JWX_MAX_JWKS_KEYS) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: keyval contains more than %ui keys",
                      (ngx_uint_t) NXE_JWX_MAX_JWKS_KEYS);
        nxe_json_free(root);
        return NULL;
    }

    jwks = nxe_jwx_jwks_alloc(pool, (ngx_uint_t) nkeys);
    if (jwks == NULL) {
        nxe_json_free(root);
        return NULL;
    }

    for (it = nxe_json_object_iter(root);
         it != NULL;
         it = nxe_json_object_iter_next(root, it))
    {
        ngx_str_t kid;
        ngx_str_t log_kid;
        u_char log_buf[NXE_JWX_LOG_VALUE_SIZE];
        ngx_str_t val;
        nxe_json_t *val_node;
        struct nxe_jwx_key_s *k;
        EVP_PKEY *pkey;
        nxe_jwx_kty_t kty;

        if (nxe_jwx_jwks_count(jwks) >= NXE_JWX_MAX_JWKS_KEYS) {
            break;
        }

        if (nxe_json_object_iter_key(it, &kid) != NGX_OK) {
            continue;
        }
        if (kid.len == 0) {
            /*
             * RFC 7517 leaves "kid" optional, but a JSON object key
             * of "" is almost certainly a configuration mistake: the
             * resulting key would silently become a kid-less fallback
             * candidate at verification time.  Reject the entry so
             * operators notice the typo.
             */
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "nxe_jwx: keyval has an empty kid; skipped");
            continue;
        }
        log_kid = nxe_jwx_log_value(log_buf, &kid);

        val_node = nxe_json_object_iter_value(it);
        if (val_node == NULL || nxe_json_type(val_node) != NXE_JSON_STRING) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "nxe_jwx: keyval \"%V\" is not a string; skipped",
                          &log_kid);
            continue;
        }
        if (nxe_json_string(val_node, &val) != NGX_OK || val.len == 0) {
            continue;
        }

        k = &jwks->keys[jwks->nkeys];

        pkey = nxe_jwx_load_pem_pubkey(&val);
        if (pkey == NULL) {
            /*
             * Reject anything that isn't a valid PEM public key.  We
             * deliberately do not fall back to "store as raw HMAC
             * secret": that path is reachable by a single typo in
             * the operator's PEM and would let the (public) PEM text
             * be used as an HMAC key, enabling RSA/EC -> HS*
             * algorithm-confusion forgeries.  HMAC secrets must go
             * through a proper JWKS oct entry.
             */
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "nxe_jwx: keyval \"%V\" is not a valid PEM public"
                          " key; skipped",
                          &log_kid);
            continue;
        }
        kty = nxe_jwx_kty_from_pkey(pkey);
        if (kty == NXE_JWX_KTY_UNKNOWN) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "nxe_jwx: keyval \"%V\" has unsupported PEM key type",
                          &log_kid);
            EVP_PKEY_free(pkey);
            continue;
        }
        if (kty == NXE_JWX_KTY_RSA) {
            if (EVP_PKEY_bits(pkey) < NXE_JWX_MIN_RSA_BITS
                || EVP_PKEY_bits(pkey) > NXE_JWX_MAX_RSA_BITS)
            {
                ngx_log_error(NGX_LOG_WARN, log, 0,
                              "nxe_jwx: keyval \"%V\" RSA modulus %d bits is"
                              " outside [%ui, %ui]; skipped",
                              &log_kid, EVP_PKEY_bits(pkey),
                              (ngx_uint_t) NXE_JWX_MIN_RSA_BITS,
                              (ngx_uint_t) NXE_JWX_MAX_RSA_BITS);
                EVP_PKEY_free(pkey);
                continue;
            }
            if (!nxe_jwx_rsa_pkey_exponent_ok(pkey)) {
                ngx_log_error(NGX_LOG_WARN, log, 0,
                              "nxe_jwx: keyval \"%V\" has an invalid RSA public"
                              " exponent; skipped",
                              &log_kid);
                ERR_clear_error();
                EVP_PKEY_free(pkey);
                continue;
            }
        } else if (kty == NXE_JWX_KTY_EC) {
            const nxe_jwx_ec_curve_t *curve;

            curve = nxe_jwx_ec_curve_from_pkey(pkey);
            if (curve == NULL) {
                ngx_log_error(NGX_LOG_WARN, log, 0,
                              "nxe_jwx: keyval \"%V\" has an unsupported EC"
                              " curve; skipped",
                              &log_kid);
                EVP_PKEY_free(pkey);
                continue;
            }
            k->crv.data = (u_char *) curve->jwk_crv;
            k->crv.len = ngx_strlen(curve->jwk_crv);
        } else if (kty == NXE_JWX_KTY_OKP) {
            const nxe_jwx_okp_curve_t *curve;

            curve = nxe_jwx_okp_curve_from_pkey(pkey);
            if (curve == NULL) {
                ngx_log_error(NGX_LOG_WARN, log, 0,
                              "nxe_jwx: keyval \"%V\" has an unsupported OKP"
                              " curve; skipped",
                              &log_kid);
                EVP_PKEY_free(pkey);
                continue;
            }
            k->crv.data = (u_char *) curve->jwk_crv;
            k->crv.len = ngx_strlen(curve->jwk_crv);
        }

        k->pkey = pkey;
        k->kty = kty;

        k->kid = kid;
        if (nxe_jwx_dup_str_to_pool(&k->kid, pool) != NGX_OK) {
            EVP_PKEY_free(k->pkey);
            k->pkey = NULL;
            nxe_json_free(root);
            return NULL;
        }

        if (nxe_jwx_jwk_thumbprint(k, pool) == NGX_ERROR) {
            ngx_log_error(NGX_LOG_WARN, log, 0,
                          "nxe_jwx: failed to compute JWK thumbprint for"
                          " keyval \"%V\"", &log_kid);
        }

        jwks->nkeys++;
    }

    nxe_json_free(root);

    if (jwks->nkeys == 0) {
        ngx_log_error(NGX_LOG_ERR, log, 0,
                      "nxe_jwx: keyval produced zero usable keys");
        return NULL;
    }

    return jwks;
}


ngx_uint_t
nxe_jwx_jwks_count(const nxe_jwx_jwks_t *jwks)
{
    return jwks != NULL ? jwks->nkeys : 0;
}


struct nxe_jwx_key_s *
nxe_jwx_jwks_find_by_kid(const nxe_jwx_jwks_t *jwks, const ngx_str_t *kid)
{
    ngx_uint_t i;

    if (jwks == NULL || kid == NULL || kid->len == 0 || kid->data == NULL) {
        return NULL;
    }

    for (i = 0; i < jwks->nkeys; i++) {
        struct nxe_jwx_key_s *k = &jwks->keys[i];

        if (k->kid.len > 0 && nxe_jwx_str_eq(&k->kid, kid)) {
            return k;
        }
    }
    return NULL;
}


struct nxe_jwx_key_s *
nxe_jwx_jwks_find_by_thumbprint(const nxe_jwx_jwks_t *jwks,
    const ngx_str_t *thumbprint)
{
    ngx_uint_t i;

    if (jwks == NULL || thumbprint == NULL || thumbprint->len == 0
        || thumbprint->data == NULL)
    {
        return NULL;
    }

    for (i = 0; i < jwks->nkeys; i++) {
        struct nxe_jwx_key_s *k = &jwks->keys[i];

        if (k->thumbprint.len > 0 && nxe_jwx_str_eq(&k->thumbprint,
                                                    thumbprint))
        {
            return k;
        }
    }
    return NULL;
}


ngx_flag_t
nxe_jwx_jwks_has_kid(const nxe_jwx_jwks_t *jwks, const ngx_str_t *kid)
{
    return nxe_jwx_jwks_find_by_kid(jwks, kid) != NULL ? 1 : 0;
}


ngx_int_t
nxe_jwx_jwks_thumbprint(const nxe_jwx_jwks_t *jwks, ngx_uint_t i,
    ngx_str_t *out)
{
    const struct nxe_jwx_key_s *k;

    if (jwks == NULL || out == NULL || i >= jwks->nkeys) {
        return NGX_DECLINED;
    }

    k = &jwks->keys[i];
    if (k->thumbprint.len == 0) {
        return NGX_DECLINED;
    }

    *out = k->thumbprint;
    return NGX_OK;
}


ngx_flag_t
nxe_jwx_jwks_has_thumbprint(const nxe_jwx_jwks_t *jwks,
    const ngx_str_t *thumbprint)
{
    return nxe_jwx_jwks_find_by_thumbprint(jwks, thumbprint) != NULL ? 1 : 0;
}


/* Internal accessors used by nxe_jwx_jws.c. */

ngx_uint_t
nxe_jwx_jwks_size_internal(const nxe_jwx_jwks_t *jwks)
{
    return jwks != NULL ? jwks->nkeys : 0;
}


ngx_flag_t
nxe_jwx_jwks_for_enc(const nxe_jwx_jwks_t *jwks)
{
    return jwks != NULL && jwks->for_enc;
}


struct nxe_jwx_key_s *
nxe_jwx_jwks_key_at(const nxe_jwx_jwks_t *jwks, ngx_uint_t i)
{
    if (jwks == NULL || i >= jwks->nkeys) {
        return NULL;
    }
    return &jwks->keys[i];
}
