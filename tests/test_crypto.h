/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * test_crypto.h - cryptographic fixture helpers for nxe-jwx tests.
 *
 * These helpers generate keypairs, JWKs, and JWS signatures at
 * runtime so that JWS verification tests do not depend on external
 * fixture files or pre-generated material.
 */

#ifndef TEST_CRYPTO_H
#define TEST_CRYPTO_H

#include <ngx_config.h>
#include <ngx_core.h>

#include <openssl/evp.h>


/* Base64URL encode `len` bytes into a pool-allocated ngx_str_t (no padding). */
ngx_str_t test_b64url(const u_char *src, size_t len, ngx_pool_t *pool);


/*
 * Build a JWT compact serialization "header.payload.sig":
 *   - header_json / payload_json are JSON literals (not base64url)
 *   - sig is raw signature bytes (RSA/HMAC signature, or R||S for ECDSA)
 *
 * Returns an empty ngx_str_t on allocation failure.
 */
ngx_str_t test_jwt_build(const char *header_json, const char *payload_json,
    const u_char *sig, size_t sig_len, ngx_pool_t *pool);


/* Construct the signing input "header_b64.payload_b64" used to sign. */
ngx_str_t test_signing_input(const char *header_json, const char *payload_json,
    ngx_pool_t *pool);


/* Generate keypairs (caller must EVP_PKEY_free). */
EVP_PKEY *test_gen_rsa(int bits);
EVP_PKEY *test_gen_rsa_pss(int bits);
/* RSA key with the public exponent 2^64 + 1, which is 65 bits long */
EVP_PKEY *test_gen_rsa_long_exponent(int bits);
/*
 * RSA key assembled from two primes of the given sizes, so that an undersized
 * modulus is produced without asking the RSA key generator for one.
 */
EVP_PKEY *test_gen_rsa_from_primes(int p_bits, int q_bits);
EVP_PKEY *test_gen_ec(int nid);
EVP_PKEY *test_gen_ed25519(void);


/*
 * Build a JWK JSON literal (NOT base64url-wrapped) for the public part
 * of `pkey`.  `kid` and `alg` may be NULL.
 *
 *   test_jwk_rsa(pkey, kid, alg, pool)         -> {"kty":"RSA",...}
 *   test_jwk_ec(pkey, crv, kid, alg, pool)     -> {"kty":"EC",...}
 *   test_jwk_okp(pkey, crv, kid, alg, pool)    -> {"kty":"OKP",...}
 *   test_jwk_oct(secret, len, kid, alg, pool)  -> {"kty":"oct","k":"..."}
 */
ngx_str_t test_jwk_rsa(EVP_PKEY *pkey, const char *kid, const char *alg,
    ngx_pool_t *pool);
/* Private RSA JWK (n,e,d and, if with_crt, p,q,dp,dq,qi); kid/use may be NULL. */
ngx_str_t test_jwk_rsa_private(EVP_PKEY *pkey, const char *kid,
    const char *use, int with_crt, ngx_pool_t *pool);
/* 1 if d is odd, in (0, n), and fails the base 2 round trip for pkey. */
int test_rsa_d_is_in_range_but_wrong(EVP_PKEY *pkey, const u_char *d,
    size_t len);
ngx_str_t test_jwk_ec(EVP_PKEY *pkey, const char *crv, size_t coord_len,
    const char *kid, const char *alg, ngx_pool_t *pool);
ngx_str_t test_jwk_okp(EVP_PKEY *pkey, const char *crv, size_t key_len,
    const char *kid, const char *alg, ngx_pool_t *pool);
ngx_str_t test_jwk_oct(const u_char *secret, size_t len, const char *kid,
    const char *alg, ngx_pool_t *pool);


/*
 * Build a JWE compact token.  `kek` (oct) serves dir / A*KW / A*GCMKW;
 * `rsa_pub` serves RSA-OAEP*.  Returns an empty string on failure.
 */
/* Raw members (e.g. ",\"zip\":\"DEF\"") appended to the protected header. */
extern const char *test_jwe_extra_hdr;
extern const char *test_jwe_hdr_override;
/* Wrap a CEK of this length instead of the one "enc" requires (0: off). */
extern size_t test_jwe_oaep_cek_len;
extern size_t test_jwe_gcmkw_iv_len;
extern size_t test_jwe_gcmkw_tag_len;
/* Content iv length used to encrypt and authenticate (0: default). */
extern size_t test_jwe_iv_len;

ngx_str_t test_jwe_build(const char *alg, const char *enc, const char *kid,
    const u_char *kek, size_t kek_len, EVP_PKEY *rsa_pub,
    const u_char *pt, size_t pt_len, ngx_pool_t *pool);


/* Wrap one or more JWKs in a JWKS document {"keys":[...]}. */
ngx_str_t test_jwks_build(const ngx_str_t *jwks, size_t njwks,
    ngx_pool_t *pool);


/*
 * Sign `signing_input` with `pkey` using `digest` (NULL for EdDSA).
 * If `pss` is true, RSASSA-PSS padding is used.
 *
 * For ECDSA keys, the OpenSSL DER signature is converted to raw R||S
 * fixed at `coord_len` per component when coord_len > 0.
 *
 * Returns the raw signature bytes in *out / *out_len, allocated on
 * `pool`.  Returns NGX_OK on success.
 */
ngx_int_t test_sign(EVP_PKEY *pkey, const char *digest, int pss,
    size_t ec_coord_len,
    const u_char *msg, size_t msg_len,
    u_char **out, size_t *out_len, ngx_pool_t *pool);


/* HMAC sign.  `digest` is "SHA256"/"SHA384"/"SHA512". */
ngx_int_t test_hmac_sign(const u_char *key, size_t key_len,
    const char *digest, const u_char *msg, size_t msg_len,
    u_char **out, size_t *out_len, ngx_pool_t *pool);


/* Pool-allocated PEM-encoded SubjectPublicKeyInfo of pkey. */
ngx_str_t test_pem_pubkey(EVP_PKEY *pkey, ngx_pool_t *pool);


/*
 * Pool-allocated SubjectPublicKeyInfo of pkey as a "PUBLIC KEY" block
 * encrypted with legacy "Proc-Type" / "DEK-Info" headers.
 */
ngx_str_t test_pem_pubkey_encrypted(EVP_PKEY *pkey, const char *pass,
    ngx_pool_t *pool);


/* Pool-allocated PEM-encoded PKCS#8 private key of pkey. */
ngx_str_t test_pem_privkey(EVP_PKEY *pkey, ngx_pool_t *pool);
ngx_str_t test_pem_privkey_encrypted(EVP_PKEY *pkey, const char *pass,
    ngx_pool_t *pool);


#endif /* TEST_CRYPTO_H */
