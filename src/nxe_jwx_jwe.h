/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * nxe_jwx_jwe.h - JWE (RFC 7516) compact-serialization decryption
 */

#ifndef _NXE_JWX_JWE_H_INCLUDED_
#define _NXE_JWX_JWE_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>


/*
 * Decrypt a JWE compact serialization (5 segments) with a keyset
 * produced by nxe_jwx_jwks_parse_enc().
 *
 * Supported "enc": A128GCM, A192GCM, A256GCM,
 *                  A128CBC-HS256, A192CBC-HS384, A256CBC-HS512.
 * Supported "alg": RSA-OAEP, RSA-OAEP-256, RSA-OAEP-384, RSA-OAEP-512,
 *                  and, only when built with NXE_JWX_HAVE_HMAC (they
 *                  need oct keys):
 *                  dir, A128KW, A192KW, A256KW,
 *                  A128GCMKW, A192GCMKW, A256GCMKW.
 * Everything else (RSA1_5, ECDH-ES*, PBES2-*, "zip", any "crit") is
 * rejected.
 *
 * "keys" must come from nxe_jwx_jwks_parse_enc(); any other keyset is
 * NGX_DECLINED.
 *
 * Key selection follows the same kid-strict policy as
 * nxe_jwx_jws_verify(): a token kid pins the keys that carry it; an
 * unknown kid falls back to kid-less keys; no kid tries every
 * compatible key.  A token kid that is present but empty or not a
 * string is NGX_DECLINED.  A JWK "alg" must equal the token's alg.  The one
 * exception is "dir": there a JWK "alg" equal to the token's content
 * encryption algorithm ("enc", e.g. A128GCM) is accepted as well.
 *
 * For RSA-OAEP*, at most NXE_JWX_MAX_JWE_RSA_TRIALS private-key operations
 * are run per call, in keyset order; keys whose "alg" or modulus size do
 * not fit the token are skipped without counting.  A keyset holding more
 * eligible keys than that needs distinct kids, sent by the token, for the
 * later ones to be reachable.  Skipping an eligible key because of the
 * limit is logged at NGX_LOG_INFO when no key decrypts the token.
 *
 * On success *plaintext points at a pool-allocated buffer.
 *
 * Return value:
 *   NGX_OK        decrypted; the content was encrypted for one of the
 *                 keys and has not been modified
 *   NGX_DECLINED  malformed token, unsupported algorithm, no usable
 *                 key, or authentication failure.  These are
 *                 indistinguishable to the caller by design
 *                 (oracle-resistant).  Reasons, where logged, are at
 *                 NGX_LOG_DEBUG, except the RSA trial limit
 *                 (NGX_LOG_INFO).
 *   NGX_ERROR     token, keys, pool or plaintext is NULL, or token has a
 *                 non-zero length and no data; or an internal failure
 *                 while decrypting: allocation failure, or a crypto
 *                 primitive (cipher context, HMAC, RSA-OAEP setup, random
 *                 CEK fallback) that could not run.  RSA-OAEP setup also
 *                 fails when the OpenSSL provider refuses the padding or
 *                 digest.  One exception: an allocation failure while
 *                 parsing the header JSON is NGX_DECLINED, as the parser
 *                 does not report its cause.
 *
 * On any return value other than NGX_OK, *plaintext is empty whenever
 * "plaintext" is not NULL.
 *
 * The plaintext is not wiped on success; the caller owns it.
 *
 * NGX_OK does NOT authenticate the sender.  With RSA-OAEP anyone who
 * holds the public key can produce a valid JWE with arbitrary content,
 * so the plaintext must not be trusted as if it were JWS-verified.
 * When the issuer must be authenticated, use a nested JWT (a signed JWS
 * inside the JWE) and verify the inner JWS with nxe_jwx_jws_verify().
 */
ngx_int_t nxe_jwx_jwe_decrypt(const ngx_str_t *token,
    const nxe_jwx_jwks_t *keys, ngx_pool_t *pool, ngx_str_t *plaintext);

/*
 * Decrypt a JWE whose plaintext is a JSON object (the claims set) and
 * expose it as a token: nxe_jwx_token_header() is the JWE protected
 * header and nxe_jwx_token_payload() the decrypted claims.  The token
 * carries no signature and must not be passed to nxe_jwx_jws_verify().
 *
 * When "plaintext" is not NULL it receives the decrypted bytes
 * (pool-allocated); otherwise they are wiped.
 *
 * Return values are those of nxe_jwx_jwe_decrypt() ("out" must not be
 * NULL either; "plaintext" may be), plus:
 *
 *   NGX_ABORT     the token was decrypted, but the plaintext is refused as
 *                 a claims set, so trying other keys cannot help.
 *
 * The claims are not sender-authenticated, as with decryption.  NGX_ABORT
 * is returned for a plaintext that is not a JSON object; a parse failure,
 * including exceeding nxe-json's limits, is logged at NGX_LOG_DEBUG, while
 * an empty plaintext and valid JSON of another type are logged at
 * NGX_LOG_ERR.  A failure reported by the token builder (including its own
 * allocation failure) is NGX_ABORT too, as it does not report its cause,
 * whereas failing to allocate the intermediate buffer after decryption
 * yields NGX_ERROR.  The plaintext is wiped in all these cases.
 *
 * NGX_ABORT is reachable only after decryption, including its
 * authentication, has succeeded, so it tells nothing about why a token
 * could not be decrypted.
 *
 * On any return value other than NGX_OK, *out is NULL and *plaintext is
 * empty, for each of the two that is not NULL.
 *
 * A nested JWT (cty "JWT" or "application/jwt", compared case-
 * insensitively), or a cty that is not a string, is refused with NGX_ABORT,
 * even when the plaintext happens to be a JSON object.  Use
 * nxe_jwx_jwe_decrypt() and pass the plaintext to nxe_jwx_decode() and
 * nxe_jwx_jws_verify().
 */
ngx_int_t nxe_jwx_jwe_decode(const ngx_str_t *token,
    const nxe_jwx_jwks_t *keys, ngx_pool_t *pool, nxe_jwx_token_t **out,
    ngx_str_t *plaintext);


#endif /* _NXE_JWX_JWE_H_INCLUDED_ */
