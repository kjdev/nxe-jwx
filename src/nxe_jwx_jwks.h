/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * nxe_jwx_jwks.h - JWKS (JSON Web Key Set) parsing
 */

#ifndef _NXE_JWX_JWKS_H_INCLUDED_
#define _NXE_JWX_JWKS_H_INCLUDED_


#include <ngx_config.h>
#include <ngx_core.h>


/*
 * Parse a JWKS document of the form {"keys": [ {...}, ... ]}.
 *
 * Supported key types:
 *   - RSA   (kty=RSA, fields n,e)              [always]
 *   - EC    (kty=EC,  crv=P-256/P-384/P-521/secp256k1, x, y)  [always]
 *   - OKP   (kty=OKP, crv=Ed25519/Ed448, x)    [always]
 *   - oct   (kty=oct, k)                       [only if NXE_JWX_HAVE_HMAC]
 *
 * Constraints (fail-closed; document is rejected when violated):
 *   - JWKS document size <= NXE_JWX_MAX_JWKS_SIZE
 *   - Number of keys <= NXE_JWX_MAX_JWKS_KEYS
 *   - NXE_JWX_MIN_RSA_BITS <= RSA modulus <= NXE_JWX_MAX_RSA_BITS
 *
 * Behavior:
 *   - Unknown / unsupported keys are skipped with a warning; parsing
 *     continues.  The document is considered valid as long as at
 *     least one usable key was decoded.
 *   - A key is skipped when it is not meant for signature
 *     verification: a "use" other than "sig", a "key_ops" that is not an
 *     array holding "verify", or an "alg" naming a JWE algorithm or
 *     content encryption.  Other unknown "alg" values are kept.
 *   - A key is skipped when "kid" or "alg" is present but empty or not
 *     a string, or when the RSA public exponent is not an odd value of
 *     at least 3 that is smaller than the modulus and no longer than
 *     NXE_JWX_MAX_RSA_EXPONENT_BITS.
 *   - For each successfully decoded key an EVP_PKEY (or HMAC raw
 *     buffer) is allocated and a pool cleanup handler is registered
 *     that releases it when the pool is destroyed.
 *
 * Returns NULL if the document fails any hard constraint or yields
 * zero usable keys.  Errors are logged via pool->log.
 */
nxe_jwx_jwks_t *nxe_jwx_jwks_parse(const ngx_str_t *jwks_json,
    ngx_pool_t *pool);


/*
 * Parse a JWKS document into a keyset for JWE decryption.
 *
 * The document format and DoS limits match nxe_jwx_jwks_parse, but the
 * selection differs from the verification keyset:
 *   - RSA keys are kept only when they carry the private exponent "d"
 *     (the CRT parameters p, q, dp, dq, qi are optional, all-or-none).
 *     Public-only RSA keys cannot decrypt and are skipped, and so is a
 *     key for which the checks detect that "d" does not match "n" and
 *     "e", or that the CRT values do not match p, q and d.  The "d"
 *     check is exact only when p and q are present; without them it
 *     probes fixed and random bases, so a mismatch the probes detect is
 *     rejected but passing them does not prove that "d" is consistent.
 *   - oct keys (kty=oct) are kept [only if NXE_JWX_HAVE_HMAC] and only
 *     when "alg" names a supported "dir" / A*KW / A*GCMKW algorithm or
 *     content encryption.  It pins the key management algorithm; with
 *     alg "dir" any "enc" of matching key length is accepted, while an
 *     "alg" naming the "enc" (e.g. "A256GCM") limits the key to "dir" with
 *     that "enc".
 *   - EC and OKP keys are skipped: no supported JWE key management
 *     algorithm uses them.
 *   - A "use" member must be "enc"; an absent one is allowed.
 *   - A "key_ops" member must be an array holding "decrypt" or
 *     "unwrapKey".
 *   - An RSA key with "alg" is kept only when it is RSA-OAEP*.
 *
 * A JWK "kid" or "alg" that is present but empty or not a string skips
 * the key, as does an invalid RSA public exponent (see
 * nxe_jwx_jwks_parse).
 * JWK fields must be unpadded base64url; anything else in a field this
 * parser decodes rejects the whole document.  Fields of entries skipped
 * before decoding (e.g. a public-only RSA key) are not validated.
 *
 * Secret members (the RSA private exponent "d" and CRT values, and the
 * oct "k") are copied out of the parsed JSON tree by the key import, but
 * the tree itself is released by nxe_json_free(), which does not cleanse
 * the strings it owns.  Copies of those members, including those of
 * skipped entries, therefore remain in freed process memory.
 *
 * Keep the two keysets separate: a keyset returned here holds private
 * key material.  nxe_jwx_jws_verify() and the detached verifiers
 * (nxe_jwx_jwks_verify_raw / _by_kid) return NGX_DECLINED for it.
 * Likewise nxe_jwx_jwe_decrypt() and nxe_jwx_jwe_decode() accept only a
 * keyset returned here.
 *
 * Returns NULL if the document fails any hard constraint or yields zero
 * usable keys.  Errors are logged via pool->log.
 */
nxe_jwx_jwks_t *nxe_jwx_jwks_parse_enc(const ngx_str_t *jwks_json,
    ngx_pool_t *pool);


/*
 * Parse a key-value style document of the form
 *   { "kid1": "<PEM>", "kid2": "<PEM>", ... }
 *
 * Compatibility shim for nginx-auth-jwt's `auth_jwt_keyval` directive,
 * which lets operators load keys from a flat JSON map rather than a
 * proper JWKS document.  Each value must be a PEM-encoded public key
 * (RSA / EC / OKP); the key type is derived from the parsed EVP_PKEY.
 * Any value that does not parse as PEM is skipped with a warning, as is
 * an RSA key whose modulus is outside
 * [NXE_JWX_MIN_RSA_BITS, NXE_JWX_MAX_RSA_BITS] or whose public
 * exponent is not an odd value of at least 3, smaller than the modulus
 * and no longer than NXE_JWX_MAX_RSA_EXPONENT_BITS.
 *
 * HMAC (oct) secrets are intentionally NOT supported here, even when
 * the library is built with NXE_JWX_HAVE_HMAC.  Accepting raw bytes as
 * an HMAC fallback would let a typo in the operator's PEM be used as
 * the HMAC key and enable the classic RSA/EC -> HS* algorithm-
 * confusion forgery, because the operator's "public" PEM text is
 * itself public information.  Operators that need HMAC must supply a
 * proper JWKS document with `kty: "oct"` entries.
 *
 * Iteration order matches the JSON document's insertion order.  The
 * same DoS limits as nxe_jwx_jwks_parse apply (size, key count).
 * Returns NULL on hard failure or when no usable keys remain.
 */
nxe_jwx_jwks_t *nxe_jwx_jwks_parse_keyval(const ngx_str_t *keyval_json,
    ngx_pool_t *pool);


/*
 * Release all resources owned by `jwks` (EVP_PKEY objects and any
 * cleansed HMAC secrets) and disarm the pool cleanup handler that
 * nxe_jwx_jwks_parse / nxe_jwx_jwks_parse_keyval registered, so the
 * eventual pool teardown does not double-free.  Passing NULL is a
 * no-op; calling it more than once on the same handle is harmless.
 *
 * Two release patterns are therefore supported:
 *   - Pool-driven (legacy): do nothing and let ngx_destroy_pool run the
 *     registered cleanup.  Sufficient when the keyset's pool is torn
 *     down on a predictable schedule (e.g. a per-request or per-cycle
 *     pool).
 *   - Explicit: call nxe_jwx_jwks_free when the keyset must be released
 *     before its pool is destroyed -- e.g. a long-lived master-process
 *     pool that survives config reloads, where leaving the EVP_PKEY
 *     objects to pool teardown would leak them across every reload.
 *
 * The pool-owned bookkeeping (keys array and the kid/alg/crv copies) is
 * not individually freed; it is reclaimed when the parent pool is
 * destroyed.  After this call `jwks` MUST NOT be passed to any other
 * nxe_jwx_jwks_* / nxe_jwx_jws_* function.
 */
void nxe_jwx_jwks_free(nxe_jwx_jwks_t *jwks);


/* Number of usable keys held by the keyset. */
ngx_uint_t nxe_jwx_jwks_count(const nxe_jwx_jwks_t *jwks);


/*
 * Report whether the keyset contains at least one key whose kid
 * matches the supplied identifier.  Returns 1 on match, 0 otherwise.
 *
 * Pairs with nxe_jwx_jws_verify() for callers that want to log a
 * specific "kid declared but signature failed" message: under the
 * kid-strict policy, the verifier returns NGX_DECLINED in that case,
 * and the caller can use this helper to disambiguate from "no key
 * for this kid".  A NULL or zero-length kid returns 0.
 */
ngx_flag_t nxe_jwx_jwks_has_kid(const nxe_jwx_jwks_t *jwks,
    const ngx_str_t *kid);


/*
 * RFC 7638 thumbprint (base64url) of the i-th key, computed once at
 * parse time and cached on the keyset.  `out` is set to point into
 * keyset-owned memory (valid as long as the keyset is); the caller
 * must not free it separately.
 *
 * Returns NGX_OK on success, NGX_DECLINED if `i` is out of range or
 * the key's thumbprint could not be computed at parse time (the key
 * remains otherwise usable, e.g. via nxe_jwx_jws_verify()).
 *
 * For an oct (HMAC) key, the thumbprint is a deterministic SHA-256 of
 * the secret; treat it as sensitive and do not surface it to
 * untrusted parties (e.g. in error responses or logs reachable by
 * the client), as it enables offline verification of guessed
 * secrets.
 */
ngx_int_t nxe_jwx_jwks_thumbprint(const nxe_jwx_jwks_t *jwks, ngx_uint_t i,
    ngx_str_t *out);


/*
 * Report whether the keyset contains at least one key whose RFC 7638
 * thumbprint matches the supplied value.  Returns 1 on match, 0
 * otherwise (including a NULL or zero-length thumbprint).
 *
 * Mirrors nxe_jwx_jwks_has_kid(): pairs with
 * nxe_jwx_jwks_verify_raw() for callers that want to disambiguate
 * "no key for this keyid" from "signature did not verify" when
 * logging.
 */
ngx_flag_t nxe_jwx_jwks_has_thumbprint(const nxe_jwx_jwks_t *jwks,
    const ngx_str_t *thumbprint);


#endif /* _NXE_JWX_JWKS_H_INCLUDED_ */
