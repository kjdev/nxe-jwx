# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.8.0] - 2026-12-29

### Changed

- **BREAKING**: Return `NGX_ABORT` instead of `NGX_DECLINED` from
  `nxe_jwx_jwe_decode()` when the token was decrypted but its plaintext is
  refused (not a JSON object, or a `cty` of a nested JWT or of a non-string
  type)
  - Callers can tell that trying other keys cannot help
  - Callers must treat `NGX_ABORT` as a rejection of the token

## [0.7.0] - 2026-12-28

### Added

- Add the `nxe_jwx_version` and `NXE_JWX_VERSION` macros so consumers
  can require a minimum version at compile time

### Changed

- **BREAKING**: Require nxe-json 0.6.0 or later; building against an
  older version fails with `#error`
  - Update the nxe-json submodule together with nxe-jwx
- **BREAKING**: Refuse to sign in `nxe_jwx_encode()` with an RSA key whose
  modulus is outside `[NXE_JWX_MIN_RSA_BITS, NXE_JWX_MAX_RSA_BITS]`, or
  whose public exponent is not an odd value of at least 3 smaller than the
  modulus, or is longer than 64 bits (`NXE_JWX_MAX_RSA_EXPONENT_BITS`)
  - Keysets reject the public half of such a key, so the token could not
    be verified
- **BREAKING**: Refuse `HS256` / `HS384` / `HS512` secrets in
  `nxe_jwx_encode()` that are shorter than 32 / 48 / 64 bytes or contain
  `-----BEGIN`
  - RFC 7518 requires a secret at least as long as the hash output
  - Signing with a PEM public key as the secret lets anyone holding that
    key forge tokens
- **BREAKING**: Return `NGX_ERROR` instead of `NGX_DECLINED` from
  `nxe_jwx_jwe_decrypt()` / `nxe_jwx_jwe_decode()` when a required
  argument is `NULL`, and for a token with a length but no data
  - The `plaintext` argument of `nxe_jwx_jwe_decode()` remains optional
- **BREAKING**: Reject keyval RSA public keys whose modulus is outside
  `[NXE_JWX_MIN_RSA_BITS, NXE_JWX_MAX_RSA_BITS]`, as for JWKS keys
  - Keyval documents with smaller keys (e.g. 1024 bit) no longer load
    those keys
- **BREAKING**: Verify `RS256` / `RS384` / `RS512` only with plain RSA keys
  - An RSA-PSS key loaded via keyval accepted a PSS signature under an
    `RS*` header; it now verifies `PS*` only
- **BREAKING**: Select JWKS keys by purpose using `alg` and `key_ops` in
  addition to `use`
  - Verification keysets skip keys whose `alg` is a JWE algorithm or
    content encryption name
  - Decryption keysets keep oct keys only with a `dir` / `A*KW` /
    `A*GCMKW` or content encryption `alg`, and RSA keys with `alg` only
    for `RSA-OAEP*`
  - A `use` member must be `sig`, or `enc` for decryption; other strings
    and non-string values are no longer treated as absent
  - A `key_ops` member must include `verify`, or `decrypt` / `unwrapKey`
    for decryption
  - A skipped key is no longer counted or found by `kid` or thumbprint,
    and a document with only such keys fails to parse
  - A token naming the `kid` of a skipped key can be verified or
    decrypted by a kid-less key in the same keyset; check that the
    required keys still load before upgrading
- **BREAKING**: Skip JWKS keys whose `kid` or `alg` is present but empty
  or not a string, instead of loading them without a `kid` or pinned
  `alg`
- **BREAKING**: Decline tokens whose `kid` is present but empty or not a
  string in `nxe_jwx_jws_verify()` and JWE decryption, instead of trying
  every key
- **BREAKING**: Reject RSA public keys (JWKS and keyval) whose exponent is
  not an odd value of at least 3 smaller than the modulus, or is longer
  than 64 bits (`NXE_JWX_MAX_RSA_EXPONENT_BITS`)
  - The same applies to RSA private keys in decryption keysets
    (`nxe_jwx_jwks_parse_enc()`), for which the 64-bit limit is new

### Fixed

- Clear the output arguments of `nxe_jwx_jwe_decrypt()`,
  `nxe_jwx_jwe_decode()` and `nxe_jwx_encode()` on argument errors, so no
  value from an earlier call is left in them
- Stop JSON parse failures from writing fragments of the input,
  including key material, to the error log
  - Token headers, payloads and decrypted JWE content that fail to parse
    are logged at `NGX_LOG_DEBUG` instead of `NGX_LOG_ERR`, so
    unauthenticated requests no longer grow the error log this way
- Escape and truncate `alg`, `kid`, `crv` and `kty` values before logging
  them
  - A token or key document containing line breaks could forge log lines
  - Bytes outside printable ASCII, `"` and `\` are written as `\xHH`, and
    only the first 64 bytes are logged, followed by `...` if any were
    dropped
  - The `kid` in keyval warnings is now quoted
- Reject RSA-PSS keys for `RS256` / `RS384` / `RS512` in
  `nxe_jwx_encode()`, which produced a PSS signature under an `RS*` header
- Reject encrypted PEM private keys in `nxe_jwx_encode()` instead of
  prompting for a passphrase
- Return `NGX_ERROR` when `nxe_jwx_encode()` receives an `alg` or `key`
  without data; an `alg` without data was dereferenced
- Skip encrypted PEM public keys in `nxe_jwx_jwks_parse_keyval()` instead
  of prompting for a passphrase
- Clear the OpenSSL error queue when loading a PEM key fails
- Return `NGX_ERROR` when `nxe_jwx_jwks_verify_raw()` / `_by_kid()`
  receive an `alg`, `msg`, `sig`, `keyid` or `kid` with a non-zero length
  and no data; all but `keyid` were dereferenced

## [0.6.0] - 2026-12-23

### Added

- Add `nxe_jwx_jwks_parse_enc()` for decryption keysets with RSA private
  and oct keys
  - Key selection differs from the verification keyset: RSA keys are
    kept only with the private exponent, oct keys only when
    `NXE_JWX_HAVE_HMAC` is set, and `use="sig"` keys are skipped
  - An oct key must carry `alg`; keys without it are skipped
  - `alg` pins the key management algorithm; with `dir` any `enc` of
    matching key length is accepted, while an `alg` naming the `enc`
    (e.g. `A256GCM`) limits the key to `dir` with that `enc`
  - A key whose `alg` is present but empty or not a string is skipped
  - The private exponent, CRT values and oct `k`, including those of
    skipped entries, stay in the memory of the parsed JSON tree, which
    `nxe_json_free()` does not cleanse
  - An RSA key is skipped when the checks detect that its private
    exponent does not match `n` and `e`, or that its `dp`, `dq` and `qi`
    do not match `p`, `q` and `d`, instead of loading and then failing
    at decryption
  - With `p` and `q` the check is exact; without them it probes fixed
    and random bases, so a mismatch the probes detect is rejected but
    passing them does not prove that `d` is consistent
  - The returned keyset holds private key material; `nxe_jwx_jws_verify()`
    and the detached verifiers reject it, and decryption accepts no other
    keyset

- Add JWE compact decryption for GCM and CBC-HS with dir, KW, GCMKW and
  RSA-OAEP
  - `nxe_jwx_jwe_decrypt()` supports `A*GCM` and `A*CBC-HS*` content
    encryption with `dir`, `A*KW`, `A*GCMKW` and `RSA-OAEP*` key
    management; `RSA1_5`, `ECDH-ES*`, `PBES2-*`, `zip` and `crit` are
    rejected
  - `dir`, `A*KW` and `A*GCMKW` need oct keys and are available only
    with `NXE_JWX_HAVE_HMAC`; `RSA-OAEP*` works in every build
  - Key selection is kid-strict like `nxe_jwx_jws_verify()`, CBC-HS
    verifies the MAC before decrypting, and token or key rejection
    collapses to `NGX_DECLINED`; internal failures such as allocation
    errors and RSA-OAEP context setup failures return `NGX_ERROR`,
    except that an allocation failure while
    parsing the JWE header JSON is also reported as `NGX_DECLINED`
  - `RSA-OAEP*` runs at most `NXE_JWX_MAX_JWE_RSA_TRIALS` (4) private-key
    operations per call, in keyset order, to bound the cost of a token
    without a matching `kid`; keys whose `alg` or modulus size do not fit
    the token do not count

- Add `nxe_jwx_jwe_decode()` to decrypt a JWE into a decoded token
  - Exposes the JWE header and the decrypted claims through the
    `nxe_jwx_token_*` accessors when the plaintext is a JSON object
  - The token has no signature; a nested JWT (`cty: JWT`) is rejected
    and must go through `nxe_jwx_jwe_decrypt()` instead

### Changed

- Reject JWK base64url fields with padding or trailing bytes
  - `nxe_jwx_jwks_parse()` and `nxe_jwx_jwks_parse_enc()` now return
    `NULL` for the whole document when a key member such as `n`, `e`,
    `x`, `y` or `d` that the selected parser decodes contains `=` or any
    character outside the unpadded base64url alphabet, as RFC 7515
    requires; members of entries skipped before decoding are not checked.
    Previously the decoder stopped at the first `=` and loaded the key,
    so a JWKS with padded members that used to work is now rejected

### Fixed

- Do not leave OpenSSL error queue entries behind when a public-key
  signature check fails
  - They could surface later as unrelated errors, such as nginx's
    "ignoring stale global SSL error" during a TLS handshake

- Cleanse the base64url copies of an oct key on every failure path of
  JWK thumbprint computation

## [0.5.0] - 2026-12-10

### Removed

- Remove the `NXE_JWX_VERSION`, `NXE_JWX_VERSION_MAJOR`,
  `NXE_JWX_VERSION_MINOR` and `NXE_JWX_VERSION_PATCH` macros
  - They had stayed at 0.1.0 and no longer matched the release tags.
    The release tag is the single source of the library version

## [0.4.1] - 2026-12-10

### Changed

- Log a warning when an HMAC (HS256/HS384/HS512) key is shorter than the
  digest output required by RFC 7518 section 3.2.
  Verification still proceeds, so existing short keys keep working.

## [0.4.0] - 2026-09-04

### Added

- Add `nxe_jwx_jwks_verify_raw_by_kid()` for detached signature
  verification keyed by raw JWK `kid`
  - A downstream caller may need to accept a `kid` that is not an
    RFC 7638 thumbprint as an explicit, scoped policy choice (e.g.
    restricted to a keyset whose provenance it otherwise trusts). The
    existing `nxe_jwx_jwks_verify_raw()` only selects by thumbprint, so
    there was no way to do this without exposing `EVP_PKEY` outside the
    opaque keyset API
  - Mirrors `nxe_jwx_jwks_verify_raw()`'s contract exactly (algorithm
    resolution, oracle-resistant `NGX_DECLINED` collapse, `NGX_ERROR`
    for NULL arguments), substituting a `nxe_jwx_jwks_find_by_kid()`
    lookup for the thumbprint lookup; both now share the post-lookup
    algorithm-resolution and verification tail
  - Unlike a thumbprint, a `kid` is caller-assigned and not
    self-certifying: this function trades that guarantee away and is
    not a drop-in replacement for `nxe_jwx_jwks_verify_raw()` in the
    general case

### Fixed

- Fix `nxe_jwx_jwks_verify_raw_by_kid()` to try every key sharing a
  duplicate `kid` instead of only the first match
  - `nxe_jwx_jwks_parse()` does not enforce `kid` uniqueness (it only
    rejects an empty one), so a keyset can legitimately hold more than
    one key under the same `kid` during a key-rotation overlap window.
    The previous single-key lookup stopped at the first match, so a
    valid signature verifiable only by a later key in that keyset was
    incorrectly rejected
  - Now walks the keyset the same way `nxe_jwx_jws_verify()`'s
    kid-strict pass does, trying every kid-matching key and returning
    `NGX_OK` on the first one that verifies

## [0.3.0] - 2026-09-01

### Added

- Add RFC 7638 JWK thumbprints and `nxe_jwx_jwks_verify_raw()` for
  detached signature verification
  - Callers that authenticate an arbitrary byte string outside of the
    JWS compact serialisation (e.g. an RFC 9421 HTTP signature base)
    need to select a key by RFC 7638 thumbprint and verify a raw
    message/signature pair. The public API never exposed `EVP_PKEY`,
    so this required a new detached-verification entry point rather
    than a `kid -> EVP_PKEY` lookup
  - `nxe_jwx_jwks_parse()` / `nxe_jwx_jwks_parse_keyval()` now compute
    each key's thumbprint once at parse time (re-deriving the
    kty-mandated members from the `EVP_PKEY`, per RFC 7518's
    minimal-length octet encoding) and cache it on the keyset;
    `nxe_jwx_jwks_thumbprint()` / `nxe_jwx_jwks_has_thumbprint()`
    expose it as a keyset-owned view, mirroring `nxe_jwx_jwks_has_kid()`
  - `nxe_jwx_jwks_verify_raw()` selects the key by thumbprint and
    reuses the existing algorithm table and `EVP_PKEY` verification
    primitives from `nxe_jwx_jws_verify()`; when `alg` is omitted it is
    derived from the key's `kty`/`crv` for OKP and EC keys only (RSA
    and `oct` are ambiguous without an explicit `alg`). Verification
    failures (no matching key, bad signature, rejected algorithm)
    collapse to `NGX_DECLINED`, matching `nxe_jwx_jws_verify()`'s
    oracle-resistant contract; a NULL required argument still returns
    `NGX_ERROR`
- Add `nxe_jwx_encode()` for signed JWT (JWS) issuing
  - The library could only decode and verify tokens; relying-party
    modules that mint their own session JWTs (e.g. nginx-auth-webauthn
    issuing a session JWT after assertion verification) had no shared
    issuing path and would have re-implemented JWS signing
  - The encoder is the symmetric counterpart of `nxe_jwx_jws_verify()`:
    it reuses the algorithm table, the EC curve check, and the ECDSA
    conversion (now also the inverse, DER -> fixed-width `R||S`), so the
    issuing and verifying policies cannot drift apart
  - Supports `HS*` (with `NXE_JWX_HAVE_HMAC`), `RS*`, `PS*`,
    `ES256/384/512/ES256K`, and `EdDSA`; `none` is rejected
    unconditionally, regardless of build flags
  - The payload is taken as a caller-serialised compact JSON object and
    used verbatim (nxe-json has no object-building API); the encoder
    checks it parses as an object and JSON-escapes the optional `kid` so
    it cannot inject extra header parameters
  - `out` is pool-allocated and NUL-terminated, matching the
    token-string contract; because issuing is operator-driven, every
    failure collapses to `NGX_ERROR` (no oracle)

### Fixed

- Enforce decode size limits on `nxe_jwx_encode()` output
  - The claims guard only bounded the raw `claims->len`, so a large
    `kid`, base64url expansion, and the appended signature could push the
    encoded header past `NXE_JWX_MAX_JWT_HEADER` or the final compact
    token past `NXE_JWX_MAX_JWT_SIZE`, making `nxe_jwx_encode()` emit a
    token that `nxe_jwx_decode()` rejects (asymmetric limits)
  - The encoder now mirrors the decoder: it checks the encoded header
    segment before signing and the assembled token length before
    allocation, both failing with `NGX_ERROR`

## [0.2.0] - 2026-06-01

### Added

- Add `nxe_jwx_jwks_free()` for explicit keyset release
  - Keysets previously freed their `EVP_PKEY` objects only via a pool
    cleanup handler, so a keyset on a long-lived pool that is not torn
    down on a predictable schedule (e.g. an nginx master-process pool
    surviving config reloads) leaked the key material on every reload
  - The new entry point releases the OpenSSL key material immediately
    and disarms the registered cleanup (`cln->handler = NULL`) so the
    eventual pool teardown does not double-free; the cleanup body is
    idempotent, so redundant calls and `NULL` are harmless

### Changed

- Document that `nxe_jwx_token_alg()` / `nxe_jwx_token_kid()` return
  NUL-terminated `data` as a public contract (no implementation change)
  - The returned `ngx_str_t` is retained verbatim from
    `nxe_json_string()`, so `data[len] == '\0'` is now an explicit,
    inherited guarantee from nxe-json 0.5.0's string contract
  - Callers may pass `data` directly to C string APIs (`strlen`,
    `ngx_strcmp`) when the claim has no embedded NUL bytes, removing
    the prior undefined-behavior risk in upstream consumers that cast
    `data` to `const char *`

## [0.1.0] - 2026-05-11

Initial release. The public API surface and the four subsystems
(decode / JWKS parse / JWS verify / claims) landed together.

### Added

#### Public API and internal declarations

- `nxe_jwx.h` aggregates the four subsystem headers, declares the
  opaque token / jwks types, and pins the DoS limits shared with the
  upstream modules (16 KiB JWT, 256 KiB JWKS, 64 keys, 2048-bit RSA
  minimum). All accessors return `ngx_int_t` with `NGX_OK` /
  `NGX_DECLINED` / `NGX_ERROR` semantics so callers can collapse the
  auth-failure family into one branch
- `nxe_jwx_internal.h` exposes the cross-TU pieces (log helper,
  signing-input / signature accessors on the token, the kty enum and
  key struct walked by the verifier) without leaking any of it through
  the public surface

#### JWT decoding

- `nxe_jwx_decode` splits the token on the two `.` separators
  (rejecting JWE-shaped four-segment inputs; header and payload must be
  non-empty), base64url-decodes header and payload through
  `ngx_decode_base64url`, parses both as JSON via
  `nxe_json_parse_untrusted`, and stashes the raw signature plus the
  verbatim `header_b64.payload_b64` signing input on the returned token
- An empty signature segment is accepted so callers can extract claims
  from unsigned (`alg=none`) tokens that originate from a trusted
  upstream that has already verified them; `nxe_jwx_jws_verify()`
  refuses such tokens up front with `NGX_DECLINED`, so the relaxation
  never weakens signature-based authentication (required by
  nginx-auth-gate's `auth_gate_jwt` directive)
- `alg` and `kid` are extracted from the parsed header and exposed
  through dedicated accessors so callers can drive policy without
  re-walking the JSON
- The token structure is allocated on the caller's pool and a cleanup
  handler runs `nxe_json_free` on the JSON nodes and `OPENSSL_cleanse`
  on the signing input / signature buffers when the pool is destroyed.
  The cleanup is registered before any of the b64url / parse work so
  that partial state is reclaimed deterministically on failure
- Tokens above `NXE_JWX_MAX_JWT_SIZE` and headers above
  `NXE_JWX_MAX_JWT_HEADER` are rejected before decoding starts

#### JWKS parsing

- `nxe_jwx_jwks_parse` walks `{"keys":[...]}` via
  `nxe_json_parse_untrusted` and turns each JWK into an `EVP_PKEY`
  through one of three builders:
  - RSA: `BN_bin2bn` on `n` / `e`, then `EVP_PKEY_fromdata` (3.0+) or
    `EVP_PKEY_assign_RSA` (1.1.x). The modulus is range-checked with
    `BN_num_bits` against `NXE_JWX_MIN_RSA_BITS` /
    `NXE_JWX_MAX_RSA_BITS` (default 2048..16384 bits) so an over-large
    modulus cannot mount a slow-verify DoS bounded only by the document
    size limit
  - EC: looks up the curve in a static table (P-256/P-384/P-521,
    secp256k1), validates `x`/`y` lengths, assembles the SEC1
    uncompressed point, and feeds it to either `OSSL_PARAM_BLD` or
    `EC_KEY_oct2key` depending on the OpenSSL version
  - OKP: relies on `EVP_PKEY_new_raw_public_key`, available on both
    1.1.1+ and 3.0+ so no version split is needed
- `oct` keys (HMAC) are gated behind `NXE_JWX_HAVE_HMAC` so the default
  build does not pull in symmetric-secret handling
- The whole keyset is bounded by `NXE_JWX_MAX_JWKS_SIZE` / `KEYS`.
  Per-JWK failures split into two policies:
  - Skipped with a warning (the whole document still parses):
    unsupported `kty`, unsupported `crv`, missing or wrong-length
    fields, explicit empty `kid`, `use="enc"`
  - Hard error that aborts the document (returns NULL): base64url
    decoding failure, allocation failure, or any other internal
    OpenSSL error inside a JWK. A document that yields zero usable keys
    after the skip pass is also rejected outright
- Fail-closed key-selection policy, hardened against key-confusion:
  - `use="enc"` entries are skipped at parse time — encryption keys are
    not eligible for signature verification, so a JWKS that contains
    only encryption keys yields zero usable signing keys
  - `alg` pinning: when a JWK supplies an `alg` parameter, the verifier
    requires the token's `alg` to match it byte-for-byte. An RS256
    token never validates against a JWK declaring `alg=RS384` even
    though the underlying RSA key could sign either
  - kid-strict verification: if at least one key in the JWKS carries
    the token's `kid`, only those keys are tried and failure on all of
    them returns `NGX_DECLINED`; the verifier never falls through to
    other-kid keys. The walk-all-compatible pass runs only when the
    token has no `kid` or the `kid` is absent from the JWKS, preserving
    the kid-less fallback for keysets that mix labelled and unlabelled
    keys
  - A JWK that declares an explicitly empty `kid` is rejected (WARN +
    `NGX_DECLINED`) rather than registering as a kid-less key; omitting
    `kid` entirely (RFC 7517 leaves it optional) is still accepted
- A pool cleanup handler frees every `EVP_PKEY` (and
  `OPENSSL_cleanse`-s each `oct` secret) when the pool is destroyed, so
  the caller never needs an explicit `jwks_free`
- `nxe_jwx_jwks_parse_keyval` covers nginx-auth-jwt's `auth_jwt_keyval`
  shape: it walks the document with `nxe_json_object_iter*` and
  produces one key per kid. Each value is interpreted in this order:
  - PEM-encoded public key (RSA / EC / OKP); the key type is taken from
    the underlying `EVP_PKEY`
  - With `NXE_JWX_HAVE_HMAC`, an opaque `oct` (HMAC) secret stored
    verbatim and cleansed via `OPENSSL_cleanse` at pool teardown — no
    base64url decoding is performed; the bytes are the secret
  - Otherwise the entry is skipped with a warning. A non-PEM value is
    skipped regardless of `NXE_JWX_HAVE_HMAC`, closing a PEM/HMAC
    algorithm-confusion vector: because public PEM text is itself
    public, allowing it to be stored as an HMAC secret would let an
    attacker forge a token via `HMAC(<PEM text>, "<header>.<payload>")`.
    Entries whose JSON key is the empty string are skipped with a
    warning. The canonical `{"<kid>": "<secret>"}` fixture and the
    single `{"k": "<PEM>"}` form are both expressed as multi-kid
    documents
- `nxe_jwx_jwks_has_kid(jwks, kid)` lets callers disambiguate "kid not
  in JWKS" from "kid in JWKS but signature failed" when
  `nxe_jwx_jws_verify()` returns `NGX_DECLINED`. The verifier itself
  never reveals the distinction (oracle-resistant); callers that log
  audit messages can pre-check this helper to decide whether to mention
  the kid by name. Required by nginx-auth-jwt's audit-log message

#### JWS verification

- `nxe_jwx_jws_verify` reads `alg` / `kid` from the decoded token,
  looks the algorithm up in a static table, and selects keys per the
  kid-strict / `alg`-pinning policy above. The first key that produces
  a verified signature wins
- Per-family handling:
  - RSA / RSA-PSS use `EVP_DigestVerifyInit` with the RSA padding,
    `saltlen=DIGEST`, and `MGF1=hash` configured on the PKEY context
  - ECDSA converts the JWT R||S signature into DER through
    `ECDSA_SIG_set0` + `i2d_ECDSA_SIG` so `EVP_DigestVerify` accepts
    it, and confirms the key uses the curve named by the alg
    (`EVP_PKEY_get_group_name` on 3.0+, `OBJ_nid2sn` on 1.1.x)
  - EdDSA uses `EVP_DigestVerify` with a NULL md
  - HMAC (`NXE_JWX_HAVE_HMAC` only) computes the MAC and compares with
    `CRYPTO_memcmp` for a constant-time check
- Algorithm policy is fail-closed: `none` is rejected unconditionally,
  unknown algorithms (including HS* in default builds) collapse into
  `NGX_DECLINED` so the caller cannot distinguish "policy rejection"
  from "signature did not verify." An internal failure (allocation,
  OpenSSL setup) is also returned as `NGX_DECLINED` at the API boundary
  but logged at `NGX_LOG_ERR` so operators can see it

#### Claims accessors

- Five typed claim accessors (string / integer / boolean / array /
  object) collapsing the look-up + type-check + extract dance into a
  single `ngx_int_t` return:
  - `NGX_OK` — the claim is present and of the requested type; `*out`
    has been populated
  - `NGX_DECLINED` — the claim is missing
  - `NGX_ERROR` — the claim is present but of the wrong type, or an
    argument is NULL
- Strings come back as zero-copy views into the parsed JSON; arrays and
  objects come back as borrowed `nxe_json_t` references so the caller
  can drill further with `nxe_json_object_get` / `array_get` without an
  extra copy
- Intentionally narrow: registered-claim validation
  (`iss` / `aud` / `exp` / `iat` / `nbf`) is left to the upstream
  modules because each one tolerates clock skew and multi-aud
  differently
