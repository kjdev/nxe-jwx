# nxe-jwx

JWT / JWS / JWKS library for nginx modules
(NginX Extension JWX Library), distributed as a git submodule.

## Why this exists

nginx modules that handle JWTs tend to grow similar code on top of
OpenSSL and jansson independently (base64url decoding, ECDSA `R||S` ↔
DER conversion, JWKS parsing, kid lookup).  nxe-jwx consolidates this
into a single submodule and standardises the "safest variant" of each
operation:

- an `alg` whitelist plus a hard `none` rejection
- a kid-strict verification flow
- fail-closed parsing (RSA bounds, key purpose checks, invalid-`kid`
  rejection)
- oracle resistance (all failures collapse to one status)

OpenSSL and jansson stay hidden behind the opaque
`nxe_jwx_token_t *` / `nxe_jwx_jwks_t *` handles, so callers never have
to include `<openssl/...>` or `<jansson.h>` in their own headers.

## Features

- **JWT decode** — split into header / payload / signature with DoS
  guards: `NXE_JWX_MAX_JWT_SIZE` (16 KiB) and
  `NXE_JWX_MAX_JWT_HEADER` (8 KiB) upper bounds are enforced.
- **JWS signature verification**:
  - RSA: `RS256` / `RS384` / `RS512`
  - RSA-PSS: `PS256` / `PS384` / `PS512`
  - ECDSA: `ES256` / `ES384` / `ES512` / `ES256K`
  - EdDSA: `Ed25519`, `Ed448`
  - HMAC: `HS256` / `HS384` / `HS512`
    (optional, build-time `NXE_JWX_HAVE_HMAC`)
  - `none` is always rejected (cannot be enabled by any build flag)
- **JWKS parsing** — RSA / EC / OKP / `oct` (optional) for both
  OpenSSL 1.1.x and 3.0+.  Only the EVP_PKEY construction API branches
  on the OpenSSL version.
- **Keyval shortcut** — nginx-auth-jwt-compatible
  `{"<kid>": "<PEM>", ...}` form (multi-kid).
- **JWE decryption** — compact serialization with `enc` `A128GCM` /
  `A192GCM` / `A256GCM` / `A128CBC-HS256` / `A192CBC-HS384` /
  `A256CBC-HS512` and `alg` `RSA-OAEP*`.
  `dir` / `A*KW` / `A*GCMKW` are added when built with
  `NXE_JWX_HAVE_HMAC` (they need `oct` keys).
  `nxe_jwx_jwks_parse_enc` builds the decryption keyset (RSA private
  and `oct` keys), kept separate from the verification keyset.
- **Typed claim accessors** — string / integer / boolean / array /
  object in one call.  Registered-claim validation (`iss` / `aud` /
  `exp`, ...) is intentionally out of scope (each consumer has its own
  policy).
- **Issuing** — `nxe_jwx_encode` produces a signed compact JWS (JWT),
  reusing the verifier's algorithm table.
- **RFC 7638 thumbprints** — computed once per key at parse time and
  cached on the keyset (`nxe_jwx_jwks_thumbprint` /
  `nxe_jwx_jwks_has_thumbprint`).
- **Detached signature verification** — `nxe_jwx_jwks_verify_raw`
  selects a key by thumbprint and verifies an arbitrary byte string
  (not necessarily a JWS compact serialization), for callers such as
  RFC 9421 HTTP Message Signatures. `nxe_jwx_jwks_verify_raw_by_kid`
  is the same operation selecting by raw JWK `kid` instead, for
  callers that have made an explicit, scoped policy choice to accept
  that a `kid` is not self-certifying.

## Version check

`src/nxe_jwx.h` defines `nxe_jwx_version`
(`major * 1000000 + minor * 1000 + patch`) and `NXE_JWX_VERSION`
(string form).
A consumer can reject an older nxe-jwx at compile time, replacing
`<required>` with the minimum `nxe_jwx_version` it needs:

```c
#if !defined(nxe_jwx_version) || nxe_jwx_version < <required>
#error "nxe-jwx is too old"
#endif
```

## Public API

See [`src/nxe_jwx.h`](src/nxe_jwx.h) and the subheaders for details.

| Function | Description |
|----------|-------------|
| `nxe_jwx_decode` | Decode a JWT into an opaque token |
| `nxe_jwx_token_header` / `_payload` | Get the parsed header / payload |
| `nxe_jwx_token_alg` / `_kid` | Get the `alg` / `kid` header value |
| `nxe_jwx_jwks_parse` | Parse a JWKS document `{"keys":[...]}` |
| `nxe_jwx_jwks_parse_keyval` | Parse a keyval-style JSON map (`{"kid": "<PEM>", ...}`; PEM public keys only) |
| `nxe_jwx_jwks_parse_enc` | Parse a JWKS document into a decryption keyset (RSA private keys, plus `oct` keys with `NXE_JWX_HAVE_HMAC`) |
| `nxe_jwx_jwks_count` | Number of usable keys in a keyset |
| `nxe_jwx_jwks_has_kid` | Whether a given `kid` exists in the keyset |
| `nxe_jwx_jwks_thumbprint` | RFC 7638 thumbprint (base64url) of the i-th key, cached at parse time |
| `nxe_jwx_jwks_has_thumbprint` | Whether a given RFC 7638 thumbprint exists in the keyset |
| `nxe_jwx_jwks_free` | Release a keyset early (frees `EVP_PKEY`s, disarms the pool cleanup) |
| `nxe_jwx_jws_verify` | Verify a token against a keyset |
| `nxe_jwx_jwks_verify_raw` | Verify a detached signature (raw message + signature bytes) against a keyset, keyed by RFC 7638 thumbprint |
| `nxe_jwx_jwks_verify_raw_by_kid` | Same as `nxe_jwx_jwks_verify_raw`, but keyed by raw JWK `kid` instead of a thumbprint |
| `nxe_jwx_jwe_decrypt` | Decrypt a JWE compact serialization into its plaintext |
| `nxe_jwx_jwe_decode` | Decrypt a JWE whose plaintext is a JSON object into an opaque token |
| `nxe_jwx_encode` | Issue a signed compact JWS (JWT) |
| `nxe_jwx_claims_get_*` | Typed accessors for top-level claims (string / integer / boolean / array / object) |

Status-returning APIs follow the three-value contract
`NGX_OK` / `NGX_DECLINED` / `NGX_ERROR`.
The exception is `nxe_jwx_jwe_decode`, which also returns `NGX_ABORT`
when the token was decrypted but its plaintext is refused.
That is a rejection of the token, not an internal failure.
For the verification entry points (`nxe_jwx_jws_verify`,
`nxe_jwx_jwks_verify_raw`, `nxe_jwx_jwks_verify_raw_by_kid`), callers
should treat `NGX_DECLINED` as an
authentication failure (401). `NGX_DECLINED` also covers internal
errors hit while trying a candidate key (e.g. a malformed ECDSA
signature during DER conversion); these collapse into the same value
by design, for oracle resistance. `NGX_ERROR` is reserved narrowly for
caller-contract violations — a required argument is `NULL`, or the
token is missing its decoded signing input / signature — and should
be treated as an internal failure (5xx). Other status-returning APIs
(e.g. `nxe_jwx_jwks_thumbprint`,
which returns `NGX_DECLINED` for an out-of-range index or an
unavailable thumbprint) reuse the same two values with a narrower,
per-function meaning documented in their own header comment — the
401/5xx mapping does not apply to them.

`nxe_jwx_token_alg` / `nxe_jwx_token_kid` return a pointer whose
`data` is NUL-terminated (`data[len] == '\0'`, inherited from
nxe-json's `nxe_json_string` contract); `len` excludes the terminator.
Callers may pass `data` directly to C string APIs (`strlen`,
`ngx_strcmp`) when the claim has no embedded NUL bytes.

The library does **not** validate registered claims (`iss` / `aud` /
`exp` / `iat` / `nbf` / `jti`); each upstream module enforces its own
policy (clock-skew tolerance, multiple `aud`, required-claim selection,
...).

## Verification policy

`nxe_jwx_jws_verify` is fail-closed by design:

- `none` is always rejected, regardless of build flags.
- An empty signature is rejected before any key lookup.
- `kid` is honored strictly.  If the token carries a `kid`, only
  matching keys are tried; verification never falls through to keys
  with a different `kid`, even when `kty` / `alg` would otherwise be
  compatible.  When no key matches the `kid`, the second pass is
  restricted to keys that have no `kid` of their own.
  A key dropped at parse time does not count as a match, so a token
  naming its `kid` can be accepted by a kid-less key.
  Do not mix kid-less keys into a keyset where each `kid` must select
  only its own key.
- A JWK that declares `alg` is pinned to that algorithm — if the
  token's `alg` does not match, the key is skipped.  This prevents
  key-confusion across algorithm families.
- `RS256` / `RS384` / `RS512` are verified only with plain RSA keys.
  An RSA-PSS key verifies `PS*` only.
- A token `kid` that is present but empty or not a string is rejected,
  not treated as absent.
  `nxe_jwx_decode` still accepts such a token.
- JWKS entries that are not meant for signature verification are dropped
  at parse time: a `use` other than `sig`, a `key_ops` that is not an array
  holding `verify`, or an `alg` naming a JWE algorithm or content encryption
  (e.g. `RSA-OAEP`, `dir`, `A256GCM`).
- JWKS entries whose `kid` or `alg` is present but empty or not a string
  are dropped at parse time.
- RSA public keys whose exponent is not an odd value of at least 3
  smaller than the modulus, or is longer than
  `NXE_JWX_MAX_RSA_EXPONENT_BITS` (64 bits), are rejected on both ingest
  paths.
- RSA keys whose modulus falls outside `[NXE_JWX_MIN_RSA_BITS,
  NXE_JWX_MAX_RSA_BITS]` (default 2048…16384 bits) are rejected at
  parse time on both ingest paths (JWKS and keyval): too small to be
  secure, too large to bound the cost of subsequent signature
  verifications (slow-verify DoS).
- Entries that declare an empty `kid` are rejected at parse time on
  both ingest paths: a JWK with `"kid": ""` in a JWKS document and a
  keyval map whose key is the empty string `""`.  An empty `kid` is
  almost always a configuration mistake and would otherwise become a
  silent kid-less fallback candidate at verification time.  Omitting
  the `kid` field entirely is still permitted (RFC 7517 leaves it
  optional) and produces a kid-less key as before.
- All failures (no usable key, signature mismatch, `alg` mismatch,
  `kid` miss, ...) collapse to `NGX_DECLINED`; callers cannot tell
  which check rejected the token, denying an oracle to attackers.
- `nxe_jwx_jwks_verify_raw_by_kid` selects its key by raw JWK `kid`
  rather than an RFC 7638 thumbprint. A `kid` is caller-assigned and
  not self-certifying, so this function is not fail-closed against
  key confusion the way thumbprint selection is; it exists only for
  callers that have already scoped its use to a keyset whose
  provenance they otherwise trust.

## Decryption policy

`nxe_jwx_jwe_decrypt` / `nxe_jwx_jwe_decode` are fail-closed like the
verifier:

- Only the algorithms listed under Features are accepted; without
  `NXE_JWX_HAVE_HMAC`, `dir` / `A*KW` / `A*GCMKW` tokens are rejected
  like any other unsupported `alg`.
  `RSA1_5`, `ECDH-ES*`, `PBES2-*`, `zip` and any `crit` are rejected.
- Key selection follows the same kid-strict policy as
  `nxe_jwx_jws_verify`, and a JWK that declares `alg` is pinned to it.
  `oct` keys must declare a `dir` / `A*KW` / `A*GCMKW` algorithm or a
  content encryption name as `alg`, and an RSA key that declares `alg`
  must name `RSA-OAEP*`; other keys are skipped at parse time.
  For `dir`, a JWK `alg` equal to the token's `enc` (e.g. `A128GCM`)
  is also accepted.
- For `RSA-OAEP*`, at most `NXE_JWX_MAX_JWE_RSA_TRIALS` (4) private-key
  operations are run per decryption call, in keyset order.
  Keys whose `alg` or modulus size do not fit the token do not count.
  A keyset with more eligible keys than that needs distinct `kid`s, sent
  by the token, for the later ones to be reachable.
- CBC-HS tokens are authenticated (HMAC, constant-time compare) before
  any decryption.
  The unwrapped CEK length must match `enc`.
- All failures (malformed token, unsupported algorithm, no usable key,
  authentication failure) collapse to `NGX_DECLINED`.
  `nxe_jwx_jwe_decode` returns `NGX_ABORT` instead when decryption
  succeeded but the plaintext is not an acceptable claims set, so that
  callers know other keys cannot help.
  `NGX_ERROR` is reserved for invalid arguments (a required argument is
  `NULL`, or `token` has a length but no data) and for internal failures
  (allocation failure, or a crypto primitive that could not run) in
  `nxe_jwx_jwe_decrypt` and for the intermediate-buffer allocation in
  `nxe_jwx_jwe_decode` (the plaintext is wiped first).
  An allocation failure while parsing the header JSON is reported as
  `NGX_DECLINED`.
  `nxe_jwx_jwe_decode` reports a token-build failure (including
  allocation failure inside `nxe_jwx_decode`) as `NGX_ABORT`.
- The decryption and verification keysets are not interchangeable:
  decryption accepts only a keyset from `nxe_jwx_jwks_parse_enc`, and
  `nxe_jwx_jws_verify` / `nxe_jwx_jwks_verify_raw` / `_by_kid` reject
  such a keyset, all with `NGX_DECLINED`.
- `nxe_jwx_jwe_decrypt` returns the plaintext in the pool and does not
  wipe it; the caller owns it.
  `nxe_jwx_jwe_decode` wipes it unless a `plaintext` output is given.
- The token from `nxe_jwx_jwe_decode` carries no signature and must not
  be passed to `nxe_jwx_jws_verify`.
  A nested JWT (`cty: JWT` or `application/jwt`) is rejected with
  `NGX_ABORT`; use `nxe_jwx_jwe_decrypt`, then `nxe_jwx_decode` and
  `nxe_jwx_jws_verify`.
- Successful decryption does not authenticate the sender: with
  `RSA-OAEP*` anyone holding the public key can produce a valid JWE.
  Do not treat decrypted claims as a verified identity; when the issuer
  must be authenticated, use the nested-JWS workflow above.
- Keys with a `use` other than `enc`, or with a `key_ops` that is not an array
  holding `decrypt` or `unwrapKey`, are skipped at parse time, as are
  invalid `kid` / `alg` members and RSA exponents as for verification.
- A token `kid` that is present but empty or not a string is rejected.

## Issuing policy

`nxe_jwx_encode` is the issuing counterpart of `nxe_jwx_jws_verify` and
shares its algorithm table and ECDSA `R||S` ↔ DER conversion:

- `none` is always rejected, regardless of build flags.
- The payload is supplied as a caller-serialised compact JSON **object**
  (`claims`), used verbatim. The encoder only checks that it parses as a
  JSON object — escaping its contents is the caller's responsibility.
  (nxe-json offers no object-building API, so this keeps the encoder
  minimal and loosely coupled.)
- The protected header always carries `"typ":"JWT"` alongside `"alg"`.
  An optional `kid` is JSON-escaped via nxe-json before being embedded,
  so an operator-supplied value cannot inject extra header parameters.
- `key` is the HMAC secret bytes for `HS*` (requires `NXE_JWX_HAVE_HMAC`)
  or an unencrypted PEM-encoded **private** key for the asymmetric
  families. The key type must match the requested algorithm (and curve,
  for `ES*`); an RSA-PSS key is accepted only for `PS*`.
- RSA keys must have a modulus within `[NXE_JWX_MIN_RSA_BITS,
  NXE_JWX_MAX_RSA_BITS]`, the range accepted for verification, and a
  public exponent that verification accepts: an odd value of at least 3,
  smaller than the modulus and no longer than
  `NXE_JWX_MAX_RSA_EXPONENT_BITS` (64 bits).
- `HS*` secrets must be at least as long as the hash output (32 / 48 / 64
  bytes, RFC 7518 §3.2) and must not contain a PEM marker (`-----BEGIN`).
- `out` is pool-allocated and NUL-terminated
  (`out->data[out->len] == '\0'`), matching the token-string contract.
- Because issuing is performed by the operator's own code, failure is
  not an oracle: every error (unknown/forbidden `alg`, non-object
  `claims`, key mismatch, crypto failure) collapses to `NGX_ERROR`.

## Logging

`alg`, `kid`, `crv` and `kty` values taken from a token or a key document
are escaped before they are logged.

- Printable ASCII is kept as is, except `"` and `\`.  Every other byte is
  written as `\xHH`, so a value cannot forge log lines and a non-ASCII
  `kid` appears as its escaped bytes.
- Only the first 64 bytes are logged, followed by `...` if any were
  dropped.
- `nxe_jwx_token_alg()` / `nxe_jwx_token_kid()` return the raw values;
  escape them before logging them yourself.

A JSON document that fails to parse or exceeds nxe-json's limits is
logged with a fixed message that contains none of the input: at
`NGX_LOG_DEBUG` for token headers, payloads and decrypted JWE content,
and at `NGX_LOG_ERR` for JWKS / keyval documents and the claims passed
to `nxe_jwx_encode()`.

Other rejections of a token are not limited to `NGX_LOG_DEBUG`.
In `nxe_jwx_decode()`, a malformed or oversized token, and a header or payload that is valid JSON but not an object, are logged at `NGX_LOG_ERR`.
So are a missing or unsupported `alg`, a missing signature and an unusable `kid` in `nxe_jwx_jws_verify()`, and, in `nxe_jwx_jwe_decode()`, an empty plaintext or one that is valid JSON but not an object.
When no key decrypts a JWE and the RSA trial limit caused keys to be skipped, that is logged at `NGX_LOG_INFO`.
With `NXE_JWX_HAVE_HMAC`, an `oct` key shorter than the hash output is logged at `NGX_LOG_WARN` each time it is tried for an HS* token.
Unauthenticated requests can grow the error log this way.

## Known limitations

- JWT header / payload claim strings (e.g. `sub`, `email`) survive
  inside the JSON parser's internal buffers until the surrounding
  `ngx_pool_t` is destroyed.  The raw segment buffers and the keyset
  itself are explicitly cleansed via `OPENSSL_cleanse`, but the
  jansson-internal copy is released by `nxe_json_free` without a
  cleanse step.  This is a deliberate design boundary: callers
  handling sensitive PII are expected to keep the JWT pool
  short-lived so the entire allocation goes away with it.
- A parsed keyset registers a pool cleanup handler, so its `EVP_PKEY`
  objects are released automatically when the pool is destroyed. When
  the keyset lives on a long-lived pool that is *not* torn down on a
  predictable schedule (e.g. an nginx master-process pool that survives
  config reloads), call `nxe_jwx_jwks_free()` to release the key
  material early; it also disarms the registered cleanup so the eventual
  pool teardown does not double-free.

## Integration

From the consumer nginx module:

```sh
git submodule add -b <branch> <url> nxe-jwx
```

In the consumer module's `config`, source `nxe-json` first, then
`nxe-jwx`:

```sh
nxe_json_dir="$ngx_addon_dir/nxe-json"
. "$nxe_json_dir/config.ngx"

nxe_jwx_dir="$ngx_addon_dir/nxe-jwx"
. "$nxe_jwx_dir/config.ngx"

ngx_module_deps="\
  $nxe_json_module_deps \
  $nxe_jwx_module_deps \
  ...
"
ngx_module_srcs="\
  $nxe_json_module_srcs \
  $nxe_jwx_module_srcs \
  ...
"
ngx_module_libs="$nxe_json_module_libs $nxe_jwx_module_libs ..."
ngx_module_incs="$nxe_jwx_module_incs ..."
```

`nxe-jwx` does not re-concatenate `$nxe_json_module_srcs` / `_libs`,
so they appear in the link line exactly once.

### Optional features

`HMAC` / `oct` keys are off by default.  To enable, define
`NXE_JWX_HAVE_HMAC=1` in the parent module's `CFLAGS`.
Without it, JWE decryption is limited to `RSA-OAEP*` key management;
`dir` / `A*KW` / `A*GCMKW` need `oct` keys and are unavailable.

## Dependencies

| Library  | Required version | Notes |
|----------|------------------|-------|
| nxe-json | >= 0.6.0         | Provided by the parent module as a sibling submodule. The object iteration API (`nxe_json_object_size` / `nxe_json_object_iter*`) used by the multi-kid keyval parser landed in 0.3.0; the `nxe_json_string` NUL-termination contract that `nxe_jwx_token_alg` / `_kid` rely on was published in 0.5.0; the `nxe_json_version` macro, which `nxe_jwx.h` checks at compile time, was added in 0.6.0 |
| OpenSSL  | >= 1.1.1         | Both 1.1.x and 3.0+ are supported |
| jansson  | >= 2.14          | Transitive via nxe-json (`json_object_iter_key_len` requires 2.14) |

## Building and testing

nxe-jwx is not built standalone; it is compiled as part of the host
nginx module.  The unit test suite uses `tests/ngx_compat/` —
malloc-backed stubs of the nginx core types — so no nginx source tree
is required.  It does, however, need the `nxe-json` sources at
`tests/vendor/nxe-json`, which come from a test-only submodule pinned
to the supported minimum version (v0.6.0).  Initialise the submodule
once after cloning:

```sh
git submodule update --init --recursive
```

Then build and run the tests:

```sh
cd tests
make test                          # default build + run
make test-asan                     # AddressSanitizer
make test-cov                      # gcov summary over src/
NXE_JWX_TEST_VERBOSE=1 make test   # show stub log output
```

Production builds use the parent module's own `nxe-json` submodule;
the nested `tests/vendor/nxe-json` is consulted only by the unit
tests.

## License

MIT.  See [`LICENSE`](LICENSE).
