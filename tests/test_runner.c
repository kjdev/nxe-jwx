/*
 * Copyright (c) Tatsuya Kamijo
 * Copyright (c) Bengo4.com, Inc.
 *
 * test_runner.c - C unit tests for nxe-jwx
 */

#include <ngx_config.h>
#include <ngx_core.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/ui.h>

#include <nxe_json.h>

#include "nxe_jwx.h"
#include "nxe_jwx_internal.h"

#include "test_crypto.h"


/* === Mini test framework === */

static int g_failed = 0;
static int g_passed = 0;

#define ASSERT(cond)                                                          \
        do {                                                                      \
            if (!(cond)) {                                                        \
                fprintf(stderr, "  FAIL  %s:%d  %s\n",                            \
                        __FILE__, __LINE__, #cond);                               \
                return -1;                                                        \
            }                                                                     \
        } while (0)

#define ASSERT_EQ_INT(a, b)                                                   \
        do {                                                                      \
            long _a = (long) (a);                                                 \
            long _b = (long) (b);                                                 \
            if (_a != _b) {                                                       \
                fprintf(stderr, "  FAIL  %s:%d  %s == %s (got %ld vs %ld)\n",     \
                        __FILE__, __LINE__, #a, #b, _a, _b);                      \
                return -1;                                                        \
            }                                                                     \
        } while (0)

#define ASSERT_STR_EQ(s, expected)                                            \
        do {                                                                      \
            size_t _l = strlen(expected);                                         \
            if ((s)->len != _l                                                    \
                || memcmp((s)->data, (expected), _l) != 0)                        \
            {                                                                     \
                fprintf(stderr,                                                   \
                        "  FAIL  %s:%d  %s != \"%s\" (got %.*s)\n",                   \
                        __FILE__, __LINE__, #s, (expected),                           \
                        (int) (s)->len, (char *) (s)->data);                          \
                return -1;                                                        \
            }                                                                     \
        } while (0)

#define TEST(name) static int test_ ## name( \
            ngx_pool_t * pool)

#define RUN(name)                                                             \
        do {                                                                      \
            ngx_pool_t *_pool = ngx_create_pool(0, &log);                         \
            int _rc = test_ ## name(_pool);                                         \
            ngx_destroy_pool(_pool);                                              \
            if (_rc == 0) {                                                       \
                g_passed++;                                                       \
                printf("  PASS  %s\n", #name);                                    \
            } else {                                                              \
                g_failed++;                                                       \
            }                                                                     \
        } while (0)


/* === claims helpers === */

TEST(claims_get_string_ok){
    ngx_str_t input = ngx_string("{\"sub\":\"alice\",\"role\":\"admin\"}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    ngx_str_t value;

    ASSERT(obj != NULL);

    ASSERT_EQ_INT(nxe_jwx_claims_get_string(obj, "sub", &value), NGX_OK);
    ASSERT_STR_EQ(&value, "alice");

    ASSERT_EQ_INT(nxe_jwx_claims_get_string(obj, "role", &value), NGX_OK);
    ASSERT_STR_EQ(&value, "admin");

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_string_missing){
    ngx_str_t input = ngx_string("{\"sub\":\"alice\"}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    ngx_str_t value;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_string(obj, "missing", &value),
                  NGX_DECLINED);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_string_wrong_type){
    ngx_str_t input = ngx_string("{\"count\":42}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    ngx_str_t value;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_string(obj, "count", &value), NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_string_null_out){
    ngx_str_t input = ngx_string("{\"sub\":\"alice\"}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_string(obj, "sub", NULL), NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_integer_ok){
    ngx_str_t input = ngx_string("{\"exp\":1740000000}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    int64_t value;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_integer(obj, "exp", &value), NGX_OK);
    ASSERT_EQ_INT(value, 1740000000);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_integer_missing){
    ngx_str_t input = ngx_string("{\"exp\":1}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    int64_t value;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_integer(obj, "missing", &value),
                  NGX_DECLINED);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_integer_wrong_type){
    ngx_str_t input = ngx_string("{\"exp\":\"not-an-int\"}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    int64_t value;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_integer(obj, "exp", &value), NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_integer_null_out){
    ngx_str_t input = ngx_string("{\"exp\":1}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_integer(obj, "exp", NULL), NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_boolean_ok){
    ngx_str_t input = ngx_string("{\"verified\":true}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    ngx_flag_t value;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_boolean(obj, "verified", &value), NGX_OK);
    ASSERT_EQ_INT(value, 1);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_boolean_missing){
    ngx_str_t input = ngx_string("{\"verified\":true}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    ngx_flag_t value;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_boolean(obj, "missing", &value),
                  NGX_DECLINED);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_boolean_wrong_type){
    ngx_str_t input = ngx_string("{\"verified\":1}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    ngx_flag_t value;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_boolean(obj, "verified", &value),
                  NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_boolean_null_out){
    ngx_str_t input = ngx_string("{\"verified\":true}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_boolean(obj, "verified", NULL),
                  NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_array_ok){
    ngx_str_t input = ngx_string("{\"groups\":[\"a\",\"b\"]}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    nxe_json_t *arr;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_array(obj, "groups", &arr), NGX_OK);
    ASSERT(arr != NULL);
    ASSERT_EQ_INT(nxe_json_array_size(arr), 2);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_array_missing){
    ngx_str_t input = ngx_string("{\"groups\":[]}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    nxe_json_t *arr;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_array(obj, "missing", &arr),
                  NGX_DECLINED);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_array_wrong_type){
    ngx_str_t input = ngx_string("{\"groups\":\"not-an-array\"}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    nxe_json_t *arr;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_array(obj, "groups", &arr), NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_array_null_out){
    ngx_str_t input = ngx_string("{\"groups\":[]}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_array(obj, "groups", NULL), NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_object_ok){
    ngx_str_t input = ngx_string("{\"meta\":{\"v\":1}}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    nxe_json_t *meta;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_object(obj, "meta", &meta), NGX_OK);
    ASSERT(meta != NULL);
    ASSERT_EQ_INT(nxe_json_type(meta), NXE_JSON_OBJECT);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_object_missing){
    ngx_str_t input = ngx_string("{\"meta\":{}}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    nxe_json_t *meta;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_object(obj, "missing", &meta),
                  NGX_DECLINED);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_object_wrong_type){
    ngx_str_t input = ngx_string("{\"meta\":\"oops\"}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);
    nxe_json_t *meta;

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_object(obj, "meta", &meta), NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_get_object_null_out){
    ngx_str_t input = ngx_string("{\"meta\":{}}");
    nxe_json_t *obj = nxe_json_parse(&input, pool);

    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_object(obj, "meta", NULL), NGX_ERROR);

    nxe_json_free(obj);
    return 0;
}

TEST(claims_null_args){
    ngx_str_t value;

    ASSERT_EQ_INT(nxe_jwx_claims_get_string(NULL, "x", &value), NGX_ERROR);
    return 0;
}


/* === JWT decode === */

/*
 * The fixtures below were generated as:
 *   header  = {"alg":"RS256","kid":"k1"}
 *   payload = {"sub":"alice","exp":1740000000}
 *   sig     = arbitrary 4 bytes ("AAAA" -> 0x00 0x00 0x00)
 */
#define FIXTURE_TOKEN_OK                                                      \
        "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0."                                    \
        "eyJzdWIiOiJhbGljZSIsImV4cCI6MTc0MDAwMDAwMH0."                            \
        "AAAA"


TEST(decode_ok){
    ngx_str_t token = ngx_string(FIXTURE_TOKEN_OK);
    nxe_jwx_token_t *t;
    const ngx_str_t *s;
    nxe_json_t *header, *payload;
    ngx_str_t sub;
    int64_t exp;

    t = nxe_jwx_decode(&token, pool);
    ASSERT(t != NULL);

    s = nxe_jwx_token_alg(t);
    ASSERT(s != NULL);
    ASSERT_STR_EQ(s, "RS256");
    /* data is NUL-terminated (inherited from nxe_json_string contract) */
    ASSERT(s->data[s->len] == '\0');

    s = nxe_jwx_token_kid(t);
    ASSERT(s != NULL);
    ASSERT_STR_EQ(s, "k1");
    ASSERT(s->data[s->len] == '\0');

    header = nxe_jwx_token_header(t);
    ASSERT(header != NULL);
    ASSERT_EQ_INT(nxe_json_type(header), NXE_JSON_OBJECT);

    payload = nxe_jwx_token_payload(t);
    ASSERT(payload != NULL);

    ASSERT_EQ_INT(nxe_jwx_claims_get_string(payload, "sub", &sub), NGX_OK);
    ASSERT_STR_EQ(&sub, "alice");

    ASSERT_EQ_INT(nxe_jwx_claims_get_integer(payload, "exp", &exp), NGX_OK);
    ASSERT_EQ_INT(exp, 1740000000);

    return 0;
}

TEST(decode_too_few_segments){
    ngx_str_t token = ngx_string("aaa.bbb");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_too_many_segments){
    ngx_str_t token = ngx_string("aaa.bbb.ccc.ddd");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_empty_segment){
    /* Empty header or payload is still rejected; only the signature
     * segment is allowed to be zero-length (covered separately). */
    ngx_str_t token = ngx_string("aaa..ccc");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_empty_signature_accepted){
    /* alg=none / unsigned tokens carry an empty signature segment.
     * The decoder accepts them so callers that only consume claims
     * (e.g. trusted-upstream propagation) can still extract the
     * payload; verification will reject the same token via
     * jws_empty_signature_rejected below. */
    ngx_str_t token = ngx_string(
        "eyJhbGciOiJub25lIn0."
        "eyJzdWIiOiJhbGljZSJ9.");
    nxe_jwx_token_t *t;
    nxe_json_t *payload;
    ngx_str_t sub;

    t = nxe_jwx_decode(&token, pool);
    ASSERT(t != NULL);

    payload = nxe_jwx_token_payload(t);
    ASSERT(payload != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_string(payload, "sub", &sub), NGX_OK);
    ASSERT_STR_EQ(&sub, "alice");
    return 0;
}

TEST(decode_invalid_base64){
    /* '@' is not in the base64url alphabet. */
    ngx_str_t token = ngx_string("@@@.bbb.ccc");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_header_not_object){
    /* base64url("\"hello\"") is "ImhlbGxvIg" */
    ngx_str_t token = ngx_string(
        "ImhlbGxvIg."
        "eyJzdWIiOiJhbGljZSJ9."
        "AAAA");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_token_too_large){
    /* 16 KiB + 1 of 'a' followed by ".b.c" -- exceeds JWT cap. */
    size_t big = NXE_JWX_MAX_JWT_SIZE + 4;
    u_char *buf = ngx_palloc(pool, big);
    ngx_str_t token;

    ASSERT(buf != NULL);
    memset(buf, 'a', big - 4);
    buf[big - 4] = '.';
    buf[big - 3] = 'b';
    buf[big - 2] = '.';
    buf[big - 1] = 'c';
    token.data = buf;
    token.len = big;

    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_null_pool){
    ngx_str_t token = ngx_string(FIXTURE_TOKEN_OK);
    (void) pool;
    ASSERT(nxe_jwx_decode(&token, NULL) == NULL);
    return 0;
}

TEST(decode_null_token){
    ASSERT(nxe_jwx_decode(NULL, pool) == NULL);
    return 0;
}

TEST(decode_empty_token){
    ngx_str_t token = ngx_null_string;
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_token_alg_kid_null_args){
    ASSERT(nxe_jwx_token_alg(NULL) == NULL);
    ASSERT(nxe_jwx_token_kid(NULL) == NULL);
    ASSERT(nxe_jwx_token_header(NULL) == NULL);
    ASSERT(nxe_jwx_token_payload(NULL) == NULL);
    return 0;
}

TEST(decode_no_alg_no_kid){
    /* Header without alg/kid is structurally valid -- the verifier is
     * the layer that rejects it. */
    ngx_str_t token = ngx_string(
        "e30."                                          /* "{}" */
        "eyJzdWIiOiJhbGljZSJ9."                          /* {"sub":"alice"} */
        "AAAA");
    nxe_jwx_token_t *t;

    t = nxe_jwx_decode(&token, pool);
    ASSERT(t != NULL);
    ASSERT(nxe_jwx_token_alg(t) == NULL);
    ASSERT(nxe_jwx_token_kid(t) == NULL);
    return 0;
}

TEST(decode_alg_not_string){
    /* Header {"alg":42}; alg is non-string -> alg accessor returns NULL */
    ngx_str_t token = ngx_string(
        "eyJhbGciOjQyfQ."                                /* {"alg":42}     */
        "eyJzdWIiOiJhbGljZSJ9."
        "AAAA");
    nxe_jwx_token_t *t;

    t = nxe_jwx_decode(&token, pool);
    ASSERT(t != NULL);
    ASSERT(nxe_jwx_token_alg(t) == NULL);
    return 0;
}

TEST(decode_invalid_b64_payload){
    /* header is valid b64url; payload contains '@' -> decode fails. */
    ngx_str_t token = ngx_string(
        "eyJhbGciOiJSUzI1NiJ9."
        "@@@."
        "AAAA");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_invalid_b64_signature){
    ngx_str_t token = ngx_string(
        "eyJhbGciOiJSUzI1NiJ9."
        "eyJzdWIiOiJhbGljZSJ9."
        "@@@");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_payload_not_object){
    /* payload "hello" -- not a JSON object */
    ngx_str_t token = ngx_string(
        "eyJhbGciOiJSUzI1NiJ9."
        "ImhlbGxvIg."
        "AAAA");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_payload_invalid_json){
    /* payload "{not-json" */
    ngx_str_t token = ngx_string(
        "eyJhbGciOiJSUzI1NiJ9."
        "e25vdC1qc29u."
        "AAAA");
    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}

TEST(decode_header_too_large){
    /*
     * Header segment > NXE_JWX_MAX_JWT_HEADER but token under
     * NXE_JWX_MAX_JWT_SIZE so the per-segment cap fires first.
     */
    size_t header_len = NXE_JWX_MAX_JWT_HEADER + 16;
    size_t total = header_len + 1 + 4 + 1 + 4;
    u_char *buf = ngx_palloc(pool, total);
    ngx_str_t token;

    ASSERT(buf != NULL);
    memset(buf, 'a', header_len);
    buf[header_len] = '.';
    memcpy(buf + header_len + 1, "Yg==", 4);    /* "b" */
    buf[header_len + 5] = '.';
    memcpy(buf + header_len + 6, "Yg==", 4);
    token.data = buf;
    token.len = total;

    ASSERT(nxe_jwx_decode(&token, pool) == NULL);
    return 0;
}


/* === JWKS (negative paths that don't need real keys) === */

TEST(jwks_root_not_object){
    ngx_str_t input = ngx_string("[]");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_missing_keys_array){
    ngx_str_t input = ngx_string("{\"foo\":1}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_empty_keys_array){
    ngx_str_t input = ngx_string("{\"keys\":[]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_unsupported_kty_only){
    ngx_str_t input = ngx_string("{\"keys\":[{\"kty\":\"WTF\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_size_too_large){
    size_t big = NXE_JWX_MAX_JWKS_SIZE + 16;
    u_char *buf = ngx_palloc(pool, big);
    ngx_str_t input;

    ASSERT(buf != NULL);
    memset(buf, 'x', big);
    input.data = buf;
    input.len = big;

    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_null_args){
    ngx_str_t empty = ngx_null_string;
    ngx_str_t any = ngx_string("{\"keys\":[]}");

    ASSERT(nxe_jwx_jwks_parse(NULL, pool) == NULL);
    ASSERT(nxe_jwx_jwks_parse(&any, NULL) == NULL);
    ASSERT(nxe_jwx_jwks_parse(&empty, pool) == NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(NULL), 0);
    return 0;
}

TEST(jwks_invalid_json){
    ngx_str_t input = ngx_string("{not-json");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_missing_kty){
    ngx_str_t input = ngx_string("{\"keys\":[{\"alg\":\"RS256\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_keys_entry_not_object){
    /* keys[0] is a number, not an object -> skipped, then zero usable */
    ngx_str_t input = ngx_string("{\"keys\":[42]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_too_many_keys){
    /*
     * Generate a {"keys":[{"kty":"WTF"}, ...]} with more than
     * NXE_JWX_MAX_JWKS_KEYS placeholder entries.  The size cap is
     * not exceeded; the count cap fires.
     */
    size_t cap = NXE_JWX_MAX_JWKS_KEYS + 1;
    size_t per = sizeof("{\"kty\":\"WTF\"}") - 1;
    size_t total = sizeof("{\"keys\":[]}") - 1 + cap * per + cap;
    u_char *buf = ngx_palloc(pool, total);
    u_char *p;
    ngx_str_t input;
    size_t i;

    ASSERT(buf != NULL);
    p = buf;
    memcpy(p, "{\"keys\":[", 9); p += 9;
    for (i = 0; i < cap; i++) {
        memcpy(p, "{\"kty\":\"WTF\"}", per); p += per;
        if (i + 1 < cap) {
            *p++ = ',';
        }
    }
    memcpy(p, "]}", 2); p += 2;
    input.data = buf;
    input.len = (size_t) (p - buf);

    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}


/* === JWKS / JWS round-trip with real keys === */

TEST(jwks_rsa_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "rk", "RS256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT(doc.len > 0);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_free_explicit){
    /*
     * Explicit release must free the OpenSSL key material immediately
     * and disarm the pool cleanup handler so the per-test pool teardown
     * (run by the harness on return) does not double-free.  ASan /
     * Valgrind enforce the no-double-free contract here.  A redundant
     * second nxe_jwx_jwks_free must be a harmless no-op.
     */
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "rk", "RS256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT(doc.len > 0);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    nxe_jwx_jwks_free(jwks);
    nxe_jwx_jwks_free(jwks);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_free_null){
    /* Documented NULL no-op. */
    nxe_jwx_jwks_free(NULL);
    return 0;
}

TEST(jwks_rsa_modulus_too_small){
    /*
     * Synthesize an RSA JWK whose modulus has BN_num_bits == 1024,
     * below NXE_JWX_MIN_RSA_BITS (2048).  A 128-byte modulus with its
     * most-significant bit set yields exactly 1024 bits.  Hand-crafting
     * the JWK (mirroring jwks_rsa_modulus_too_large) avoids generating a
     * real sub-2048-bit RSA key at test time, which static analyzers
     * flag as insufficient key size, while still exercising the same
     * BN_num_bits rejection path in nxe_jwx_jwks_parse.
     */
    size_t n_len = 1024 / 8;
    u_char *n_buf;
    static const u_char e_bytes[] = { 0x01, 0x00, 0x01 };
    ngx_str_t n_b64, e_b64;
    u_char *p;
    static const char head[] = "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"";
    static const char mid[] = "\",\"e\":\"";
    static const char tail[] = "\"}]}";
    ngx_str_t doc;

    n_buf = ngx_pcalloc(pool, n_len);
    ASSERT(n_buf != NULL);
    n_buf[0] = 0x80;
    n_b64 = test_b64url(n_buf, n_len, pool);
    ASSERT(n_b64.len > 0);
    e_b64 = test_b64url(e_bytes, sizeof(e_bytes), pool);
    ASSERT(e_b64.len > 0);

    doc.len = sizeof(head) - 1 + n_b64.len + sizeof(mid) - 1
              + e_b64.len + sizeof(tail) - 1;
    doc.data = ngx_pnalloc(pool, doc.len);
    ASSERT(doc.data != NULL);
    p = doc.data;
    memcpy(p, head, sizeof(head) - 1); p += sizeof(head) - 1;
    memcpy(p, n_b64.data, n_b64.len); p += n_b64.len;
    memcpy(p, mid, sizeof(mid) - 1); p += sizeof(mid) - 1;
    memcpy(p, e_b64.data, e_b64.len); p += e_b64.len;
    memcpy(p, tail, sizeof(tail) - 1);

    /* Modulus below NXE_JWX_MIN_RSA_BITS -> rejected. */
    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);
    return 0;
}

TEST(jwks_rsa_modulus_too_large){
    /*
     * Synthesize an RSA JWK whose modulus has BN_num_bits ==
     * NXE_JWX_MAX_RSA_BITS + 1.  Generating a real RSA key of that
     * size at test time would be prohibitively slow, so we hand-craft
     * the JWK with a synthetic n value of 0x01 followed by zero bytes
     * and the standard 65537 public exponent.
     */
    size_t n_len = (NXE_JWX_MAX_RSA_BITS / 8) + 1;
    u_char *n_buf;
    static const u_char e_bytes[] = { 0x01, 0x00, 0x01 };
    ngx_str_t n_b64, e_b64;
    u_char *p;
    static const char head[] = "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"";
    static const char mid[] = "\",\"e\":\"";
    static const char tail[] = "\"}]}";
    ngx_str_t doc;

    n_buf = ngx_pcalloc(pool, n_len);
    ASSERT(n_buf != NULL);
    n_buf[0] = 0x01;
    n_b64 = test_b64url(n_buf, n_len, pool);
    ASSERT(n_b64.len > 0);
    e_b64 = test_b64url(e_bytes, sizeof(e_bytes), pool);
    ASSERT(e_b64.len > 0);

    doc.len = sizeof(head) - 1 + n_b64.len + sizeof(mid) - 1
              + e_b64.len + sizeof(tail) - 1;
    doc.data = ngx_pnalloc(pool, doc.len);
    ASSERT(doc.data != NULL);
    p = doc.data;
    memcpy(p, head, sizeof(head) - 1); p += sizeof(head) - 1;
    memcpy(p, n_b64.data, n_b64.len); p += n_b64.len;
    memcpy(p, mid, sizeof(mid) - 1); p += sizeof(mid) - 1;
    memcpy(p, e_b64.data, e_b64.len); p += e_b64.len;
    memcpy(p, tail, sizeof(tail) - 1);

    /* Modulus exceeds NXE_JWX_MAX_RSA_BITS -> rejected. */
    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);
    return 0;
}

TEST(jwks_rsa_missing_n){
    ngx_str_t input = ngx_string(
        "{\"keys\":[{\"kty\":\"RSA\",\"e\":\"AQAB\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_rsa_missing_e){
    ngx_str_t input = ngx_string(
        "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"AQAB\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_ec_p256_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_ec(NID_X9_62_prime256v1);
    ASSERT(pkey != NULL);
    jwk = test_jwk_ec(pkey, "P-256", 32, "ec1", "ES256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_ec_p384_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_ec(NID_secp384r1);
    ASSERT(pkey != NULL);
    jwk = test_jwk_ec(pkey, "P-384", 48, NULL, NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_ec_p521_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_ec(NID_secp521r1);
    ASSERT(pkey != NULL);
    jwk = test_jwk_ec(pkey, "P-521", 66, NULL, NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_ec_secp256k1_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_ec(NID_secp256k1);
    ASSERT(pkey != NULL);
    jwk = test_jwk_ec(pkey, "secp256k1", 32, NULL, NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_ec_unsupported_crv){
    /*
     * Build a properly-shaped EC jwk but advertise an unknown
     * crv name -> skipped key -> zero usable -> NULL.
     */
    ngx_str_t input = ngx_string(
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-999\","
        "\"x\":\"AAAA\",\"y\":\"AAAA\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_ec_missing_crv){
    ngx_str_t input = ngx_string(
        "{\"keys\":[{\"kty\":\"EC\","
        "\"x\":\"AAAA\",\"y\":\"AAAA\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_ec_wrong_coord_len){
    /* P-256 needs 32-byte x/y; supplying short bytes -> declined. */
    ngx_str_t input = ngx_string(
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\","
        "\"x\":\"AAAA\",\"y\":\"AAAA\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_ec_missing_y){
    /* P-256 needs both x and y. */
    EVP_PKEY *pkey;
    ngx_str_t empty = ngx_string(
        "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\","
        "\"x\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}]}");
    pkey = NULL;
    (void) pkey;
    ASSERT(nxe_jwx_jwks_parse(&empty, pool) == NULL);
    return 0;
}

TEST(jwks_okp_ed25519_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_ed25519();
    ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "okp1", "EdDSA", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_okp_unsupported_crv){
    ngx_str_t input = ngx_string(
        "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"X25519\","
        "\"x\":\"AAAA\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_okp_missing_crv){
    ngx_str_t input = ngx_string(
        "{\"keys\":[{\"kty\":\"OKP\",\"x\":\"AAAA\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

TEST(jwks_okp_wrong_x_len){
    ngx_str_t input = ngx_string(
        "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\","
        "\"x\":\"AAAA\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

#if (NXE_JWX_HAVE_HMAC)
TEST(jwks_oct_ok){
    static const u_char secret[] = "0123456789abcdef0123456789abcdef";
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    jwk = test_jwk_oct(secret, sizeof(secret) - 1, "h1", "HS256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);
    return 0;
}
#endif

TEST(jwks_oct_missing_k){
    ngx_str_t input = ngx_string("{\"keys\":[{\"kty\":\"oct\"}]}");
    ASSERT(nxe_jwx_jwks_parse(&input, pool) == NULL);
    return 0;
}

/*
 * Corrupt base64 in a JWK field must propagate as a hard error
 * (NGX_ERROR), rejecting the entire JWKS document.  A "missing field"
 * skip would let a valid sibling JWK survive, so these tests pair a
 * well-formed key with a corrupt one and assert the whole parse fails.
 */
TEST(jwks_rsa_corrupt_base64_n){
    EVP_PKEY *ec;
    ngx_str_t parts[2];
    ngx_str_t doc;

    ec = test_gen_ec(NID_X9_62_prime256v1);
    ASSERT(ec != NULL);
    parts[0] = test_jwk_ec(ec, "P-256", 32, "good", "ES256", pool);
    ngx_str_set(&parts[1],
                "{\"kty\":\"RSA\",\"kid\":\"bad\","
                "\"n\":\"AA@AA\",\"e\":\"AQAB\"}");
    doc = test_jwks_build(parts, 2, pool);

    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);

    EVP_PKEY_free(ec);
    return 0;
}

TEST(jwks_rsa_corrupt_base64_e){
    EVP_PKEY *ec;
    ngx_str_t parts[2];
    ngx_str_t doc;

    ec = test_gen_ec(NID_X9_62_prime256v1);
    ASSERT(ec != NULL);
    parts[0] = test_jwk_ec(ec, "P-256", 32, "good", "ES256", pool);
    ngx_str_set(&parts[1],
                "{\"kty\":\"RSA\",\"kid\":\"bad\","
                "\"n\":\"AQAB\",\"e\":\"AA@AA\"}");
    doc = test_jwks_build(parts, 2, pool);

    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);

    EVP_PKEY_free(ec);
    return 0;
}

TEST(jwks_ec_corrupt_base64_x){
    EVP_PKEY *rsa;
    ngx_str_t parts[2];
    ngx_str_t doc;

    rsa = test_gen_rsa(2048);
    ASSERT(rsa != NULL);
    parts[0] = test_jwk_rsa(rsa, "good", "RS256", pool);
    ngx_str_set(&parts[1],
                "{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"bad\","
                "\"x\":\"AA@AA\",\"y\":\"AAAA\"}");
    doc = test_jwks_build(parts, 2, pool);

    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);

    EVP_PKEY_free(rsa);
    return 0;
}

TEST(jwks_okp_corrupt_base64_x){
    EVP_PKEY *rsa;
    ngx_str_t parts[2];
    ngx_str_t doc;

    rsa = test_gen_rsa(2048);
    ASSERT(rsa != NULL);
    parts[0] = test_jwk_rsa(rsa, "good", "RS256", pool);
    ngx_str_set(&parts[1],
                "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"bad\","
                "\"x\":\"AA@AA\"}");
    doc = test_jwks_build(parts, 2, pool);

    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);

    EVP_PKEY_free(rsa);
    return 0;
}

#if (NXE_JWX_HAVE_HMAC)
TEST(jwks_oct_corrupt_base64_k){
    EVP_PKEY *rsa;
    ngx_str_t parts[2];
    ngx_str_t doc;

    rsa = test_gen_rsa(2048);
    ASSERT(rsa != NULL);
    parts[0] = test_jwk_rsa(rsa, "good", "RS256", pool);
    ngx_str_set(&parts[1],
                "{\"kty\":\"oct\",\"kid\":\"bad\","
                "\"k\":\"AA@AA\"}");
    doc = test_jwks_build(parts, 2, pool);

    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);

    EVP_PKEY_free(rsa);
    return 0;
}
#endif

#if (NXE_JWX_HAVE_HMAC)
TEST(jwks_multi_keys){
    /* RSA + EC + OKP + oct in a single doc. */
    EVP_PKEY *rsa, *ec, *okp;
    ngx_str_t parts[4];
    ngx_str_t doc;
    nxe_jwx_jwks_t *jwks;
    static const u_char secret[] = "0123456789abcdef0123456789abcdef";

    rsa = test_gen_rsa(2048); ASSERT(rsa != NULL);
    ec = test_gen_ec(NID_X9_62_prime256v1); ASSERT(ec != NULL);
    okp = test_gen_ed25519(); ASSERT(okp != NULL);

    parts[0] = test_jwk_rsa(rsa, "r", "RS256", pool);
    parts[1] = test_jwk_ec(ec, "P-256", 32, "e", "ES256", pool);
    parts[2] = test_jwk_okp(okp, "Ed25519", 32, "o", "EdDSA", pool);
    parts[3] = test_jwk_oct(secret, sizeof(secret) - 1, "h", "HS256", pool);
    doc = test_jwks_build(parts, 4, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 4);

    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ec);
    EVP_PKEY_free(okp);
    return 0;
}
#endif

TEST(jwks_empty_kid_skipped){
    /*
     * A standard JWKS document mixing one well-formed JWK with an
     * explicit empty-kid JWK should yield only the well-formed kid;
     * the empty-kid entry is rejected with a warning so it cannot
     * become a silent kid-less fallback candidate at verification
     * time, mirroring the keyval-side guard.
     */
    EVP_PKEY *pkey;
    ngx_str_t parts[2], doc;
    nxe_jwx_jwks_t *jwks;
    ngx_str_t alpha = ngx_string("alpha");

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    parts[0] = test_jwk_rsa(pkey, "alpha", "RS256", pool);
    parts[1] = test_jwk_rsa(pkey, "", "RS256", pool);
    ASSERT(parts[0].len > 0);
    ASSERT(parts[1].len > 0);
    doc = test_jwks_build(parts, 2, pool);
    ASSERT(doc.len > 0);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(jwks, &alpha), 1);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_empty_kid_only_rejected){
    /* Sole JWK entry has "kid":"" -> zero usable keys -> NULL. */
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "", "RS256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT(doc.len > 0);

    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_kid_field_absent_ok){
    /*
     * Regression: a JWK that omits the "kid" field entirely (RFC 7517
     * leaves it optional) must still be accepted as a kid-less key.
     * The empty-kid rejection applies only when the field is present
     * with an empty string, not when it is absent.
     */
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, NULL, "RS256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT(doc.len > 0);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    EVP_PKEY_free(pkey);
    return 0;
}


/* === JWK thumbprints (RFC 7638) === */

TEST(thumbprint_rsa_rfc7638_vector){
    ngx_str_t doc = ngx_string(
        "{\"keys\":[{\"kty\":\"RSA\","
        "\"n\":\"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw\","
        "\"e\":\"AQAB\",\"alg\":\"RS256\",\"kid\":\"2011-04-29\"}]}");
    nxe_jwx_jwks_t *jwks;
    ngx_str_t tp;

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &tp), NGX_OK);
    ASSERT_STR_EQ(&tp, "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    return 0;
}

TEST(thumbprint_okp_rfc8037_vector){
    ngx_str_t doc = ngx_string(
        "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\","
        "\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}");
    nxe_jwx_jwks_t *jwks;
    ngx_str_t tp;

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &tp), NGX_OK);
    ASSERT_STR_EQ(&tp, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
    return 0;
}

TEST(thumbprint_ec_p256_self_consistent){
    /*
     * No fixed RFC vector for EC; independently rebuild the RFC 7638
     * canonical JSON from the JWK's own x/y (via nxe_json, not the
     * library's thumbprint code) and check the hash agrees.
     */
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, tp, crv, x, y, canon, digest_str, expect;
    nxe_jwx_jwks_t *jwks;
    nxe_json_t *obj;
    u_char canon_buf[256];
    u_char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len;
    int n;

    pkey = test_gen_ec(NID_X9_62_prime256v1);
    ASSERT(pkey != NULL);
    jwk = test_jwk_ec(pkey, "P-256", 32, "ec1", "ES256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    obj = nxe_json_parse(&jwk, pool);
    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_json_string(nxe_json_object_get(obj, "crv"), &crv),
                  NGX_OK);
    ASSERT_EQ_INT(nxe_json_string(nxe_json_object_get(obj, "x"), &x), NGX_OK);
    ASSERT_EQ_INT(nxe_json_string(nxe_json_object_get(obj, "y"), &y), NGX_OK);

    n = snprintf((char *) canon_buf, sizeof(canon_buf),
                 "{\"crv\":\"%.*s\",\"kty\":\"EC\",\"x\":\"%.*s\",\"y\":\"%.*s\"}",
                 (int) crv.len, (char *) crv.data,
                 (int) x.len, (char *) x.data,
                 (int) y.len, (char *) y.data);
    ASSERT(n > 0 && (size_t) n < sizeof(canon_buf));
    canon.data = canon_buf;
    canon.len = (size_t) n;

    ASSERT(EVP_Digest(canon.data, canon.len, digest, &digest_len,
                      EVP_sha256(), NULL));
    digest_str.data = digest;
    digest_str.len = digest_len;
    expect = test_b64url(digest_str.data, digest_str.len, pool);
    ASSERT(expect.len > 0);

    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &tp), NGX_OK);
    ASSERT_EQ_INT(tp.len, expect.len);
    ASSERT_EQ_INT(ngx_memcmp(tp.data, expect.data, tp.len), 0);

    nxe_json_free(obj);
    EVP_PKEY_free(pkey);
    return 0;
}

#if (NXE_JWX_HAVE_HMAC)
TEST(thumbprint_oct_self_consistent){
    static const u_char secret[] = "0123456789abcdef0123456789abcdef";
    ngx_str_t jwk, doc, tp, k, canon, digest_str, expect;
    nxe_jwx_jwks_t *jwks;
    nxe_json_t *obj;
    u_char canon_buf[256];
    u_char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len;
    int n;

    jwk = test_jwk_oct(secret, sizeof(secret) - 1, "h1", "HS256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);

    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    obj = nxe_json_parse(&jwk, pool);
    ASSERT(obj != NULL);
    ASSERT_EQ_INT(nxe_json_string(nxe_json_object_get(obj, "k"), &k), NGX_OK);

    n = snprintf((char *) canon_buf, sizeof(canon_buf),
                 "{\"k\":\"%.*s\",\"kty\":\"oct\"}",
                 (int) k.len, (char *) k.data);
    ASSERT(n > 0 && (size_t) n < sizeof(canon_buf));
    canon.data = canon_buf;
    canon.len = (size_t) n;

    ASSERT(EVP_Digest(canon.data, canon.len, digest, &digest_len,
                      EVP_sha256(), NULL));
    digest_str.data = digest;
    digest_str.len = digest_len;
    expect = test_b64url(digest_str.data, digest_str.len, pool);
    ASSERT(expect.len > 0);

    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &tp), NGX_OK);
    ASSERT_EQ_INT(tp.len, expect.len);
    ASSERT_EQ_INT(ngx_memcmp(tp.data, expect.data, tp.len), 0);

    nxe_json_free(obj);
    return 0;
}
#endif

TEST(thumbprint_out_of_range){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, tp;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 1, &tp), NGX_DECLINED);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 999, &tp), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(thumbprint_null_args){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, tp;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(NULL, 0, &tp), NGX_DECLINED);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, NULL), NGX_DECLINED);

    ASSERT_EQ_INT(nxe_jwx_jwks_has_thumbprint(NULL, &tp), 0);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_thumbprint(jwks, NULL), 0);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(has_thumbprint_basic){
    EVP_PKEY *p1, *p2;
    ngx_str_t parts[2], doc, tp1;
    nxe_jwx_jwks_t *jwks;
    ngx_str_t unknown = ngx_string("not-a-real-thumbprint");
    ngx_str_t empty = ngx_null_string;

    p1 = test_gen_rsa(2048); ASSERT(p1 != NULL);
    p2 = test_gen_rsa(2048); ASSERT(p2 != NULL);
    parts[0] = test_jwk_rsa(p1, "k1", "RS256", pool);
    parts[1] = test_jwk_rsa(p2, "k2", "RS256", pool);
    doc = test_jwks_build(parts, 2, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &tp1), NGX_OK);
    ASSERT(tp1.len > 0);

    ASSERT_EQ_INT(nxe_jwx_jwks_has_thumbprint(jwks, &tp1), 1);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_thumbprint(jwks, &unknown), 0);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_thumbprint(jwks, &empty), 0);

    EVP_PKEY_free(p1);
    EVP_PKEY_free(p2);
    return 0;
}


/* === JWKS keyval === */

TEST(jwks_keyval_pem_ok){
    EVP_PKEY *pkey;
    ngx_str_t pem, doc;
    nxe_jwx_jwks_t *jwks;
    static const char prefix[] = "{\"k\":\"";
    static const char suffix[] = "\"}";
    u_char *p;
    size_t i;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);

    /* Wrap PEM in a JSON string with newlines escaped as \n. */
    {
        size_t escaped = 0;
        for (i = 0; i < pem.len; i++) {
            escaped += (pem.data[i] == '\n') ? 2 : 1;
        }
        doc.len = sizeof(prefix) - 1 + escaped + sizeof(suffix) - 1;
        doc.data = ngx_pnalloc(pool, doc.len);
        ASSERT(doc.data != NULL);

        p = doc.data;
        memcpy(p, prefix, sizeof(prefix) - 1); p += sizeof(prefix) - 1;
        for (i = 0; i < pem.len; i++) {
            if (pem.data[i] == '\n') {
                *p++ = '\\'; *p++ = 'n';
            } else {
                *p++ = pem.data[i];
            }
        }
        memcpy(p, suffix, sizeof(suffix) - 1);
    }

    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    EVP_PKEY_free(pkey);
    return 0;
}

/*
 * Wrap a PEM blob into the {"k":"<pem>"} keyval JSON shape, escaping
 * embedded newlines as "\\n" so the JSON parser sees a single line.
 */
static ngx_str_t
make_keyval_doc(const ngx_str_t *pem, ngx_pool_t *pool)
{
    static const char prefix[] = "{\"k\":\"";
    static const char suffix[] = "\"}";
    ngx_str_t doc;
    u_char *p;
    size_t i, escaped;

    doc.data = NULL;
    doc.len = 0;

    escaped = 0;
    for (i = 0; i < pem->len; i++) {
        escaped += (pem->data[i] == '\n') ? 2 : 1;
    }
    doc.len = sizeof(prefix) - 1 + escaped + sizeof(suffix) - 1;
    doc.data = ngx_pnalloc(pool, doc.len);
    if (doc.data == NULL) {
        return doc;
    }

    p = doc.data;
    memcpy(p, prefix, sizeof(prefix) - 1); p += sizeof(prefix) - 1;
    for (i = 0; i < pem->len; i++) {
        if (pem->data[i] == '\n') {
            *p++ = '\\'; *p++ = 'n';
        } else {
            *p++ = pem->data[i];
        }
    }
    memcpy(p, suffix, sizeof(suffix) - 1);
    return doc;
}


/*
 * UI method that counts passphrase prompts and answers them correctly, so
 * that a loader which prompts both is detected and would load the key.
 */
#define TEST_PASSPHRASE "secret"

static int g_prompts;

static int
count_prompt_reader(UI *ui, UI_STRING *uis)
{
    if (UI_get_string_type(uis) == UIT_PROMPT
        || UI_get_string_type(uis) == UIT_VERIFY)
    {
        g_prompts++;
        UI_set_result(ui, uis, TEST_PASSPHRASE);
    }
    return 1;
}


static UI_METHOD *
count_prompts_begin(const UI_METHOD **old)
{
    UI_METHOD *method = UI_create_method("count prompts");

    if (method == NULL) {
        return NULL;
    }
    UI_method_set_reader(method, count_prompt_reader);
    g_prompts = 0;
    *old = UI_get_default_method();
    UI_set_default_method(method);
    return method;
}


static void
count_prompts_end(UI_METHOD *method, const UI_METHOD *old)
{
    UI_set_default_method(old);
    UI_destroy_method(method);
}


/*
 * Sign an ES256 JWT with `pkey`, then verify it through a keyval-loaded
 * JWKS that holds the same key as a PEM SubjectPublicKeyInfo.  This
 * locks in the kty-from-pkey detection in the keyval path: if
 * jwks_parse_keyval mis-typed the EC key as RSA the verifier would
 * reject it before ever attempting EVP_DigestVerify.
 */
TEST(jwks_keyval_ec_pem_verifies){
    EVP_PKEY *pkey;
    ngx_str_t pem, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ec(NID_X9_62_prime256v1);
    ASSERT(pkey != NULL);
    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);

    doc = make_keyval_doc(&pem, pool);
    ASSERT(doc.data != NULL);

    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);

    signing = test_signing_input(
        "{\"alg\":\"ES256\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 32,
                            signing.data, signing.len,
                            &sig, &sig_len, pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"ES256\"}",
                         "{\"sub\":\"alice\"}",
                         sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_OK);

    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_keyval_ec_thumbprint_matches_jwks){
    /*
     * The keyval loader has no "crv" JSON field to read, so it must
     * reverse-derive the curve from the EVP_PKEY.  Cross-check its
     * thumbprint against the same key parsed through the regular
     * JWKS ({"keys": [...]}) path, which does read "crv" directly.
     */
    EVP_PKEY *pkey;
    ngx_str_t pem, keyval_doc, jwk, jwks_doc, tp_keyval, tp_jwks;
    nxe_jwx_jwks_t *jwks_from_keyval, *jwks_from_jwks;

    pkey = test_gen_ec(NID_X9_62_prime256v1);
    ASSERT(pkey != NULL);

    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);
    keyval_doc = make_keyval_doc(&pem, pool);
    ASSERT(keyval_doc.data != NULL);
    jwks_from_keyval = nxe_jwx_jwks_parse_keyval(&keyval_doc, pool);
    ASSERT(jwks_from_keyval != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks_from_keyval, 0, &tp_keyval),
                  NGX_OK);
    ASSERT(tp_keyval.len > 0);

    jwk = test_jwk_ec(pkey, "P-256", 32, "ec1", "ES256", pool);
    ASSERT(jwk.len > 0);
    jwks_doc = test_jwks_build(&jwk, 1, pool);
    jwks_from_jwks = nxe_jwx_jwks_parse(&jwks_doc, pool);
    ASSERT(jwks_from_jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks_from_jwks, 0, &tp_jwks),
                  NGX_OK);

    ASSERT_EQ_INT(tp_keyval.len, tp_jwks.len);
    ASSERT_EQ_INT(ngx_memcmp(tp_keyval.data, tp_jwks.data, tp_keyval.len), 0);

    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_keyval_okp_thumbprint_matches_jwks){
    EVP_PKEY *pkey;
    ngx_str_t pem, keyval_doc, jwk, jwks_doc, tp_keyval, tp_jwks;
    nxe_jwx_jwks_t *jwks_from_keyval, *jwks_from_jwks;

    pkey = test_gen_ed25519();
    ASSERT(pkey != NULL);

    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);
    keyval_doc = make_keyval_doc(&pem, pool);
    ASSERT(keyval_doc.data != NULL);
    jwks_from_keyval = nxe_jwx_jwks_parse_keyval(&keyval_doc, pool);
    ASSERT(jwks_from_keyval != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks_from_keyval, 0, &tp_keyval),
                  NGX_OK);
    ASSERT(tp_keyval.len > 0);

    jwk = test_jwk_okp(pkey, "Ed25519", 32, "okp1", "EdDSA", pool);
    ASSERT(jwk.len > 0);
    jwks_doc = test_jwks_build(&jwk, 1, pool);
    jwks_from_jwks = nxe_jwx_jwks_parse(&jwks_doc, pool);
    ASSERT(jwks_from_jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks_from_jwks, 0, &tp_jwks),
                  NGX_OK);

    ASSERT_EQ_INT(tp_keyval.len, tp_jwks.len);
    ASSERT_EQ_INT(ngx_memcmp(tp_keyval.data, tp_jwks.data, tp_keyval.len), 0);

    EVP_PKEY_free(pkey);
    return 0;
}


/* 1024-bit RSA public key, below NXE_JWX_MIN_RSA_BITS. */
static const char small_rsa_pem[] =
    "-----BEGIN PUBLIC KEY-----\n"
    "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDNBJZNyaoCDimFw5R9LJt7+Cn3\n"
    "wmNY2Z+Y69ZnjU3RETj/CDXXVXXxPqhITtKwutw9fTVo9Zz8wbqMLSXVbBExNfri\n"
    "FfMYZPg4yZx7dl3QbjnbVHCfY/WomdjjMsqAdXO9BG4WVMBLQzjmkT1ATx7t5i1x\n"
    "/FBE2ii1d3iSnDjP8QIDAQAB\n"
    "-----END PUBLIC KEY-----\n";

TEST(jwks_keyval_small_rsa_rejected){
    ngx_str_t pem, doc;

    pem.data = (u_char *) small_rsa_pem;
    pem.len = sizeof(small_rsa_pem) - 1;
    doc = make_keyval_doc(&pem, pool);
    ASSERT(doc.data != NULL);

    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}

TEST(jwks_keyval_small_rsa_skipped){
    EVP_PKEY *good = test_gen_rsa(2048);
    ngx_str_t small, pem, small_doc, good_doc, doc;
    nxe_jwx_jwks_t *jwks;
    /* length of {"k":" plus "} around the escaped PEM */
    const size_t wrap = 8;
    size_t size;

    ASSERT(good != NULL);
    small.data = (u_char *) small_rsa_pem;
    small.len = sizeof(small_rsa_pem) - 1;
    pem = test_pem_pubkey(good, pool);
    ASSERT(pem.len > 0);
    small_doc = make_keyval_doc(&small, pool);
    good_doc = make_keyval_doc(&pem, pool);
    ASSERT(small_doc.data != NULL);
    ASSERT(good_doc.data != NULL);

    size = small_doc.len + good_doc.len + sizeof("small") + sizeof("good");
    doc.data = ngx_pnalloc(pool, size);
    ASSERT(doc.data != NULL);
    doc.len = (size_t) snprintf((char *) doc.data, size,
                                "{\"small\":\"%.*s\",\"good\":\"%.*s\"}",
                                (int) (small_doc.len - wrap),
                                (char *) small_doc.data + 6,
                                (int) (good_doc.len - wrap),
                                (char *) good_doc.data + 6);
    ASSERT(doc.len < size);

    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);
    EVP_PKEY_free(good);
    return 0;
}

TEST(jwks_keyval_encrypted_pem_rejected){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t pem, doc;
    nxe_jwx_jwks_t *jwks;
    UI_METHOD *method;
    const UI_METHOD *old;

    ASSERT(pkey != NULL);
    pem = test_pem_pubkey_encrypted(pkey, TEST_PASSPHRASE, pool);
    ASSERT(pem.len > 0);
    doc = make_keyval_doc(&pem, pool);
    ASSERT(doc.data != NULL);

    method = count_prompts_begin(&old);
    ASSERT(method != NULL);
    ERR_clear_error();
    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    count_prompts_end(method, old);

    ASSERT(jwks == NULL);
    ASSERT_EQ_INT(g_prompts, 0);
    ASSERT_EQ_INT(ERR_peek_error(), 0);
    EVP_PKEY_free(pkey);
    return 0;
}

/* An RSA-PSS public key must not verify under an RS* header. */
TEST(jwks_keyval_rsa_pss_key_family){
    static const char payload[] = "{\"sub\":\"x\"}";
    static const char *const headers[] = {
        "{\"alg\":\"RS256\"}", "{\"alg\":\"PS256\"}"
    };
    static const ngx_int_t expected[] = { NGX_DECLINED, NGX_OK };
    EVP_PKEY *pkey = test_gen_rsa_pss(2048);
    ngx_str_t pem, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;
    ngx_uint_t i;

    ASSERT(pkey != NULL);
    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);
    doc = make_keyval_doc(&pem, pool);
    ASSERT(doc.data != NULL);
    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(jwks != NULL);

    for (i = 0; i < 2; i++) {
        signing = test_signing_input(headers[i], payload, pool);
        ASSERT_EQ_INT(test_sign(pkey, "SHA256", 1, 0,
                                signing.data, signing.len,
                                &sig, &sig_len, pool), NGX_OK);
        jwt = test_jwt_build(headers[i], payload, sig, sig_len, pool);
        t = nxe_jwx_decode(&jwt, pool);
        ASSERT(t != NULL);
        ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), expected[i]);
    }

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_keyval_rsa_rs256_verify){
    static const char header[] = "{\"alg\":\"RS256\"}";
    static const char payload[] = "{\"sub\":\"x\"}";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t pem, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    ASSERT(pkey != NULL);
    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);
    doc = make_keyval_doc(&pem, pool);
    ASSERT(doc.data != NULL);
    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(header, payload, pool);
    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 0, signing.data, signing.len,
                            &sig, &sig_len, pool), NGX_OK);
    jwt = test_jwt_build(header, payload, sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_OK);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_keyval_empty_object){
    ngx_str_t doc = ngx_string("{}");
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}


TEST(jwks_keyval_empty_kid_skipped){
    /*
     * A keyval document with an "" kid alongside a real kid should
     * surface only the real kid; the empty-kid entry is dropped with
     * a warning so it does not silently become a kid-less fallback
     * candidate at verification time.
     */
    EVP_PKEY *pkey;
    ngx_str_t pem, doc;
    nxe_jwx_jwks_t *jwks;
    ngx_str_t alpha = ngx_string("alpha");
    static const char head[] = "{\"\":\"";
    static const char mid[] = "\",\"alpha\":\"";
    static const char tail[] = "\"}";
    u_char *p;
    size_t escaped = 0, i;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);

    for (i = 0; i < pem.len; i++) escaped += (pem.data[i] == '\n') ? 2 : 1;
    doc.len = sizeof(head) - 1 + escaped + sizeof(mid) - 1
              + escaped + sizeof(tail) - 1;
    doc.data = ngx_pnalloc(pool, doc.len);
    ASSERT(doc.data != NULL);

    p = doc.data;
    memcpy(p, head, sizeof(head) - 1); p += sizeof(head) - 1;
    for (i = 0; i < pem.len; i++) {
        if (pem.data[i] == '\n') {
            *p++ = '\\'; *p++ = 'n';
        } else {
            *p++ = pem.data[i];
        }
    }
    memcpy(p, mid, sizeof(mid) - 1); p += sizeof(mid) - 1;
    for (i = 0; i < pem.len; i++) {
        if (pem.data[i] == '\n') {
            *p++ = '\\'; *p++ = 'n';
        } else {
            *p++ = pem.data[i];
        }
    }
    memcpy(p, tail, sizeof(tail) - 1);

    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 1);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(jwks, &alpha), 1);

    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_keyval_empty_kid_only_rejected){
    /* All entries are empty-kid -> zero usable keys -> NULL. */
    EVP_PKEY *pkey;
    ngx_str_t pem, doc;
    static const char head[] = "{\"\":\"";
    static const char tail[] = "\"}";
    u_char *p;
    size_t escaped = 0, i;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);

    for (i = 0; i < pem.len; i++) escaped += (pem.data[i] == '\n') ? 2 : 1;
    doc.len = sizeof(head) - 1 + escaped + sizeof(tail) - 1;
    doc.data = ngx_pnalloc(pool, doc.len);
    ASSERT(doc.data != NULL);

    p = doc.data;
    memcpy(p, head, sizeof(head) - 1); p += sizeof(head) - 1;
    for (i = 0; i < pem.len; i++) {
        if (pem.data[i] == '\n') {
            *p++ = '\\'; *p++ = 'n';
        } else {
            *p++ = pem.data[i];
        }
    }
    memcpy(p, tail, sizeof(tail) - 1);

    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_keyval_non_pem_rejected){
    /* keyval only accepts PEM public keys.  A non-PEM string is never
     * interpreted as an HMAC secret -- accepting that would expose the
     * operator's public PEM text as an HMAC key (algorithm confusion). */
    ngx_str_t doc = ngx_string("{\"k\":\"not a pem\"}");
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}


TEST(jwks_keyval_pem_looking_corrupt_rejected){
    /* A value that starts with the PEM marker but fails to parse must
     * be rejected, never silently accepted as an HMAC secret.  This is
     * the configuration-time variant of the RSA/EC -> HS*
     * algorithm-confusion attack. */
    ngx_str_t doc = ngx_string(
        "{\"k\":\"-----BEGIN PUBLIC KEY-----\\nGARBAGE\\n"
        "-----END PUBLIC KEY-----\\n\"}");
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}


TEST(jwks_keyval_multi_kid_hmac_rejected){
    /* Multiple non-PEM values: every entry is skipped, so the document
     * has zero usable keys and parse_keyval returns NULL.  Mirrors the
     * pre-fix "multi-kid hmac" fixture to guard against regression. */
    ngx_str_t doc = ngx_string(
        "{\"k1\":\"alpha-secret\",\"k2\":\"beta-secret\"}");
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}


TEST(jwks_keyval_multi_kid_pem){
    /* Two PEM RSA public keys on different kids. */
    EVP_PKEY *p1, *p2;
    ngx_str_t pem1, pem2, doc;
    nxe_jwx_jwks_t *jwks;
    static const char head[] = "{\"alpha\":\"";
    static const char mid[] = "\",\"beta\":\"";
    static const char tail[] = "\"}";
    u_char *p;
    size_t e1 = 0, e2 = 0, i;

    p1 = test_gen_rsa(2048);
    ASSERT(p1 != NULL);
    p2 = test_gen_rsa(2048);
    ASSERT(p2 != NULL);
    pem1 = test_pem_pubkey(p1, pool);
    pem2 = test_pem_pubkey(p2, pool);
    ASSERT(pem1.len > 0);
    ASSERT(pem2.len > 0);

    for (i = 0; i < pem1.len; i++) e1 += (pem1.data[i] == '\n') ? 2 : 1;
    for (i = 0; i < pem2.len; i++) e2 += (pem2.data[i] == '\n') ? 2 : 1;
    doc.len = sizeof(head) - 1 + e1 + sizeof(mid) - 1 + e2
              + sizeof(tail) - 1;
    doc.data = ngx_pnalloc(pool, doc.len);
    ASSERT(doc.data != NULL);

    p = doc.data;
    memcpy(p, head, sizeof(head) - 1); p += sizeof(head) - 1;
    for (i = 0; i < pem1.len; i++) {
        if (pem1.data[i] == '\n') {
            *p++ = '\\'; *p++ = 'n';
        } else {
            *p++ = pem1.data[i];
        }
    }
    memcpy(p, mid, sizeof(mid) - 1); p += sizeof(mid) - 1;
    for (i = 0; i < pem2.len; i++) {
        if (pem2.data[i] == '\n') {
            *p++ = '\\'; *p++ = 'n';
        } else {
            *p++ = pem2.data[i];
        }
    }
    memcpy(p, tail, sizeof(tail) - 1);

    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 2);

    EVP_PKEY_free(p1);
    EVP_PKEY_free(p2);
    return 0;
}

TEST(jwks_keyval_root_not_object){
    ngx_str_t doc = ngx_string("\"hello\"");
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}

TEST(jwks_keyval_invalid_json){
    ngx_str_t doc = ngx_string("{");
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}

TEST(jwks_keyval_null_args){
    ngx_str_t empty = ngx_null_string;
    ngx_str_t doc = ngx_string("{}");

    ASSERT(nxe_jwx_jwks_parse_keyval(NULL, pool) == NULL);
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, NULL) == NULL);
    ASSERT(nxe_jwx_jwks_parse_keyval(&empty, pool) == NULL);
    return 0;
}

TEST(jwks_keyval_too_large){
    size_t big = NXE_JWX_MAX_JWKS_SIZE + 8;
    u_char *buf = ngx_palloc(pool, big);
    ngx_str_t doc;

    ASSERT(buf != NULL);
    memset(buf, 'x', big);
    doc.data = buf;
    doc.len = big;

    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}


/* === JWS verification round-trips === */

typedef struct {
    EVP_PKEY   *pkey;
    const char *jwk_alg;
    const char *digest;
    int         pss;
    size_t      ec_coord_len;
    const char *crv;
    size_t      okp_key_len;
} jws_signer_t;


static ngx_int_t
make_signed_token(ngx_str_t *jwt_out, const char *header, const char *payload,
    EVP_PKEY *pkey, const char *digest, int pss, size_t ec_coord_len,
    ngx_pool_t *pool)
{
    ngx_str_t signing;
    u_char *sig;
    size_t sig_len;

    signing = test_signing_input(header, payload, pool);
    if (signing.len == 0) {
        return NGX_ERROR;
    }
    if (test_sign(pkey, digest, pss, ec_coord_len,
                  signing.data, signing.len, &sig, &sig_len, pool) != NGX_OK)
    {
        return NGX_ERROR;
    }
    *jwt_out = test_jwt_build(header, payload, sig, sig_len, pool);
    return jwt_out->len > 0 ? NGX_OK : NGX_ERROR;
}


static int
verify_with_alg(ngx_pool_t *pool, EVP_PKEY *pkey, const char *jwk_kind,
    const char *jwk_crv, size_t jwk_coord, const char *jwk_alg,
    const char *header_alg, const char *digest, int pss, size_t ec_coord_len)
{
    ngx_str_t jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    char header[128];
    int n;

    if (strcmp(jwk_kind, "RSA") == 0) {
        jwk = test_jwk_rsa(pkey, "k1", jwk_alg, pool);
    } else if (strcmp(jwk_kind, "EC") == 0) {
        jwk = test_jwk_ec(pkey, jwk_crv, jwk_coord, "k1", jwk_alg, pool);
    } else if (strcmp(jwk_kind, "OKP") == 0) {
        jwk = test_jwk_okp(pkey, jwk_crv, jwk_coord, "k1", jwk_alg, pool);
    } else {
        return -1;
    }
    if (jwk.len == 0) return -1;
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    if (jwks == NULL) return -1;

    n = snprintf(header, sizeof(header),
                 "{\"alg\":\"%s\",\"kid\":\"k1\"}", header_alg);
    if (n <= 0) return -1;

    if (make_signed_token(&jwt,
                          header,
                          "{\"sub\":\"alice\"}",
                          pkey, digest, pss, ec_coord_len, pool) != NGX_OK)
    {
        return -1;
    }
    t = nxe_jwx_decode(&jwt, pool);
    if (t == NULL) return -1;

    return (int) nxe_jwx_jws_verify(t, jwks, pool);
}


TEST(jws_rs256_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "RSA", NULL, 0, "RS256",
                                  "RS256", "SHA256", 0, 0), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_rs384_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "RSA", NULL, 0, "RS384",
                                  "RS384", "SHA384", 0, 0), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_rs512_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "RSA", NULL, 0, "RS512",
                                  "RS512", "SHA512", 0, 0), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_ps256_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "RSA", NULL, 0, "PS256",
                                  "PS256", "SHA256", 1, 0), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_ps384_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "RSA", NULL, 0, "PS384",
                                  "PS384", "SHA384", 1, 0), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_ps512_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "RSA", NULL, 0, "PS512",
                                  "PS512", "SHA512", 1, 0), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_es256_roundtrip){
    EVP_PKEY *pkey = test_gen_ec(NID_X9_62_prime256v1);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "EC", "P-256", 32, "ES256",
                                  "ES256", "SHA256", 0, 32), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_es384_roundtrip){
    EVP_PKEY *pkey = test_gen_ec(NID_secp384r1);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "EC", "P-384", 48, "ES384",
                                  "ES384", "SHA384", 0, 48), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_es512_roundtrip){
    EVP_PKEY *pkey = test_gen_ec(NID_secp521r1);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "EC", "P-521", 66, "ES512",
                                  "ES512", "SHA512", 0, 66), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_es256k_roundtrip){
    EVP_PKEY *pkey = test_gen_ec(NID_secp256k1);
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "EC", "secp256k1", 32, "ES256K",
                                  "ES256K", "SHA256", 0, 32), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_eddsa_roundtrip){
    EVP_PKEY *pkey = test_gen_ed25519();
    ASSERT(pkey != NULL);
    ASSERT_EQ_INT(verify_with_alg(pool, pkey, "OKP", "Ed25519", 32, "EdDSA",
                                  "EdDSA", NULL, 0, 0), NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

#if (NXE_JWX_HAVE_HMAC)
TEST(jws_hs256_roundtrip){
    static const u_char secret[] = "0123456789abcdef0123456789abcdef";
    ngx_str_t jwk, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    jwk = test_jwk_oct(secret, sizeof(secret) - 1, "h1", "HS256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(
        "{\"alg\":\"HS256\",\"kid\":\"h1\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_hmac_sign(secret, sizeof(secret) - 1, "SHA256",
                                 signing.data, signing.len, &sig, &sig_len,
                                 pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"HS256\",\"kid\":\"h1\"}",
                         "{\"sub\":\"alice\"}", sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_OK);
    return 0;
}
#endif

#if (NXE_JWX_HAVE_HMAC)
TEST(jws_hs384_roundtrip){
    static const u_char secret[] = "0123456789abcdef0123456789abcdef";
    ngx_str_t jwk, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    jwk = test_jwk_oct(secret, sizeof(secret) - 1, "h1", "HS384", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(
        "{\"alg\":\"HS384\",\"kid\":\"h1\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_hmac_sign(secret, sizeof(secret) - 1, "SHA384",
                                 signing.data, signing.len, &sig, &sig_len,
                                 pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"HS384\",\"kid\":\"h1\"}",
                         "{\"sub\":\"alice\"}", sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_OK);
    return 0;
}
#endif

#if (NXE_JWX_HAVE_HMAC)
TEST(jws_hs512_roundtrip){
    static const u_char secret[] = "0123456789abcdef0123456789abcdef";
    ngx_str_t jwk, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    jwk = test_jwk_oct(secret, sizeof(secret) - 1, "h1", "HS512", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(
        "{\"alg\":\"HS512\",\"kid\":\"h1\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_hmac_sign(secret, sizeof(secret) - 1, "SHA512",
                                 signing.data, signing.len, &sig, &sig_len,
                                 pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"HS512\",\"kid\":\"h1\"}",
                         "{\"sub\":\"alice\"}", sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_OK);
    return 0;
}
#endif


TEST(jws_alg_none_rejected){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    static const u_char fake[] = "AAAA";

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    jwt = test_jwt_build("{\"alg\":\"none\",\"kid\":\"k1\"}",
                         "{\"sub\":\"alice\"}",
                         fake, sizeof(fake) - 1, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_alg_unknown_rejected){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    static const u_char fake[] = "AAAA";

    pkey = test_gen_rsa(2048);
    jwk = test_jwk_rsa(pkey, "k1", NULL, pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    jwt = test_jwt_build("{\"alg\":\"WAT123\",\"kid\":\"k1\"}",
                         "{\"sub\":\"alice\"}",
                         fake, sizeof(fake) - 1, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_empty_signature_rejected){
    /* Pairs with decode_empty_signature_accepted: a token whose
     * signature segment is empty (alg=none with empty third segment)
     * decodes successfully but jws_verify must reject it before any
     * key is consulted. */
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, token;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;

    pkey = test_gen_rsa(2048);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    /* alg=RS256 + empty signature (note trailing dot, no third segment). */
    token.data = (u_char *) "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0."
                 "eyJzdWIiOiJhbGljZSJ9.";
    token.len = ngx_strlen(token.data);

    t = nxe_jwx_decode(&token, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jws_no_alg_rejected){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    static const u_char fake[] = "AAAA";

    pkey = test_gen_rsa(2048);
    jwk = test_jwk_rsa(pkey, "k1", NULL, pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    jwt = test_jwt_build("{\"kid\":\"k1\"}",
                         "{\"sub\":\"alice\"}",
                         fake, sizeof(fake) - 1, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_signature_tampered){
    EVP_PKEY *pkey;
    ngx_str_t signing, jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(
        "{\"alg\":\"RS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 0,
                            signing.data, signing.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig[0] ^= 0xff;     /* flip a byte to invalidate the signature */

    jwt = test_jwt_build("{\"alg\":\"RS256\",\"kid\":\"k1\"}",
                         "{\"sub\":\"alice\"}",
                         sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ERR_clear_error();
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);
    ASSERT(ERR_peek_error() == 0);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_kid_no_match_falls_back){
    /*
     * kid-strict policy: when no key in the JWKS carries the token's
     * kid at all, the verifier falls back to trying every compatible
     * key.  Two keys here -- kid="other" and kid-less -- neither one
     * matches the token's kid="ghost", so pass 2 runs and the
     * kid-less key validates the signature.
     */
    EVP_PKEY *pkey;
    ngx_str_t parts[2], doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    parts[0] = test_jwk_rsa(pkey, "other", "RS256", pool);
    parts[1] = test_jwk_rsa(pkey, NULL,    "RS256", pool);
    doc = test_jwks_build(parts, 2, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(
        "{\"alg\":\"RS256\",\"kid\":\"ghost\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 0,
                            signing.data, signing.len,
                            &sig, &sig_len, pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"RS256\",\"kid\":\"ghost\"}",
                         "{\"sub\":\"alice\"}", sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_OK);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jwks_has_kid_basic){
    /* Helper that lets callers tell "kid present but signature failed"
     * apart from "kid not in keyset" when nxe_jwx_jws_verify returns
     * NGX_DECLINED.  Required by nginx-auth-jwt's audit-log message
     * that names the kid only when it was actually attempted. */
    EVP_PKEY *p1, *p2;
    ngx_str_t parts[2], doc;
    nxe_jwx_jwks_t *jwks;
    ngx_str_t k_yes = ngx_string("present");
    ngx_str_t k_no = ngx_string("absent");
    ngx_str_t k_empty = ngx_null_string;

    p1 = test_gen_rsa(2048); ASSERT(p1 != NULL);
    p2 = test_gen_rsa(2048); ASSERT(p2 != NULL);
    parts[0] = test_jwk_rsa(p1, "present", "RS256", pool);
    parts[1] = test_jwk_rsa(p2, NULL,      "RS256", pool);
    doc = test_jwks_build(parts, 2, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(jwks, &k_yes), 1);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(jwks, &k_no),  0);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(jwks, &k_empty), 0);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(NULL,  &k_yes),  0);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(jwks, NULL), 0);

    EVP_PKEY_free(p1);
    EVP_PKEY_free(p2);
    return 0;
}


TEST(jws_kid_mismatch_with_other_kid_only_rejected){
    /*
     * Tighter kid-strict: when the token names a kid and the JWKS
     * contains other kid-labelled keys but NO kid-less key, the
     * verifier must refuse rather than fall through to the
     * other-kid keys.  This blocks key-confusion attacks where a
     * caller asserts kid="prod" but the JWKS just happens to
     * contain another kid that successfully validates the
     * signature.
     */
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "wrong-kid", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(
        "{\"alg\":\"RS256\",\"kid\":\"requested-kid\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 0,
                            signing.data, signing.len,
                            &sig, &sig_len, pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"RS256\",\"kid\":\"requested-kid\"}",
                         "{\"sub\":\"alice\"}", sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jws_alg_pinned_in_jwk){
    /*
     * JWK declares alg=RS384 but the token claims alg=RS256.  Both
     * are RSA and the underlying RSA key can sign either size; the
     * JWK's pinned alg must still cause the verifier to skip it.
     */
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS384", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(
        "{\"alg\":\"RS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 0,
                            signing.data, signing.len,
                            &sig, &sig_len, pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"RS256\",\"kid\":\"k1\"}",
                         "{\"sub\":\"alice\"}", sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_use_enc_skipped){
    /*
     * JWK with use="enc" must not be picked up for signature
     * verification.  Here the document has only one key (an RSA
     * encryption key), so the parse must reject the document
     * outright (zero usable signing keys).  The trick used to
     * inject the "use" field is to take the JWK literal produced
     * by test_jwk_rsa() and splice "use":"enc" in after the kty
     * field; doing it this way avoids re-implementing n/e
     * extraction in test code.
     */
    EVP_PKEY *pkey;
    ngx_str_t jwk, jwk_enc, doc;
    static const char marker[] = "{\"kty\":\"RSA\"";
    static const char inject[] = "{\"kty\":\"RSA\",\"use\":\"enc\"";
    u_char *p;

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    ASSERT(jwk.len > 0);
    /* test_jwk_rsa always emits the kty field first, so the marker
     * sits at offset 0. */
    ASSERT(jwk.len >= sizeof(marker) - 1);
    ASSERT(ngx_strncmp(jwk.data, marker, sizeof(marker) - 1) == 0);

    jwk_enc.len = jwk.len + (sizeof(inject) - sizeof(marker));
    jwk_enc.data = ngx_pnalloc(pool, jwk_enc.len);
    ASSERT(jwk_enc.data != NULL);
    p = jwk_enc.data;
    ngx_memcpy(p, inject, sizeof(inject) - 1);
    p += sizeof(inject) - 1;
    ngx_memcpy(p, jwk.data + sizeof(marker) - 1,
               jwk.len - (sizeof(marker) - 1));

    doc = test_jwks_build(&jwk_enc, 1, pool);
    ASSERT(doc.len > 0);

    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);

    EVP_PKEY_free(pkey);
    return 0;
}


#define enc_doc(j, n) test_jwks_build((j), (n), pool)

TEST(jwks_enc_rsa_private_crt_ok){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *ks;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, "k1", "enc", 1, pool);
    ASSERT(jwk.len > 0);
    doc = enc_doc(&jwk, 1);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
    nxe_jwx_jwks_free(ks);
    /* verify keyset rejects an enc-only document */
    ASSERT(nxe_jwx_jwks_parse(&doc, pool) == NULL);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_enc_rsa_private_bad_crt_rejected){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, bad, doc, pair[2];

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, NULL, NULL, 0, pool);
    ASSERT(jwk.len > 1);
    /* n, e and d are valid; only the CRT member is present but undecodable */
    bad.data = ngx_pnalloc(pool, jwk.len + 16);
    ASSERT(bad.data != NULL);
    bad.len = (size_t) sprintf((char *) bad.data, "%.*s,\"dp\":\"!\"}",
                               (int) (jwk.len - 1), jwk.data);
    /* a valid sibling makes skipping only the bad key observable */
    pair[0] = bad;
    pair[1] = jwk;
    doc = enc_doc(pair, 2);
    ASSERT(doc.len > 0);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);
    EVP_PKEY_free(pkey);
    return 0;
}


/* an empty or non-string CRT member is skipped like an omitted one */
TEST(jwks_enc_rsa_private_invalid_crt_member_skipped){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    EVP_PKEY *sib = test_gen_rsa(2048);
    ngx_str_t jwk, jwk2, bad, docs[2], doc;
    static const char *tails[] = { ",\"dp\":\"\"}", ",\"dp\":42}" };
    size_t i;
    nxe_jwx_jwks_t *ks;

    ASSERT(pkey != NULL && sib != NULL);
    jwk = test_jwk_rsa_private(pkey, "bad", NULL, 0, pool);
    jwk2 = test_jwk_rsa_private(sib, "ok", NULL, 0, pool);
    ASSERT(jwk.len > 1 && jwk2.len > 0);

    for (i = 0; i < sizeof(tails) / sizeof(tails[0]); i++) {
        bad.data = ngx_pnalloc(pool, jwk.len + 16);
        ASSERT(bad.data != NULL);
        bad.len = (size_t) sprintf((char *) bad.data, "%.*s%s",
                                   (int) (jwk.len - 1), jwk.data, tails[i]);
        docs[0] = bad;
        docs[1] = jwk2;
        doc = test_jwks_build(docs, 2, pool);
        ASSERT(doc.len > 0);
        ks = nxe_jwx_jwks_parse_enc(&doc, pool);
        ASSERT(ks != NULL);
        ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
        {
            ngx_str_t ok_kid = ngx_string("ok");
            ngx_str_t bad_kid = ngx_string("bad");

            ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(ks, &ok_kid), 1);
            ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(ks, &bad_kid), 0);
        }
        nxe_jwx_jwks_free(ks);
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_free(sib);
    return 0;
}


/* a decryption JWK with an invalid alg must not become an unpinned key */
TEST(jwks_enc_invalid_alg_skipped){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    EVP_PKEY *sib = test_gen_rsa(2048);
    ngx_str_t jwk, jwk2, bad, docs[2], doc;
    static const char *tails[] = { ",\"alg\":\"\"}", ",\"alg\":42}" };
    size_t i;
    nxe_jwx_jwks_t *ks;

    ASSERT(pkey != NULL && sib != NULL);
    jwk = test_jwk_rsa_private(pkey, "bad", NULL, 0, pool);
    jwk2 = test_jwk_rsa_private(sib, "ok", NULL, 0, pool);
    ASSERT(jwk.len > 1 && jwk2.len > 0);

    for (i = 0; i < sizeof(tails) / sizeof(tails[0]); i++) {
        bad.data = ngx_pnalloc(pool, jwk.len + 16);
        ASSERT(bad.data != NULL);
        bad.len = (size_t) sprintf((char *) bad.data, "%.*s%s",
                                   (int) (jwk.len - 1), jwk.data, tails[i]);
        docs[0] = bad;
        docs[1] = jwk2;
        doc = test_jwks_build(docs, 2, pool);
        ASSERT(doc.len > 0);
        ks = nxe_jwx_jwks_parse_enc(&doc, pool);
        ASSERT(ks != NULL);
        ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
        {
            ngx_str_t ok_kid = ngx_string("ok");
            ngx_str_t bad_kid = ngx_string("bad");

            ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(ks, &ok_kid), 1);
            ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(ks, &bad_kid), 0);
        }
        nxe_jwx_jwks_free(ks);
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_free(sib);
    return 0;
}


TEST(jwks_enc_rsa_private_no_crt_ok){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *ks;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, NULL, NULL, 0, pool);
    doc = enc_doc(&jwk, 1);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
    {
        static const u_char pt[] = "{\"a\":1}";
        ngx_str_t tok, out;

        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                             sizeof(pt) - 1, pool);
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
        ASSERT_EQ_INT((int) out.len, (int) sizeof(pt) - 1);
        ASSERT(memcmp(out.data, pt, out.len) == 0);
    }
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


static char *
test_dup_z(const ngx_str_t *s, ngx_pool_t *p)
{
    char *z = ngx_pnalloc(p, s->len + 1);

    if (z != NULL) {
        memcpy(z, s->data, s->len);
        z[s->len] = '\0';
    }
    return z;
}


/* a JWK field must be plain unpadded base64url, even after a decodable prefix */
TEST(jwks_enc_rsa_private_padded_field_rejected){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, bad, doc, pair[2];
    char *z, *d;
    static const char *tails[] = { "=", "==", "=AA", "=!", "." };
    size_t i;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, NULL, NULL, 0, pool);
    ASSERT(jwk.len > 0);
    z = test_dup_z(&jwk, pool);
    ASSERT(z != NULL);
    d = strstr(z, "\"d\":\"");
    ASSERT(d != NULL);
    d = strchr(d + 5, '"');
    ASSERT(d != NULL);

    doc = enc_doc(&jwk, 1);
    ASSERT(doc.len > 0);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) != NULL);

    for (i = 0; i < sizeof(tails) / sizeof(tails[0]); i++) {
        bad.data = ngx_pnalloc(pool, jwk.len + 8);
        ASSERT(bad.data != NULL);
        bad.len = (size_t) sprintf((char *) bad.data, "%.*s%s%s",
                                   (int) (d - z), z, tails[i], d);
        /* a valid sibling makes skipping only the bad key observable */
        pair[0] = bad;
        pair[1] = jwk;
        doc = enc_doc(pair, 2);
        ASSERT(doc.len > 0);
        ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);
    }

    EVP_PKEY_free(pkey);
    return 0;
}


/*
 * d stays odd and below n but differs from the real exponent in its low
 * bits, so the check has to reach the exponent-consistency probes.
 * The key has no CRT values: they would no longer fit the replaced d.
 */
TEST(jwks_enc_rsa_private_mismatched_d_rejected){
    EVP_PKEY *a = test_gen_rsa(2048);
    ngx_str_t ja, bad, doc;
    char *za, *da, *end;

    ASSERT(a != NULL);

    ja = test_jwk_rsa_private(a, NULL, NULL, 0, pool);
    ASSERT(ja.len > 0);
    za = test_dup_z(&ja, pool);
    ASSERT(za != NULL);
    da = strstr(za, "\"d\":\"");
    ASSERT(da != NULL);
    end = strchr(da + 5, '"');
    ASSERT(end != NULL && end - (da + 5) > 8);

    /*
     * The second last character holds the high bits of the last byte and
     * the low bits of the one before it, so the parity of d is unchanged.
     */
    end[-2] = end[-2] == 'A' ? 'B' : 'A';

    /* the modified d must be a wrong exponent that only the probes reject */
    {
        ngx_str_t src, dec;

        src.data = (u_char *) da + 5;
        src.len = (size_t) (end - (da + 5));
        dec.data = ngx_pnalloc(pool, ngx_base64_decoded_length(src.len));
        ASSERT(dec.data != NULL);
        ASSERT(ngx_decode_base64url(&dec, &src) == NGX_OK);
        ASSERT(test_rsa_d_is_in_range_but_wrong(a, dec.data, dec.len));
    }

    bad.data = (u_char *) za;
    bad.len = ja.len;
    doc = enc_doc(&bad, 1);
    ASSERT(doc.len > 0);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);

    EVP_PKEY_free(a);
    return 0;
}


static ngx_str_t
test_bn_b64url(const BIGNUM *bn, ngx_pool_t *p)
{
    u_char buf[512];
    int len = BN_bn2bin(bn, buf);

    return test_b64url(buf, (size_t) len, p);
}


/*
 * d = e^-1 mod lambda + lambda/2 with p, q == 7 (mod 8): (2^e)^d == 2 holds
 * (2 is a residue mod both primes) but (-1)^(e*d) != -1, so a check that
 * only probes the base 2 would accept this key.
 */
TEST(jwks_enc_rsa_private_d_passing_base2_rejected){
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *q = BN_new(), *n = BN_new(), *e = BN_new();
    BIGNUM *p1 = BN_new(), *q1 = BN_new(), *g = BN_new(), *l = BN_new();
    BIGNUM *d = BN_new(), *h = BN_new(), *two = BN_new(), *t = BN_new();
    ngx_str_t nb, eb, db, doc;
    u_char *jwk;
    size_t len;
    int i;

    ASSERT(ctx && p && q && n && e && p1 && q1 && g && l && d && h && two && t);

    for (i = 0; i < 2; i++) {
        BIGNUM *x = i == 0 ? p : q;

        do {
            ASSERT(BN_generate_prime_ex(x, 1024, 0, NULL, NULL, NULL));
        } while (BN_mod_word(x, 8) != 7 || BN_mod_word(x, 65537) == 1);
    }
    ASSERT(BN_mul(n, p, q, ctx));
    ASSERT(BN_set_word(e, 65537));
    ASSERT(BN_sub(p1, p, BN_value_one()) && BN_sub(q1, q, BN_value_one()));
    ASSERT(BN_gcd(g, p1, q1, ctx));
    ASSERT(BN_mul(l, p1, q1, ctx) && BN_div(l, NULL, l, g, ctx));
    ASSERT(BN_mod_inverse(d, e, l, ctx) != NULL);
    ASSERT(BN_rshift1(h, l));
    ASSERT(BN_add(d, d, h));
    ASSERT(BN_cmp(d, n) < 0);

    /* the probe passes for 2 and fails for -1, so the key is a valid trap */
    ASSERT(BN_set_word(two, 2));
    ASSERT(BN_mod_exp(t, two, e, n, ctx) && BN_mod_exp(t, t, d, n, ctx));
    ASSERT(BN_cmp(t, two) == 0);
    ASSERT(BN_sub(h, n, BN_value_one()));
    ASSERT(BN_mod_exp(t, h, e, n, ctx) && BN_mod_exp(t, t, d, n, ctx));
    ASSERT(BN_cmp(t, h) != 0);

    nb = test_bn_b64url(n, pool);
    eb = test_bn_b64url(e, pool);
    db = test_bn_b64url(d, pool);
    ASSERT(nb.len > 0 && eb.len > 0 && db.len > 0);
    len = nb.len + eb.len + db.len + 64;
    jwk = ngx_pnalloc(pool, len);
    ASSERT(jwk != NULL);
    len = (size_t) snprintf((char *) jwk, len,
                            "{\"kty\":\"RSA\",\"n\":\"%.*s\",\"e\":\"%.*s\","
                            "\"d\":\"%.*s\"}",
                            (int) nb.len, nb.data, (int) eb.len, eb.data,
                            (int) db.len, db.data);
    {
        ngx_str_t j;

        j.data = jwk;
        j.len = len;
        doc = enc_doc(&j, 1);
    }
    ASSERT(doc.len > 0);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);

    BN_free(p); BN_free(q); BN_free(n); BN_free(e); BN_free(p1);
    BN_free(q1); BN_free(g); BN_free(l); BN_free(d); BN_free(h);
    BN_free(two); BN_free(t);
    BN_CTX_free(ctx);
    return 0;
}


/* RSA JWK from raw numbers; qi_add_p emits qi + p, which is out of range */
static ngx_str_t
test_jwk_rsa_raw(const BIGNUM *n, const BIGNUM *e, const BIGNUM *d,
    const BIGNUM *p, const BIGNUM *q, int qi_add_p, ngx_pool_t *pl)
{
    ngx_str_t nb, eb, db, pb, qb, dpb, dqb, qib, r = { 0, NULL };
    size_t len;
    u_char *buf;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *dp = BN_new(), *dq = BN_new(), *qi = BN_new(), *t = BN_new();

    if (ctx == NULL || dp == NULL || dq == NULL || qi == NULL || t == NULL) {
        goto done;
    }

    /*
     * CRT values consistent with p, q and d wherever they are defined, so
     * that only the factor check can reject the key.  1 is a placeholder
     * only for degenerate factors (p - 1 == 0, q - 1 == 0, p <= 1); any
     * other arithmetic failure yields an empty fixture so that a substitute
     * value cannot make the CRT check reject the key instead.
     */
    if (!BN_sub(t, p, BN_value_one())) {
        goto done;
    }
    if (BN_is_zero(t)) {
        BN_one(dp);
    } else if (!BN_nnmod(dp, d, t, ctx)) {
        goto done;
    }
    if (!BN_sub(t, q, BN_value_one())) {
        goto done;
    }
    if (BN_is_zero(t)) {
        BN_one(dq);
    } else if (!BN_nnmod(dq, d, t, ctx)) {
        goto done;
    }
    if (BN_cmp(p, BN_value_one()) <= 0) {
        BN_one(qi);
    } else if (BN_mod_inverse(qi, q, p, ctx) == NULL) {
        ERR_clear_error();
        goto done;
    }
    if (qi_add_p && !BN_add(qi, qi, p)) {
        goto done;
    }

    nb = test_bn_b64url(n, pl);
    eb = test_bn_b64url(e, pl);
    db = test_bn_b64url(d, pl);
    pb = test_bn_b64url(p, pl);
    qb = test_bn_b64url(q, pl);
    dpb = test_bn_b64url(dp, pl);
    dqb = test_bn_b64url(dq, pl);
    qib = test_bn_b64url(qi, pl);
    if (nb.len == 0 || eb.len == 0 || db.len == 0 || pb.len == 0
        || qb.len == 0 || dpb.len == 0 || dqb.len == 0 || qib.len == 0)
    {
        goto done;
    }
    len = nb.len + eb.len + db.len + pb.len + qb.len + dpb.len + dqb.len
          + qib.len + 128;
    buf = ngx_pnalloc(pl, len);
    if (buf == NULL) {
        goto done;
    }
    r.data = buf;
    r.len = (size_t) snprintf((char *) buf, len,
                              "{\"kty\":\"RSA\",\"n\":\"%.*s\",\"e\":\"%.*s\","
                              "\"d\":\"%.*s\",\"p\":\"%.*s\",\"q\":\"%.*s\","
                              "\"dp\":\"%.*s\",\"dq\":\"%.*s\","
                              "\"qi\":\"%.*s\"}",
                              (int) nb.len, nb.data, (int) eb.len, eb.data,
                              (int) db.len, db.data, (int) pb.len, pb.data,
                              (int) qb.len, qb.data, (int) dpb.len, dpb.data,
                              (int) dqb.len, dqb.data, (int) qib.len,
                              qib.data);

done:
    BN_free(dp);
    BN_free(dq);
    BN_free(qi);
    BN_free(t);
    BN_CTX_free(ctx);
    return r;
}


/*
 * d' = d + 1 is in range and dp, dq follow from it, so only the
 * e*d' == 1 (mod lcm(p-1, q-1)) relation can reject the key.
 */
TEST(jwks_enc_rsa_private_wrong_d_with_crt_rejected){
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *q = BN_new(), *n = BN_new(), *e = BN_new();
    BIGNUM *p1 = BN_new(), *q1 = BN_new(), *g = BN_new(), *l = BN_new();
    BIGNUM *d = BN_new();
    ngx_str_t jwk, doc;
    int i;

    ASSERT(ctx && p && q && n && e && p1 && q1 && g && l && d);

    for (i = 0; i < 2; i++) {
        BIGNUM *x = i == 0 ? p : q;

        do {
            ASSERT(BN_generate_prime_ex(x, 1024, 0, NULL, NULL, NULL));
        } while (BN_mod_word(x, 65537) == 1);
    }
    ASSERT(BN_mul(n, p, q, ctx));
    ASSERT(BN_set_word(e, 65537));
    ASSERT(BN_sub(p1, p, BN_value_one()) && BN_sub(q1, q, BN_value_one()));
    ASSERT(BN_gcd(g, p1, q1, ctx));
    ASSERT(BN_mul(l, p1, q1, ctx) && BN_div(l, NULL, l, g, ctx));
    ASSERT(BN_mod_inverse(d, e, l, ctx) != NULL);

    /* the unmodified d is accepted, so the fixture is otherwise valid */
    jwk = test_jwk_rsa_raw(n, e, d, p, q, 0, pool);
    ASSERT(jwk.len > 0);
    doc = enc_doc(&jwk, 1);
    ASSERT(doc.len > 0);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) != NULL);

    ASSERT(BN_add(d, d, BN_value_one()));
    jwk = test_jwk_rsa_raw(n, e, d, p, q, 0, pool);
    ASSERT(jwk.len > 0);
    doc = enc_doc(&jwk, 1);
    ASSERT(doc.len > 0);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);

    BN_free(p); BN_free(q); BN_free(n); BN_free(e); BN_free(p1);
    BN_free(q1); BN_free(g); BN_free(l); BN_free(d);
    BN_CTX_free(ctx);
    return 0;
}


/* a malformed CRT key must be skipped without dropping its valid sibling */
static int
test_enc_bad_crt_keeps_sibling(ngx_pool_t *pool, const BIGNUM *n,
    const BIGNUM *e, const BIGNUM *d, const BIGNUM *p, const BIGNUM *q)
{
    EVP_PKEY *good = test_gen_rsa(2048);
    ngx_str_t jwks[2], doc;
    ngx_str_t ok_kid = ngx_string("ok");
    nxe_jwx_jwks_t *ks;

    ASSERT(good != NULL);
    jwks[0] = test_jwk_rsa_raw(n, e, d, p, q, 0, pool);
    jwks[1] = test_jwk_rsa_private(good, "ok", NULL, 1, pool);
    ASSERT(jwks[0].len > 0 && jwks[1].len > 0);
    doc = enc_doc(jwks, 2);
    ASSERT(doc.len > 0);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
    ASSERT_EQ_INT(nxe_jwx_jwks_has_kid(ks, &ok_kid), 1);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(good);
    return 0;
}


/* p == 1 and q == n pass p*q == n but are not factors */
TEST(jwks_enc_rsa_degenerate_factor_keeps_valid_key){
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *q = BN_new(), *n = BN_new(), *e = BN_new();
    BIGNUM *d = BN_new(), *one = BN_new();
    int rc;

    ASSERT(ctx && p && q && n && e && d && one);
    ASSERT(BN_generate_prime_ex(p, 1024, 0, NULL, NULL, NULL));
    ASSERT(BN_generate_prime_ex(q, 1024, 0, NULL, NULL, NULL));
    ASSERT(BN_mul(n, p, q, ctx));
    ASSERT(BN_set_word(e, 65537) && BN_set_word(d, 3) && BN_set_word(one, 1));
    rc = test_enc_bad_crt_keeps_sibling(pool, n, e, d, one, n);
    BN_free(p); BN_free(q); BN_free(n); BN_free(e); BN_free(d);
    BN_free(one);
    BN_CTX_free(ctx);
    return rc;
}


/* composite p: e*d == 1 mod lcm(p-1, q-1) holds but p is not prime */
TEST(jwks_enc_rsa_composite_factor_keeps_valid_key){
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p1f = BN_new(), *p2f = BN_new(), *p = BN_new(), *q = BN_new();
    BIGNUM *n = BN_new(), *e = BN_new(), *d = BN_new(), *a = BN_new();
    BIGNUM *b = BN_new(), *g = BN_new(), *l = BN_new();
    int rc;

    ASSERT(ctx && p1f && p2f && p && q && n && e && d && a && b && g && l);
    ASSERT(BN_set_word(e, 65537));
    do {
        ASSERT(BN_generate_prime_ex(p1f, 520, 0, NULL, NULL, NULL));
        ASSERT(BN_generate_prime_ex(p2f, 520, 0, NULL, NULL, NULL));
        ASSERT(BN_generate_prime_ex(q, 1024, 0, NULL, NULL, NULL));
        ASSERT(BN_mul(p, p1f, p2f, ctx));
        ASSERT(BN_sub(a, p, BN_value_one()));
        ASSERT(BN_sub(b, q, BN_value_one()));
        ASSERT(BN_gcd(g, a, b, ctx));
        ASSERT(BN_mul(l, a, b, ctx) && BN_div(l, NULL, l, g, ctx));
    } while (BN_mod_inverse(d, e, l, ctx) == NULL);
    ERR_clear_error();
    ASSERT(BN_mul(n, p, q, ctx));
    ASSERT(BN_num_bits(n) >= 2048);

    rc = test_enc_bad_crt_keeps_sibling(pool, n, e, d, p, q);

    BN_free(p1f); BN_free(p2f); BN_free(p); BN_free(q); BN_free(n);
    BN_free(e); BN_free(d); BN_free(a); BN_free(b); BN_free(g); BN_free(l);
    BN_CTX_free(ctx);
    return rc;
}


/* qi + p satisfies qi * q == 1 mod p but violates 0 < qi < p */
TEST(jwks_enc_rsa_crt_coefficient_out_of_range_rejected){
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *q = BN_new(), *n = BN_new(), *e = BN_new();
    BIGNUM *d = BN_new(), *a = BN_new(), *b = BN_new(), *g = BN_new();
    BIGNUM *l = BN_new();
    ngx_str_t jwk[1], doc;
    nxe_jwx_jwks_t *ks;
    int i;

    ASSERT(ctx && p && q && n && e && d && a && b && g && l);
    ASSERT(BN_set_word(e, 65537));
    do {
        ASSERT(BN_generate_prime_ex(p, 1024, 0, NULL, NULL, NULL));
        ASSERT(BN_generate_prime_ex(q, 1024, 0, NULL, NULL, NULL));
        ASSERT(BN_sub(a, p, BN_value_one()) && BN_sub(b, q, BN_value_one()));
        ASSERT(BN_gcd(g, a, b, ctx));
        ASSERT(BN_mul(l, a, b, ctx) && BN_div(l, NULL, l, g, ctx));
    } while (BN_mod_inverse(d, e, l, ctx) == NULL);
    ERR_clear_error();
    ASSERT(BN_mul(n, p, q, ctx));

    /* the canonical qi loads, so only the range check differs */
    for (i = 0; i < 2; i++) {
        jwk[0] = test_jwk_rsa_raw(n, e, d, p, q, i, pool);
        ASSERT(jwk[0].len > 0);
        doc = enc_doc(jwk, 1);
        ASSERT(doc.len > 0);
        ks = nxe_jwx_jwks_parse_enc(&doc, pool);
        if (i == 0) {
            ASSERT(ks != NULL);
            ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
            nxe_jwx_jwks_free(ks);
        } else {
            /* a keyset without any usable key is refused */
            ASSERT(ks == NULL);
        }
    }

    BN_free(p); BN_free(q); BN_free(n); BN_free(e); BN_free(d);
    BN_free(a); BN_free(b); BN_free(g); BN_free(l);
    BN_CTX_free(ctx);
    return 0;
}


/* an exponent outside the odd [3, n-1] range is rejected before d is probed */
TEST(jwks_enc_rsa_invalid_public_exponent_rejected){
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *p = BN_new(), *q = BN_new(), *n = BN_new();
    BIGNUM *e = BN_new(), *d = BN_new();
    ngx_str_t nb, eb, db, jwk, doc;
    static const unsigned long bad_e[] = { 0, 1, 2, 4, 65536 };
    static const u_char zero_byte[1] = { 0 };
    size_t i, len;
    u_char *buf;

    ASSERT(ctx && p && q && n && e && d);
    ASSERT(BN_generate_prime_ex(p, 1024, 0, NULL, NULL, NULL));
    ASSERT(BN_generate_prime_ex(q, 1024, 0, NULL, NULL, NULL));
    ASSERT(BN_mul(n, p, q, ctx));
    /*
     * d == 1 keeps e*d == e, so for e == 1 the base probes pass and only the
     * public exponent guard can reject the key.
     */
    ASSERT(BN_set_word(d, 1));
    nb = test_bn_b64url(n, pool);

    for (i = 0; i < sizeof(bad_e) / sizeof(bad_e[0]); i++) {
        ASSERT(BN_set_word(e, bad_e[i]));
        /*
         * BN_bn2bin() writes no bytes for zero, which would produce an empty
         * "e" rejected as missing; encode one zero byte to reach the guard.
         */
        if (bad_e[i] == 0) {
            eb = test_b64url(zero_byte, sizeof(zero_byte), pool);
        } else {
            eb = test_bn_b64url(e, pool);
        }
        db = test_bn_b64url(d, pool);
        ASSERT(nb.len > 0 && eb.len > 0 && db.len > 0);
        len = nb.len + eb.len + db.len + 64;
        buf = ngx_pnalloc(pool, len);
        ASSERT(buf != NULL);
        jwk.data = buf;
        jwk.len = (size_t) snprintf((char *) buf, len,
                                    "{\"kty\":\"RSA\",\"n\":\"%.*s\","
                                    "\"e\":\"%.*s\",\"d\":\"%.*s\"}",
                                    (int) nb.len, nb.data, (int) eb.len,
                                    eb.data, (int) db.len, db.data);
        doc = enc_doc(&jwk, 1);
        ASSERT(doc.len > 0);
        ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);
    }

    BN_free(p); BN_free(q); BN_free(n); BN_free(e); BN_free(d);
    BN_CTX_free(ctx);
    return 0;
}


/* dp, dq and qi must each agree with p, q and d */
TEST(jwks_enc_rsa_inconsistent_crt_rejected){
    static const char *const names[] = { "\"dp\":\"", "\"dq\":\"",
                                         "\"qi\":\"" };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, bad, doc;
    char *z, *v;
    size_t i;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, NULL, NULL, 1, pool);
    ASSERT(jwk.len > 0);
    z = test_dup_z(&jwk, pool);
    ASSERT(z != NULL);

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        v = strstr(z, names[i]);
        ASSERT(v != NULL);
        v += strlen(names[i]);

        /* replace the value with the placeholder 1: well-formed, wrong */
        bad.data = ngx_pnalloc(pool, jwk.len + 8);
        ASSERT(bad.data != NULL);
        bad.len = (size_t) sprintf((char *) bad.data, "%.*sAQ%s",
                                   (int) (v - z), z, strchr(v, '"'));
        doc = enc_doc(&bad, 1);
        ASSERT(doc.len > 0);
        ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);
    }

    /* the unmodified key still loads */
    doc = enc_doc(&jwk, 1);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) != NULL);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_enc_public_only_rejected){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, doc;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RSA-OAEP", pool);
    doc = enc_doc(&jwk, 1);
    ASSERT(jwk.len > 0);
    ASSERT(doc.len > 0);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_enc_use_sig_skipped){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, doc;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, "k1", "sig", 1, pool);
    doc = enc_doc(&jwk, 1);
    ASSERT(jwk.len > 0);
    ASSERT(doc.len > 0);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_enc_ec_skipped_rsa_kept){
    EVP_PKEY *rsa = test_gen_rsa(2048);
    EVP_PKEY *ec = test_gen_ec(NID_X9_62_prime256v1);
    ngx_str_t jwks[2];
    ngx_str_t doc;
    nxe_jwx_jwks_t *ks;

    ASSERT(rsa != NULL && ec != NULL);
    jwks[0] = test_jwk_ec(ec, "P-256", 32, "e1", NULL, pool);
    jwks[1] = test_jwk_rsa_private(rsa, "r1", NULL, 1, pool);
    doc = enc_doc(jwks, 2);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
    {
        ngx_str_t kid = ngx_string("r1");

        ASSERT(nxe_jwx_jwks_has_kid(ks, &kid));
    }
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ec);
    return 0;
}


#if (NXE_JWX_HAVE_HMAC)
TEST(jwks_enc_oct_kept){
    static const u_char secret[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                                       13, 14, 15, 16 };
    ngx_str_t jwk = test_jwk_oct(secret, 16, "s1", "A128KW", pool);
    ngx_str_t doc = enc_doc(&jwk, 1);
    nxe_jwx_jwks_t *ks = nxe_jwx_jwks_parse_enc(&doc, pool);

    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
    nxe_jwx_jwks_free(ks);
    return 0;
}
#endif


/* === JWE === */

static const char *jwe_encs_t[] = { "A128GCM", "A192GCM", "A256GCM",
                                    "A128CBC-HS256", "A192CBC-HS384",
                                    "A256CBC-HS512" };

#if !(NXE_JWX_HAVE_HMAC)
TEST(jwe_oct_algs_rejected_without_hmac){
    static const u_char pt[] = "x";
    static const u_char secret[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                                       13, 14, 15, 16 };
    static const char *algs[] = { "dir", "A128KW", "A128GCMKW" };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwks[2], doc, tok, out;
    nxe_jwx_jwks_t *ks;
    ngx_uint_t a;

    ASSERT(pkey != NULL);
    jwks[0] = test_jwk_rsa_private(pkey, "r1", "enc", 1, pool);
    jwks[1] = test_jwk_oct(secret, sizeof(secret), "s1", NULL, pool);
    doc = test_jwks_build(jwks, 2, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);

    /*
     * The key count is the observable check that oct is excluded.  The
     * tokens below pin kid r1 (RSA), so a decline cannot be attributed to
     * alg lookup; they only confirm that these algs never yield plaintext.
     */
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);

    for (a = 0; a < 3; a++) {
        tok = test_jwe_build(algs[a], "A128GCM", "r1", secret, 16,
                             NULL, pt, sizeof(pt) - 1, pool);
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      NGX_DECLINED);
    }
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}
#endif


#if (NXE_JWX_HAVE_HMAC)

static const size_t jwe_cek_t[] = { 16, 24, 32, 32, 48, 64 };

static nxe_jwx_jwks_t *
jwe_oct_keyset(ngx_pool_t *pool, const u_char *k, size_t len,
    const char *kid, const char *alg)
{
    ngx_str_t jwk = test_jwk_oct(k, len, kid, alg, pool);
    ngx_str_t doc = test_jwks_build(&jwk, 1, pool);

    return nxe_jwx_jwks_parse_enc(&doc, pool);
}


static const u_char jwe_secret[64] = {
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
    33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
    49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64
};


/* one 128-bit key per oct key management mode */
static nxe_jwx_jwks_t *
jwe_oct_keyset_all(ngx_pool_t *pool)
{
    static const char *algs[] = { "dir", "A128KW", "A128GCMKW" };
    ngx_str_t jwks[3], doc;
    ngx_uint_t i;

    for (i = 0; i < 3; i++) {
        jwks[i] = test_jwk_oct(jwe_secret, 16, NULL, algs[i], pool);
    }
    doc = test_jwks_build(jwks, 3, pool);

    return nxe_jwx_jwks_parse_enc(&doc, pool);
}


TEST(jwks_enc_oct_without_alg_skipped){
    ngx_str_t jwks[2], doc;
    nxe_jwx_jwks_t *ks;

    jwks[0] = test_jwk_oct(jwe_secret, 16, "no-alg", NULL, pool);
    doc = test_jwks_build(jwks, 1, pool);
    ASSERT(nxe_jwx_jwks_parse_enc(&doc, pool) == NULL);

    jwks[1] = test_jwk_oct(jwe_secret, 16, "pinned", "dir", pool);
    doc = test_jwks_build(jwks, 2, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
    nxe_jwx_jwks_free(ks);
    return 0;
}


TEST(jwe_rejects_verification_keyset){
    static const u_char pt[] = "x";
    ngx_str_t jwk, doc, tok, out;
    nxe_jwx_jwks_t *encks, *sigks;
    nxe_jwx_token_t *decoded;

    tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL,
                         pt, 1, pool);
    ASSERT(tok.len > 0);
    jwk = test_jwk_oct(jwe_secret, 16, NULL, "dir", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    encks = nxe_jwx_jwks_parse_enc(&doc, pool);
    /* a JWE "alg" would keep the key out of a verification keyset */
    jwk = test_jwk_oct(jwe_secret, 16, NULL, NULL, pool);
    doc = test_jwks_build(&jwk, 1, pool);
    sigks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(encks != NULL);
    ASSERT(sigks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, encks, pool, &out), NGX_OK);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, sigks, pool, &out), NGX_DECLINED);
    ASSERT(out.data == NULL && out.len == 0);
    /* non-NULL sentinel: the call itself must clear the token output */
    decoded = (nxe_jwx_token_t *) &out;
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, sigks, pool, &decoded, NULL),
                  NGX_DECLINED);
    ASSERT(decoded == NULL);
    nxe_jwx_jwks_free(encks);
    nxe_jwx_jwks_free(sigks);
    return 0;
}


TEST(jwe_oct_matrix_roundtrip){
    static const char *wrap[] = { "A128KW", "A192KW", "A256KW",
                                  "A128GCMKW", "A192GCMKW", "A256GCMKW" };
    static const size_t wlen[] = { 16, 24, 32, 16, 24, 32 };
    static const u_char pt[] = "{\"sub\":\"alice\",\"n\":1}";
    ngx_uint_t e, a;

    for (e = 0; e < 6; e++) {
        ngx_str_t tok, out;
        nxe_jwx_jwks_t *ks;

        /* dir */
        tok = test_jwe_build("dir", jwe_encs_t[e], NULL, jwe_secret,
                             jwe_cek_t[e], NULL, pt, sizeof(pt) - 1, pool);
        ASSERT(tok.len > 0);
        ks = jwe_oct_keyset(pool, jwe_secret, jwe_cek_t[e], NULL, "dir");
        ASSERT(ks != NULL);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
        ASSERT(out.len == sizeof(pt) - 1
               && memcmp(out.data, pt, out.len) == 0);
        nxe_jwx_jwks_free(ks);

        for (a = 0; a < 6; a++) {
            tok = test_jwe_build(wrap[a], jwe_encs_t[e], "k1", jwe_secret,
                                 wlen[a], NULL, pt, sizeof(pt) - 1, pool);
            ASSERT(tok.len > 0);
            ks = jwe_oct_keyset(pool, jwe_secret, wlen[a], "k1", wrap[a]);
            ASSERT(ks != NULL);
            ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
            ASSERT(out.len == sizeof(pt) - 1
                   && memcmp(out.data, pt, out.len) == 0);
            nxe_jwx_jwks_free(ks);
        }
    }
    return 0;
}


#endif /* NXE_JWX_HAVE_HMAC */


TEST(jwe_decrypt_aliased_output){
    static const u_char pt[] = "alias";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, doc, tok, copy;
    nxe_jwx_jwks_t *ks;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, "r1", "enc", 1, pool);
    doc = test_jwks_build(&jwk, 1, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);

    tok = test_jwe_build("RSA-OAEP", "A128GCM", "r1", NULL, 0, pkey, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);

    /* the same descriptor is passed as both token and plaintext */
    copy = tok;
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&copy, ks, pool, &copy), NGX_OK);
    ASSERT(copy.len == sizeof(pt) - 1 && memcmp(copy.data, pt, copy.len) == 0);

    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_decode_aliased_output){
    static const u_char pt[] = "{\"sub\":\"alias\"}";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    nxe_jwx_token_t *jwt;
    ngx_str_t jwk, doc, tok;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, "r1", "enc", 1, pool);
    doc = test_jwks_build(&jwk, 1, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);

    tok = test_jwe_build("RSA-OAEP", "A128GCM", "r1", NULL, 0, pkey, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);

    /* the same descriptor is passed as both token and plaintext */
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, &tok), NGX_OK);
    ASSERT(jwt != NULL);
    ASSERT(tok.len == sizeof(pt) - 1 && memcmp(tok.data, pt, tok.len) == 0);

    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_rsa_oaep_roundtrip){
    static const char *algs[] = { "RSA-OAEP", "RSA-OAEP-256",
                                  "RSA-OAEP-384", "RSA-OAEP-512" };
    static const u_char pt[] = "hello rsa oaep";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, doc;
    nxe_jwx_jwks_t *ks;
    ngx_uint_t a;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, "r1", "enc", 1, pool);
    doc = test_jwks_build(&jwk, 1, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);

    for (a = 0; a < 4; a++) {
        ngx_uint_t e;
        for (e = 2; e < 4; e++) {
            ngx_str_t tok, out;
            tok = test_jwe_build(algs[a], jwe_encs_t[e], "r1", NULL, 0, pkey,
                                 pt, sizeof(pt) - 1, pool);
            ASSERT(tok.len > 0);
            ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
            ASSERT(out.len == sizeof(pt) - 1
                   && memcmp(out.data, pt, out.len) == 0);
        }
    }
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


static ngx_str_t
jwe_fake(const char *hdr_json, ngx_pool_t *pool)
{
    ngx_str_t h = test_b64url((const u_char *) hdr_json, strlen(hdr_json),
                              pool);

    ngx_str_t r = ngx_null_string;

    if (h.data == NULL) {
        return r;
    }
    r.data = ngx_pnalloc(pool, h.len + 80);
    if (r.data == NULL) {
        return r;
    }
    r.len = (size_t) sprintf((char *) r.data,
                             "%.*s.AAAA.AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA",
                             (int) h.len, h.data);
    return r;
}


static nxe_jwx_jwks_t *
jwe_rsa_keyset(ngx_pool_t *pool, EVP_PKEY *pkey, const char *kid)
{
    ngx_str_t jwk = test_jwk_rsa_private(pkey, kid, "enc", 1, pool);
    ngx_str_t doc = test_jwks_build(&jwk, 1, pool);

    return nxe_jwx_jwks_parse_enc(&doc, pool);
}


/*
 * Authenticated five-segment JWEs sized at and just above
 * NXE_JWX_MAX_JWT_SIZE, so that only the size guard can reject the latter.
 * Returns 0 on success.
 */
static int
jwe_check_size_limit(EVP_PKEY *pkey, nxe_jwx_jwks_t *ks, ngx_pool_t *pool)
{
    u_char *pt = ngx_pnalloc(pool, NXE_JWX_MAX_JWT_SIZE);
    ngx_str_t tok, out;
    size_t lo = 1, hi = NXE_JWX_MAX_JWT_SIZE, mid, fit, over;

    ASSERT(pt != NULL);
    memset(pt, 'x', NXE_JWX_MAX_JWT_SIZE);

    /*
     * The token length grows with the plaintext length: find the longest
     * plaintext that still fits (lo) and the shortest one that does not.
     */
    while (lo + 1 < hi) {
        mid = lo + (hi - lo) / 2;
        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                             mid, pool);
        ASSERT(tok.len > 0);
        if (tok.len <= NXE_JWX_MAX_JWT_SIZE) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    fit = lo;
    over = hi;

    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt, fit,
                         pool);
    ASSERT(tok.len == NXE_JWX_MAX_JWT_SIZE);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    ASSERT(out.len == fit && memcmp(out.data, pt, fit) == 0);

    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt, over,
                         pool);
    ASSERT(tok.len > NXE_JWX_MAX_JWT_SIZE);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    return 0;
}

/*
 * Re-encode the protected header with one extra JSON whitespace so that it
 * stays valid JSON but its encoded bytes (the AAD) differ; the other
 * segments, including the tag, are kept as is.
 */
static ngx_str_t
jwe_header_pad(ngx_pool_t *pool, const ngx_str_t *tok)
{
    ngx_str_t res = { 0, NULL }, src, dec, enc;
    u_char *dot = memchr(tok->data, '.', tok->len);
    size_t hl;

    if (dot == NULL) {
        return res;
    }
    hl = (size_t) (dot - tok->data);
    src.data = tok->data;
    src.len = hl;
    dec.data = ngx_pnalloc(pool, hl + 4);
    enc.data = ngx_pnalloc(pool, 2 * hl + 16);
    res.data = ngx_pnalloc(pool, 2 * hl + 16 + tok->len);
    if (dec.data == NULL || enc.data == NULL || res.data == NULL
        || ngx_decode_base64url(&dec, &src) != NGX_OK || dec.len == 0
        || dec.data[0] != '{')
    {
        return res;
    }
    /* "{" -> "{ " */
    memmove(dec.data + 2, dec.data + 1, dec.len - 1);
    dec.data[1] = ' ';
    dec.len++;
    ngx_encode_base64url(&enc, &dec);
    memcpy(res.data, enc.data, enc.len);
    memcpy(res.data + enc.len, dot, tok->len - hl);
    res.len = enc.len + (tok->len - hl);
    return res;
}


TEST(jwe_rsa_tamper_rejected){
    static const u_char pt[] = "secret payload";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_uint_t e, seg;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);

    for (e = 0; e < 6; e += 3) {
        ngx_str_t tok, out;

        tok = test_jwe_build("RSA-OAEP-256", jwe_encs_t[e], NULL, NULL, 0,
                             pkey, pt, sizeof(pt) - 1, pool);
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

        for (seg = 0; seg < 5; seg++) {
            ngx_str_t bad;
            u_char *p;
            ngx_uint_t d = 0;

            bad.len = tok.len;
            bad.data = ngx_pnalloc(pool, tok.len);
            ASSERT(bad.data != NULL);
            memcpy(bad.data, tok.data, tok.len);
            p = bad.data;
            while (d < seg) {
                p = memchr(p, '.', bad.len - (size_t) (p - bad.data)) + 1;
                d++;
            }
            if (seg == 0) {
                /* a still-valid header isolates the AAD binding check */
                bad = jwe_header_pad(pool, &tok);
                ASSERT(bad.len > 0);
            } else {
                /* flip the first base64url char of the segment */
                *p = (*p == 'A') ? 'B' : 'A';
            }
            ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&bad, ks, pool, &out),
                          NGX_DECLINED);
        }
    }
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_rsa_wrong_key_rejected){
    static const u_char pt[] = "x";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    EVP_PKEY *other = test_gen_rsa(2048);
    ngx_str_t tok, out;
    nxe_jwx_jwks_t *ks;

    ASSERT(pkey != NULL && other != NULL);
    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt, 1,
                         pool);
    ASSERT(tok.len > 0);
    ks = jwe_rsa_keyset(pool, other, NULL);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(other);
    return 0;
}


TEST(jwe_rsa_kid_policy){
    static const u_char pt[] = "x";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    EVP_PKEY *other = test_gen_rsa(2048);
    ngx_str_t tok, out, jwks[2], doc;
    nxe_jwx_jwks_t *ks;

    ASSERT(pkey != NULL && other != NULL);
    tok = test_jwe_build("RSA-OAEP", "A128GCM", "a", NULL, 0, pkey, pt, 1,
                         pool);
    ASSERT(tok.len > 0);

    /* keyset has only kid b: not eligible */
    ks = jwe_rsa_keyset(pool, pkey, "b");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    /* kid-less key is eligible */
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    nxe_jwx_jwks_free(ks);
    /* matching kid */
    ks = jwe_rsa_keyset(pool, pkey, "a");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    nxe_jwx_jwks_free(ks);

    /* a matching kid pins the token to that key; kid-less keys are not tried */
    jwks[0] = test_jwk_rsa_private(other, "a", "enc", 1, pool);
    jwks[1] = test_jwk_rsa_private(pkey, NULL, "enc", 1, pool);
    doc = test_jwks_build(jwks, 2, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 2);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(other);
    return 0;
}


TEST(jwe_rsa_unsupported_rejected){
    static const char *hdrs[] = {
        "{\"alg\":\"RSA1_5\",\"enc\":\"A128GCM\"}",
        "{\"alg\":\"ECDH-ES\",\"enc\":\"A128GCM\"}",
        "{\"alg\":\"RSA-OAEP\",\"enc\":\"XYZ\"}",
        "{\"alg\":\"none\",\"enc\":\"A128GCM\"}",
        "{\"alg\":\"RSA-OAEP\"}",
        "{\"enc\":\"A128GCM\"}",
        "[]",
    };
    static const u_char pt[] = "{\"a\":1}";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_str_t out, tok;
    ngx_uint_t i;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);

    /* control: the same construction with a supported header decrypts */
    test_jwe_hdr_override = "{\"alg\":\"RSA-OAEP\",\"enc\":\"A128GCM\"}";
    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                         sizeof(pt) - 1, pool);
    test_jwe_hdr_override = NULL;
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

    /*
     * Content is validly wrapped and authenticated over each header, so
     * only header validation can reject it.
     */
    for (i = 0; i < sizeof(hdrs) / sizeof(hdrs[0]); i++) {
        test_jwe_hdr_override = hdrs[i];
        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                             sizeof(pt) - 1, pool);
        test_jwe_hdr_override = NULL;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      NGX_DECLINED);
    }
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_rsa_unsupported_header_members_rejected){
    static const u_char pt[] = "{\"a\":1}";
    static const char *extra[] = {
        ",\"zip\":\"DEF\"",
        ",\"exp\":1,\"crit\":[\"exp\"]",
    };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_str_t tok, out;
    ngx_uint_t i;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);

    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

    test_jwe_extra_hdr = ",\"exp\":1";
    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                         sizeof(pt) - 1, pool);
    test_jwe_extra_hdr = NULL;
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

    for (i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
        test_jwe_extra_hdr = extra[i];
        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                             sizeof(pt) - 1, pool);
        test_jwe_extra_hdr = NULL;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      NGX_DECLINED);
    }
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_rsa_padded_segment_rejected){
    static const u_char pt[] = "x";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_str_t tok, bad, out;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);
    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt, 1,
                         pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    /* a 16 byte tag is 22 unpadded characters; "==" is its canonical padding */
    bad.data = ngx_pnalloc(pool, tok.len + 2);
    ASSERT(bad.data != NULL);
    memcpy(bad.data, tok.data, tok.len);
    bad.data[tok.len] = '=';
    bad.data[tok.len + 1] = '=';
    bad.len = tok.len + 2;
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&bad, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_gcm_empty_plaintext_ok){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_str_t tok, out;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);
    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey,
                         (const u_char *) "", 0, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    ASSERT_EQ_INT((int) out.len, 0);

    tok = test_jwe_build("RSA-OAEP", "A128CBC-HS256", NULL, NULL, 0, pkey,
                         (const u_char *) "", 0, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    ASSERT_EQ_INT((int) out.len, 0);
    /* CBC always pads, so a real token is never empty; strip the ciphertext */
    {
        u_char *d = tok.data;
        size_t i, dots = 0, from = 0, to = 0;

        for (i = 0; i < tok.len; i++) {
            if (d[i] == '.' && ++dots == 3) {
                from = i + 1;
            } else if (d[i] == '.' && dots == 4) {
                to = i;
            }
        }
        ASSERT(to > from);
        memmove(d + from, d + to, tok.len - to);
        tok.len -= to - from;
    }
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_rsa_malformed_rejected){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_str_t out, tok;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);

    tok = (ngx_str_t) ngx_string("a.b.c");
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    tok = (ngx_str_t) ngx_string("a.b.c.d.e.f");
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    tok = (ngx_str_t) ngx_string("....");
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    tok = (ngx_str_t) ngx_string("");
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);

    /* well-formed header but an encrypted key that is not a valid OAEP block */
    tok = jwe_fake("{\"alg\":\"RSA-OAEP\",\"enc\":\"A128GCM\"}", pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);

    ASSERT_EQ_INT(jwe_check_size_limit(pkey, ks, pool), 0);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_rsa_oaep_short_encrypted_key_rejected){
    static const u_char pt[] = "hello";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_str_t tok, out, ek_b64, ek, ek_short, nt;
    u_char *p1, *p2;
    int i;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);

    /* find a ciphertext whose first octet is zero (about 1 in 256) */
    for (i = 0; i < 4096; i++) {
        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                             sizeof(pt) - 1, pool);
        ASSERT(tok.len > 0);
        p1 = memchr(tok.data, '.', tok.len);
        ASSERT(p1 != NULL);
        p2 = memchr(p1 + 1, '.', tok.len - (size_t) (p1 + 1 - tok.data));
        ASSERT(p2 != NULL);
        ek_b64.data = p1 + 1;
        ek_b64.len = (size_t) (p2 - p1 - 1);
        ek.data = ngx_pnalloc(pool, ngx_base64_decoded_length(ek_b64.len));
        ASSERT(ek.data != NULL);
        ASSERT(ngx_decode_base64url(&ek, &ek_b64) == NGX_OK);
        if (ek.data[0] == 0) {
            break;
        }
    }
    ASSERT(i < 4096);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

    /* same token with the leading zero octet removed */
    ek_short.data = ek.data + 1;
    ek_short.len = ek.len - 1;
    ek_short = test_b64url(ek_short.data, ek_short.len, pool);
    ASSERT(ek_short.data != NULL);
    nt.data = ngx_pnalloc(pool, tok.len + 1);
    ASSERT(nt.data != NULL);
    nt.len = (size_t) (p1 + 1 - tok.data);
    ngx_memcpy(nt.data, tok.data, nt.len);
    ngx_memcpy(nt.data + nt.len, ek_short.data, ek_short.len);
    nt.len += ek_short.len;
    ngx_memcpy(nt.data + nt.len, p2, tok.len - (size_t) (p2 - tok.data));
    nt.len += tok.len - (size_t) (p2 - tok.data);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&nt, ks, pool, &out), NGX_DECLINED);

    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_rsa_public_only_malformed_skipped){
    static const u_char pt[] = "hello";
    static const char bad[] =
        "{\"kty\":\"RSA\",\"kid\":\"pub\",\"use\":\"enc\","
        "\"n\":\"!!not-base64url!!\",\"e\":\"AQAB\"}";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk[2], doc, tok, out;
    nxe_jwx_jwks_t *ks;

    ASSERT(pkey != NULL);
    jwk[0].data = (u_char *) bad;
    jwk[0].len = sizeof(bad) - 1;
    jwk[1] = test_jwk_rsa_private(pkey, "priv", "enc", 1, pool);
    doc = test_jwks_build(jwk, 2, pool);

    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT((int) nxe_jwx_jwks_count(ks), 1);

    tok = test_jwe_build("RSA-OAEP", "A128GCM", "priv", NULL, 0, pkey, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_rsa_decode_claims){
    static const u_char pt[] = "{\"sub\":\"alice\",\"n\":1}";
    static const u_char arr[] = "[1,2]";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t tok, plain, sub;
    nxe_jwx_jwks_t *ks;
    nxe_jwx_token_t *jwt;

    ASSERT(pkey != NULL);
    tok = test_jwe_build("RSA-OAEP-256", "A128GCM", "k1", NULL, 0, pkey, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ks = jwe_rsa_keyset(pool, pkey, "k1");
    ASSERT(ks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, &plain), NGX_OK);
    ASSERT(jwt != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_string(nxe_jwx_token_payload(jwt), "sub",
                                            &sub), NGX_OK);
    ASSERT_EQ_INT((int) sub.len, 5);
    ASSERT(memcmp(sub.data, "alice", 5) == 0);
    ASSERT_STR_EQ(nxe_jwx_token_kid(jwt), "k1");
    ASSERT_EQ_INT((int) plain.len, (int) (sizeof(pt) - 1));
    ASSERT(memcmp(plain.data, pt, plain.len) == 0);

    /* plaintext is optional */
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, NULL), NGX_OK);
    ASSERT(jwt != NULL);

    /* non-object payload is rejected, although decryption itself succeeds */
    tok = test_jwe_build("RSA-OAEP-256", "A128GCM", "k1", NULL, 0, pkey, arr,
                         sizeof(arr) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &plain), NGX_OK);
    ASSERT_EQ_INT((int) plain.len, (int) (sizeof(arr) - 1));
    ASSERT(memcmp(plain.data, arr, plain.len) == 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, &plain),
                  NGX_DECLINED);
    ASSERT(jwt == NULL);
    ASSERT(plain.data == NULL && plain.len == 0);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


#if (NXE_JWX_HAVE_HMAC)

TEST(jwe_tamper_rejected){
    static const u_char pt[] = "secret payload";
    ngx_uint_t e, seg;

    for (e = 0; e < 6; e += 3) {
        ngx_str_t tok, out;
        nxe_jwx_jwks_t *ks;

        tok = test_jwe_build("A128KW", jwe_encs_t[e], NULL, jwe_secret, 16,
                             NULL, pt, sizeof(pt) - 1, pool);
        ASSERT(tok.len > 0);
        ks = jwe_oct_keyset(pool, jwe_secret, 16, NULL, "A128KW");
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

        for (seg = 0; seg < 5; seg++) {
            ngx_str_t bad;
            u_char *p;
            ngx_uint_t d = 0;

            bad.len = tok.len;
            bad.data = ngx_pnalloc(pool, tok.len);
            ASSERT(bad.data != NULL);
            memcpy(bad.data, tok.data, tok.len);
            p = bad.data;
            while (d < seg) {
                p = memchr(p, '.', bad.len - (size_t) (p - bad.data)) + 1;
                d++;
            }
            if (seg == 0) {
                /* a still-valid header isolates the AAD binding check */
                bad = jwe_header_pad(pool, &tok);
                ASSERT(bad.len > 0);
            } else {
                /* flip the first base64url char of the segment */
                *p = (*p == 'A') ? 'B' : 'A';
            }
            ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&bad, ks, pool, &out),
                          NGX_DECLINED);
        }
        nxe_jwx_jwks_free(ks);
    }
    return 0;
}


TEST(jwe_wrong_key_rejected){
    static const u_char pt[] = "x";
    u_char other[16];
    ngx_str_t tok, out;
    nxe_jwx_jwks_t *ks;

    memset(other, 0x55, sizeof(other));
    tok = test_jwe_build("A128KW", "A128GCM", NULL, jwe_secret, 16, NULL,
                         pt, 1, pool);
    ASSERT(tok.len > 0);
    ks = jwe_oct_keyset(pool, other, 16, NULL, "A128KW");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);

    /* control: the right key decrypts the same token */
    ks = jwe_oct_keyset(pool, jwe_secret, 16, NULL, "A128KW");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    nxe_jwx_jwks_free(ks);

    /* dir with wrong key length */
    tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL,
                         pt, 1, pool);
    ASSERT(tok.len > 0);
    ks = jwe_oct_keyset(pool, jwe_secret, 32, NULL, "dir");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    return 0;
}


TEST(jwe_kid_policy){
    static const u_char pt[] = "x";
    ngx_str_t tok, out;
    nxe_jwx_jwks_t *ks;

    tok = test_jwe_build("A128KW", "A128GCM", "a", jwe_secret, 16, NULL,
                         pt, 1, pool);
    ASSERT(tok.len > 0);
    /* keyset has only kid b: not eligible */
    ks = jwe_oct_keyset(pool, jwe_secret, 16, "b", "A128KW");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    /* kid-less key is eligible */
    ks = jwe_oct_keyset(pool, jwe_secret, 16, NULL, "A128KW");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    nxe_jwx_jwks_free(ks);
    /* matching kid */
    ks = jwe_oct_keyset(pool, jwe_secret, 16, "a", "A128KW");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    nxe_jwx_jwks_free(ks);
    /* JWK alg mismatch */
    ks = jwe_oct_keyset(pool, jwe_secret, 16, "a", "A256KW");
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    return 0;
}


TEST(jwe_dir_unsupported_header_members_rejected){
    static const u_char pt[] = "{\"a\":1}";
    static const char *extra[] = {
        ",\"zip\":\"DEF\"",
        ",\"exp\":1,\"crit\":[\"exp\"]",
    };
    ngx_str_t out, tok;
    nxe_jwx_jwks_t *ks = jwe_oct_keyset(pool, jwe_secret, 16, NULL, "dir");
    ngx_uint_t i;

    ASSERT(ks != NULL);
    tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

    test_jwe_extra_hdr = ",\"exp\":1";
    tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL, pt,
                         sizeof(pt) - 1, pool);
    test_jwe_extra_hdr = NULL;
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

    for (i = 0; i < sizeof(extra) / sizeof(extra[0]); i++) {
        test_jwe_extra_hdr = extra[i];
        tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL,
                             pt, sizeof(pt) - 1, pool);
        test_jwe_extra_hdr = NULL;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      NGX_DECLINED);
    }
    nxe_jwx_jwks_free(ks);
    return 0;
}


TEST(jwe_dir_alg_pin){
    static const u_char pt[] = "{\"a\":1}";
    static const struct {
        const char *pin;
        int         ok;
    } cases[] = {
        { "A128GCM", 1 },   /* content-encryption pin (RFC 7520 5.6) */
        { "dir", 1 },
        { "A256GCM", 0 },
        { "A128KW", 0 },
    };
    ngx_str_t out, tok;
    ngx_uint_t i;

    tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        nxe_jwx_jwks_t *ks = jwe_oct_keyset(pool, jwe_secret, 16, NULL,
                                            cases[i].pin);

        ASSERT(ks != NULL);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      cases[i].ok ? NGX_OK : NGX_DECLINED);
        nxe_jwx_jwks_free(ks);
    }

    /* a wrap algorithm still matches only its own name, not "enc" */
    tok = test_jwe_build("A128KW", "A128GCM", NULL, jwe_secret, 16, NULL, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    {
        nxe_jwx_jwks_t *ks = jwe_oct_keyset(pool, jwe_secret, 16, NULL,
                                            "A128GCM");

        ASSERT(ks != NULL);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      NGX_DECLINED);
        nxe_jwx_jwks_free(ks);
    }
    return 0;
}


TEST(jwe_unsupported_rejected){
    ngx_str_t out, tok;
    nxe_jwx_jwks_t *ks = jwe_oct_keyset(pool, jwe_secret, 16, NULL, "dir");
    static const char *hdrs[] = {
        "{\"alg\":\"RSA1_5\",\"enc\":\"A128GCM\"}",
        "{\"alg\":\"ECDH-ES\",\"enc\":\"A128GCM\"}",
        "{\"alg\":\"PBES2-HS256+A128KW\",\"enc\":\"A128GCM\"}",
        "{\"alg\":\"dir\",\"enc\":\"XYZ\"}",
        "{\"alg\":\"none\",\"enc\":\"A128GCM\"}",
        "{\"enc\":\"A128GCM\"}",
        "[]",
    };
    static const u_char pt[] = "{\"a\":1}";
    ngx_uint_t i;

    ASSERT(ks != NULL);

    /* control: the same construction with a supported header decrypts */
    test_jwe_hdr_override = "{\"alg\":\"dir\",\"enc\":\"A128GCM\"}";
    tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL, pt,
                         sizeof(pt) - 1, pool);
    test_jwe_hdr_override = NULL;
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);

    for (i = 0; i < sizeof(hdrs) / sizeof(hdrs[0]); i++) {
        test_jwe_hdr_override = hdrs[i];
        tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL,
                             pt, sizeof(pt) - 1, pool);
        test_jwe_hdr_override = NULL;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      NGX_DECLINED);
    }
    nxe_jwx_jwks_free(ks);
    return 0;
}


TEST(jwe_malformed_rejected){
    ngx_str_t out, tok;
    nxe_jwx_jwks_t *ks = jwe_oct_keyset(pool, jwe_secret, 16, NULL, "dir");
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *rks;

    ASSERT(ks != NULL);
    ASSERT(pkey != NULL);
    tok = (ngx_str_t) ngx_string("a.b.c");
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    tok = (ngx_str_t) ngx_string("a.b.c.d.e.f");
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    tok = (ngx_str_t) ngx_string("....");
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    tok = (ngx_str_t) ngx_string("");
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);

    rks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(rks != NULL);
    ASSERT_EQ_INT(jwe_check_size_limit(pkey, rks, pool), 0);
    nxe_jwx_jwks_free(rks);
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwe_decode_claims){
    static const u_char pt[] = "{\"sub\":\"alice\",\"n\":1}";
    static const u_char arr[] = "[1,2]";
    ngx_str_t tok, plain, sub;
    nxe_jwx_jwks_t *ks;
    nxe_jwx_token_t *jwt;

    tok = test_jwe_build("dir", "A128GCM", "k1", jwe_secret, 16, NULL,
                         pt, sizeof(pt) - 1, pool);
    ks = jwe_oct_keyset(pool, jwe_secret, 16, "k1", "dir");
    ASSERT(ks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, &plain), NGX_OK);
    ASSERT(jwt != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_string(nxe_jwx_token_payload(jwt), "sub",
                                            &sub), NGX_OK);
    ASSERT_EQ_INT((int) sub.len, 5);
    ASSERT(memcmp(sub.data, "alice", 5) == 0);
    ASSERT_STR_EQ(nxe_jwx_token_kid(jwt), "k1");
    ASSERT_EQ_INT((int) plain.len, (int) (sizeof(pt) - 1));
    ASSERT(memcmp(plain.data, pt, plain.len) == 0);

    /* plaintext is optional */
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, NULL), NGX_OK);
    ASSERT(jwt != NULL);

    /* non-object payload is rejected, although decryption itself succeeds */
    tok = test_jwe_build("dir", "A128GCM", "k1", jwe_secret, 16, NULL,
                         arr, sizeof(arr) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &plain), NGX_OK);
    ASSERT_EQ_INT((int) plain.len, (int) (sizeof(arr) - 1));
    ASSERT(memcmp(plain.data, arr, plain.len) == 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, &plain),
                  NGX_DECLINED);
    ASSERT(jwt == NULL);
    ASSERT(plain.data == NULL && plain.len == 0);
    nxe_jwx_jwks_free(ks);
    return 0;
}


TEST(jwe_decode_rejects_nested_jwt_cty){
    static const u_char pt[] = "{\"sub\":\"alice\"}";
    static const char *const ctys[] = {
        ",\"cty\":\"JWT\"", ",\"cty\":\"jwt\"", ",\"cty\":\"application/jwt\""
    };
    ngx_str_t tok, plain;
    nxe_jwx_jwks_t *ks;
    nxe_jwx_token_t *jwt, *ok_jwt;
    size_t i;

    ks = jwe_oct_keyset(pool, jwe_secret, 16, "k1", "dir");
    ASSERT(ks != NULL);

    /* a successful decode yields a known non-NULL pointer for sentinels */
    test_jwe_extra_hdr = ",\"cty\":\"json\"";
    tok = test_jwe_build("dir", "A128GCM", "k1", jwe_secret, 16, NULL,
                         pt, sizeof(pt) - 1, pool);
    test_jwe_extra_hdr = NULL;
    ASSERT(tok.len > 0);
    ok_jwt = NULL;
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &ok_jwt, NULL), NGX_OK);
    ASSERT(ok_jwt != NULL);

    for (i = 0; i < sizeof(ctys) / sizeof(ctys[0]); i++) {
        test_jwe_extra_hdr = ctys[i];
        tok = test_jwe_build("dir", "A128GCM", "k1", jwe_secret, 16, NULL,
                             pt, sizeof(pt) - 1, pool);
        test_jwe_extra_hdr = NULL;
        ASSERT(tok.len > 0);

        plain.data = (u_char *) "stale";
        plain.len = 5;
        jwt = ok_jwt;
        ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, &plain),
                      NGX_DECLINED);
        ASSERT(jwt == NULL);
        ASSERT(plain.data == NULL && plain.len == 0);
        /* raw decryption stays available for nested tokens */
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &plain), NGX_OK);
        ASSERT_EQ_INT((int) plain.len, (int) (sizeof(pt) - 1));
        ASSERT(memcmp(plain.data, pt, plain.len) == 0);
    }

    /* a cty that is not a string cannot be classified, so it is refused */
    test_jwe_extra_hdr = ",\"cty\":1";
    tok = test_jwe_build("dir", "A128GCM", "k1", jwe_secret, 16, NULL,
                         pt, sizeof(pt) - 1, pool);
    test_jwe_extra_hdr = NULL;
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &plain), NGX_OK);
    ASSERT_EQ_INT((int) plain.len, (int) (sizeof(pt) - 1));
    ASSERT(memcmp(plain.data, pt, plain.len) == 0);
    jwt = ok_jwt;
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, NULL),
                  NGX_DECLINED);
    ASSERT(jwt == NULL);

    nxe_jwx_jwks_free(ks);
    return 0;
}


#endif /* NXE_JWX_HAVE_HMAC */


static const char jwe_rfc7516_a1_jwks[] =
    "{\"keys\":[{\"kty\":\"RSA\",\"n\":\"oahUIoWw0K0usKNuOR6H4wkf4oBU"
    "XHTxRvgb48E-BVvxkeDNjbC4he8rUWcJoZmds2h7M70imEVhRU5djINXtqllXI4D"
    "FqcI1DgjT9LewND8MW2Krf3Spsk_ZkoFnilakGygTwpZ3uesH-PFABNIUYpOiN15"
    "dsQRkgr0vEhxN92i2asbOenSZeyaxziK72UwxrrKoExv6kc5twXTq4h-QChLOln0"
    "_mtUZwfsRaMStPs6mS6XrgxnxbWhojf663tuEQueGC-FCMfra36C9knDFGzKsNa7"
    "LZK2djYgyD3JR_MB_4NUJW_TqOQtwHYbxevoJArm-L5StowjzGy-_bq6Gw\",\"e"
    "\":\"AQAB\",\"d\":\"kLdtIj6GbDks_ApCSTYQtelcNttlKiOyPzMrXHeI-yk1"
    "F7-kpDxY4-WY5NWV5KntaEeXS1j82E375xxhWMHXyvjYecPT9fpwR_M9gV8n9Hrh"
    "2anTpTD93Dt62ypW3yDsJzBnTnrYu1iwWRgBKrEYY46qAZIrA2xAwnm2X7uGR1hg"
    "hkqDp0Vqj3kbSCz1XyfCs6_LehBwtxHIyh8Ripy40p24moOAbgxVw3rxT_vlt3UV"
    "e4WO3JkJOzlpUf-KTVI2Ptgm-dARxTEtE-id-4OJr0h-K-VFs3VSndVTIznSxfyr"
    "j8ILL6MG_Uv8YAu7VILSB3lOW085-4qE3DzgrTjgyQ\",\"p\":\"1r52Xk46c-L"
    "sfB5P442p7atdPUrxQSy4mti_tZI3Mgf2EuFVbUoDBvaRQ-SWxkbkmoEzL7JXroS"
    "BjSrK3YIQgYdMgyAEPTPjXv_hI2_1eTSPVZfzL0lffNn03IXqWF5MDFuoUYE0hzb"
    "2vhrlN_rKrbfDIwUbTrjjgieRbwC6Cl0\",\"q\":\"wLb35x7hmQWZsWJmB_vle"
    "87ihgZ19S8lBEROLIsZG4ayZVe9Hi9gDVCOBmUDdaDYVTSNx_8Fyw1YYa9XGrGnD"
    "ew00J28cRUoeBB_jKI1oma0Orv1T9aXIWxKwd4gvxFImOWr3QRL9KEBRzk2RatUB"
    "nmDZJTIAfwTs0g68UZHvtc\",\"dp\":\"ZK-YwE7diUh0qR1tR7w8WHtolDx3MZ"
    "_OTowiFvgfeQ3SiresXjm9gZ5KLhMXvo-uz-KUJWDxS5pFQ_M0evdo1dKiRTjVw_"
    "x4NyqyXPM5nULPkcpU827rnpZzAJKpdhWAgqrXGKAECQH0Xt4taznjnd_zVpAmZZ"
    "q60WPMBMfKcuE\",\"dq\":\"Dq0gfgJ1DdFGXiLvQEZnuKEN0UUmsJBxkjydc3j"
    "4ZYdBiMRAy86x0vHCjywcMlYYg4yoC4YZa9hNVcsjqA3FeiL19rk8g6Qn29Tt0cj"
    "8qqyFpz9vNDBUfCAiJVeESOjJDZPYHdHY8v1b-o-Z2X5tvLx-TCekf7oxyeKDUqK"
    "Wjis\",\"qi\":\"VIMpMYbPf47dT1w_zDUXfPimsSegnMOA1zTaX7aGk_8urY6R"
    "8-ZW1FxU7AlWAyLWybqq6t16VFd7hQd0y6flUK4SlOydB61gwanOsXGOAOv82cHq"
    "0E3eL4HrtZkUuKvnPrMnsUUFlfUdybVzxyjz9JF_XyaY14ardLSjf4L_FNY\"}]}";

static const char jwe_rfc7516_a1_token[] =
    "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.OKOawDo13gRp2ojaH"
    "V7LFpZcgV7T6DVZKTyKOMTYUmKoTCVJRgckCL9kiMT03JGeipsEdY3mx_etLbbWS"
    "rFr05kLzcSr4qKAq7YN7e9jwQRb23nfa6c9d-StnImGyFDbSv04uVuxIp5Zms1gN"
    "xKKK2Da14B8S4rzVRltdYwam_lDp5XnZAYpQdb76FdIKLaVmqgfwX7XWRxv2322i"
    "-vDxRfqNzo_tETKzpVLzfiwQyeyPGLBIO56YJ7eObdv0je81860ppamavo35UgoR"
    "dbYaBcoh9QcfylQr66oc6vFWXRcZ_ZT2LawVCWTIy3brGPi6UklfCpIMfIjf7iGd"
    "XKHzg.48V1_ALb6US04U3b.5eym8TW_c8SuK0ltJ3rpYIzOeDQz7TALvtu6UG9oM"
    "o4vpzs9tX_EFShS8iB7j6jiSdiwkIr3ajwQzaBtQD_A.XFBoMYUZodetZdvTiFvS"
    "kQ";


/* === JWE: official vectors and structural anomalies === */

static ngx_str_t
jwe_swap_seg(const ngx_str_t *tok, int idx, const ngx_str_t *rep,
    ngx_pool_t *pool)
{
    ngx_str_t r = ngx_null_string;
    const u_char *p, *end = tok->data + tok->len, *s[5], *e[5];
    u_char *w;
    int i = 0, k;

    s[0] = tok->data;
    for (p = tok->data; p < end; p++) {
        if (*p == '.') {
            if (i >= 4) {
                return r;
            }
            e[i++] = p;
            s[i] = p + 1;
        }
    }
    if (i != 4) {
        return r;
    }
    e[4] = end;

    r.data = ngx_pnalloc(pool, tok->len + rep->len + 1);
    if (r.data == NULL) {
        return r;
    }
    w = r.data;
    for (k = 0; k < 5; k++) {
        if (k > 0) {
            *w++ = '.';
        }
        if (k == idx) {
            memcpy(w, rep->data, rep->len);
            w += rep->len;
        } else {
            memcpy(w, s[k], (size_t) (e[k] - s[k]));
            w += e[k] - s[k];
        }
    }
    r.len = (size_t) (w - r.data);
    return r;
}


/*
 * Decrypts `tok` with segment `idx` (0 header .. 4 tag) replaced by `n`
 * zero bytes.  Returns -99 when the mutated token cannot be built so the
 * caller's NGX_DECLINED assertion fails instead of passing vacuously.
 */
static ngx_int_t
jwe_decrypt_zero_seg(const ngx_str_t *tok, int idx, size_t n,
    const nxe_jwx_jwks_t *ks, ngx_pool_t *pool)
{
    static const u_char zero[64];
    ngx_str_t rep = { 0, (u_char *) "" }, mut, out;

    if (n > 0) {
        rep = test_b64url(zero, n, pool);
        if (rep.data == NULL) {
            return -99;
        }
    }
    mut = jwe_swap_seg(tok, idx, &rep, pool);
    if (mut.data == NULL) {
        return -99;
    }
    return nxe_jwx_jwe_decrypt(&mut, ks, pool, &out);
}


/*
 * Decrypts `tok` with its authentic tag truncated, or extended with zero
 * bytes, to `n` bytes.  Returns -99 when the mutated token cannot be built.
 */
static ngx_int_t
jwe_decrypt_resized_tag(const ngx_str_t *tok, size_t n,
    const nxe_jwx_jwks_t *ks, ngx_pool_t *pool)
{
    u_char buf[64] = { 0 };
    u_char *p = tok->data + tok->len;
    ngx_str_t seg, tag, rep, mut, out;

    while (p > tok->data && p[-1] != '.') {
        p--;
    }
    seg.data = p;
    seg.len = (size_t) (tok->data + tok->len - p);

    tag.data = ngx_pnalloc(pool, seg.len);
    if (tag.data == NULL || n > sizeof(buf)
        || ngx_decode_base64url(&tag, &seg) != NGX_OK
        || tag.len > sizeof(buf))
    {
        return -99;
    }
    memcpy(buf, tag.data, tag.len < n ? tag.len : n);

    rep = test_b64url(buf, n, pool);
    if (rep.data == NULL) {
        return -99;
    }
    mut = jwe_swap_seg(tok, 4, &rep, pool);
    if (mut.data == NULL) {
        return -99;
    }
    return nxe_jwx_jwe_decrypt(&mut, ks, pool, &out);
}


static int
jwe_str_is(const ngx_str_t *s, const char *expect)
{
    return s->len == strlen(expect) && memcmp(s->data, expect, s->len) == 0;
}


/* RFC 7516 A.1: RSAES-OAEP + A256GCM */
TEST(jwe_rfc7516_a1_vector){
    ngx_str_t doc = { sizeof(jwe_rfc7516_a1_jwks) - 1,
                      (u_char *) jwe_rfc7516_a1_jwks };
    ngx_str_t tok = { sizeof(jwe_rfc7516_a1_token) - 1,
                      (u_char *) jwe_rfc7516_a1_token };
    ngx_str_t out, bad;
    nxe_jwx_jwks_t *ks = nxe_jwx_jwks_parse_enc(&doc, pool);

    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 1);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    ASSERT(jwe_str_is(&out, "The true sign of intelligence is not "
                      "knowledge but imagination."));

    /* last tag character 'Q' -> 'A' changes the tag only */
    bad.len = tok.len;
    bad.data = ngx_pnalloc(pool, tok.len);
    ASSERT(bad.data != NULL);
    memcpy(bad.data, tok.data, tok.len);
    ASSERT(bad.data[bad.len - 1] == 'Q');
    bad.data[bad.len - 1] = 'A';
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&bad, ks, pool, &out), NGX_DECLINED);

    nxe_jwx_jwks_free(ks);
    return 0;
}


TEST(jwe_rsa_structure_anomalies_rejected){
    static const u_char pt[] = "payload";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_str_t tok, out;
    size_t cek_len[] = { 0, 15, 17, 32 };
    size_t gcm_iv_len[] = { 11, 13, 16 };
    size_t i;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);

    /* GCM: 12-byte iv, 16-byte tag, non-empty encrypted key */
    tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 0, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 2, 0, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 2, 11, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 2, 13, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 2, 16, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 4, 0, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 4, 15, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 4, 17, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_resized_tag(&tok, 15, ks, pool), NGX_DECLINED);

    /* CBC-HS: 16-byte iv, 16-byte tag, ct a non-empty multiple of 16 */
    tok = test_jwe_build("RSA-OAEP", "A128CBC-HS256", NULL, NULL, 0, pkey,
                         pt, sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 2, 12, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 2, 15, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 4, 15, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 4, 32, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_resized_tag(&tok, 17, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 3, 0, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 3, 17, ks, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 3, 16, ks, pool), NGX_DECLINED);

    /* wrong iv length on an otherwise authentic token */
    for (i = 0; i < sizeof(gcm_iv_len) / sizeof(gcm_iv_len[0]); i++) {
        test_jwe_iv_len = gcm_iv_len[i];
        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                             sizeof(pt) - 1, pool);
        test_jwe_iv_len = 0;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      NGX_DECLINED);
    }
    test_jwe_iv_len = 17;
    tok = test_jwe_build("RSA-OAEP", "A128CBC-HS256", NULL, NULL, 0, pkey,
                         pt, sizeof(pt) - 1, pool);
    test_jwe_iv_len = 0;
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);

    /* unwrapped CEK length disagrees with "enc" (A128GCM wants 16) */
    for (i = 0; i < sizeof(cek_len) / sizeof(cek_len[0]); i++) {
        test_jwe_oaep_cek_len = cek_len[i];
        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey, pt,
                             sizeof(pt) - 1, pool);
        test_jwe_oaep_cek_len = 0;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      cek_len[i] == 0 ? NGX_OK : NGX_DECLINED);
    }

    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


/*
 * Decrypts an RSA-OAEP token made for `good` against a keyset of
 * `nbefore` copies of `before` followed by `good`.  Returns -99 when the
 * fixture cannot be built.
 */
static ngx_int_t
jwe_trial_limit_case(EVP_PKEY *good, EVP_PKEY *before, size_t nbefore,
    const char *before_kid, const char *before_alg, const char *good_kid,
    const char *token_kid, ngx_pool_t *pool)
{
    static const u_char pt[] = "x";
    ngx_str_t jwks[NXE_JWX_MAX_JWKS_KEYS], jwk, doc, tok, out;
    nxe_jwx_jwks_t *ks;
    ngx_int_t rc;
    size_t i;

    jwk = test_jwk_rsa_private(before, before_kid, "enc", 1, pool);
    if (before_alg != NULL) {
        /* the builder has no "alg" argument: splice it into the object */
        ngx_str_t pinned;

        pinned.data = ngx_pnalloc(pool, jwk.len + 64);
        if (pinned.data == NULL) {
            return -99;
        }
        pinned.len = (size_t) sprintf((char *) pinned.data,
                                      "{\"alg\":\"%s\",%.*s", before_alg,
                                      (int) jwk.len - 1, jwk.data + 1);
        jwk = pinned;
    }
    for (i = 0; i < nbefore; i++) {
        jwks[i] = jwk;
    }
    jwks[nbefore] = test_jwk_rsa_private(good, good_kid, "enc", 1, pool);
    doc = test_jwks_build(jwks, nbefore + 1, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    tok = test_jwe_build("RSA-OAEP", "A128GCM", token_kid, NULL, 0, good, pt,
                         1, pool);
    if (ks == NULL || tok.len == 0
        || nxe_jwx_jwks_count(ks) != nbefore + 1)
    {
        return -99;
    }
    rc = nxe_jwx_jwe_decrypt(&tok, ks, pool, &out);
    nxe_jwx_jwks_free(ks);
    return rc;
}


TEST(jwe_rsa_trial_limit){
    const size_t max = NXE_JWX_MAX_JWE_RSA_TRIALS;
    EVP_PKEY *good = test_gen_rsa(2048);
    EVP_PKEY *wrong = test_gen_rsa(2048);
    EVP_PKEY *wide = test_gen_rsa(3072);

    ASSERT(good != NULL && wrong != NULL && wide != NULL);

    /* no kid: the last key within the limit is tried, the next is not */
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wrong, max - 1, NULL, NULL,
                                       NULL, NULL, pool), NGX_OK);
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wrong, max, NULL, NULL,
                                       NULL, NULL, pool), NGX_DECLINED);

    /* matching kid */
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wrong, max - 1, "k", NULL,
                                       "k", "k", pool), NGX_OK);
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wrong, max, "k", NULL,
                                       "k", "k", pool), NGX_DECLINED);

    /* a key beyond the limit is still reachable through a distinct kid */
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wrong, max + 1, "a", NULL,
                                       "k", "k", pool), NGX_OK);

    /* unknown kid falling back to kid-less keys */
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wrong, max - 1, NULL, NULL,
                                       NULL, "unknown", pool), NGX_OK);
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wrong, max, NULL, NULL,
                                       NULL, "unknown", pool), NGX_DECLINED);

    /* keys rejected before the private-key operation do not count */
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wrong, max + 1, NULL,
                                       "RSA-OAEP-256", NULL, NULL, pool),
                  NGX_OK);
    ASSERT_EQ_INT(jwe_trial_limit_case(good, wide, max + 1, NULL, NULL,
                                       NULL, NULL, pool), NGX_OK);

    EVP_PKEY_free(good);
    EVP_PKEY_free(wrong);
    EVP_PKEY_free(wide);
    return 0;
}


#if (NXE_JWX_HAVE_HMAC)

/* RFC 7516 A.3: AES Key Wrap + A128CBC-HS256 */
TEST(jwe_rfc7516_a3_vector){
    static const char token[] =
        "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0."
        "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ."
        "AxY8DCtDaGlsbGljb3RoZQ."
        "KDlTtXchhZTGufMYmOYGS4HffxPSUrfmqCHXaI9wOGY."
        "U0m_YmjN04DJvceFICbCVQ";
    /* "alg" is added: the RFC JWK omits it, decryption keys require it */
    ngx_str_t doc = ngx_string("{\"keys\":[{\"kty\":\"oct\","
                               "\"alg\":\"A128KW\","
                               "\"k\":\"GawgguFyGrWKav7AX4VKUg\"}]}");
    ngx_str_t tok = { sizeof(token) - 1, (u_char *) token };
    ngx_str_t out, bad;
    nxe_jwx_jwks_t *ks = nxe_jwx_jwks_parse_enc(&doc, pool);

    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    ASSERT(jwe_str_is(&out, "Live long and prosper."));

    /* last tag character 'Q' -> 'A' changes the tag only */
    bad.len = tok.len;
    bad.data = ngx_pnalloc(pool, tok.len);
    ASSERT(bad.data != NULL);
    memcpy(bad.data, tok.data, tok.len);
    ASSERT(bad.data[bad.len - 1] == 'Q');
    bad.data[bad.len - 1] = 'A';
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&bad, ks, pool, &out), NGX_DECLINED);

    nxe_jwx_jwks_free(ks);
    return 0;
}


TEST(jwe_oct_structure_anomalies_rejected){
    static const u_char pt[] = "payload";
    nxe_jwx_jwks_t *ks16 = jwe_oct_keyset_all(pool);
    ngx_str_t tok, out;
    size_t i;
    const char *gcmkw_hdr[] = {
        /* header iv absent */
        "{\"alg\":\"A128GCMKW\",\"enc\":\"A128GCM\","
        "\"tag\":\"AAAAAAAAAAAAAAAAAAAAAA\"}",
        /* header tag absent */
        "{\"alg\":\"A128GCMKW\",\"enc\":\"A128GCM\","
        "\"iv\":\"AAAAAAAAAAAAAAAA\"}",
        /* correct lengths, tag does not authenticate the wrapped key */
        "{\"alg\":\"A128GCMKW\",\"enc\":\"A128GCM\","
        "\"iv\":\"AAAAAAAAAAAAAAAA\",\"tag\":\"AAAAAAAAAAAAAAAAAAAAAA\"}"
    };

    ASSERT(ks16 != NULL);

    /* dir: the encrypted key segment must be empty */
    tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks16, pool, &out), NGX_OK);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 1, ks16, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 16, ks16, pool),
                  NGX_DECLINED);

    /* KW: encrypted key must be CEK length + 8 (24 for A128GCM) */
    tok = test_jwe_build("A128KW", "A128GCM", NULL, jwe_secret, 16, NULL, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks16, pool, &out), NGX_OK);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 0, ks16, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 16, ks16, pool),
                  NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 23, ks16, pool),
                  NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 24, ks16, pool),
                  NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 32, ks16, pool),
                  NGX_DECLINED);

    /* GCMKW: encrypted key must be CEK length (16 for A128GCM) */
    tok = test_jwe_build("A128GCMKW", "A128GCM", NULL, jwe_secret, 16, NULL,
                         pt, sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks16, pool, &out), NGX_OK);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 0, ks16, pool), NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 15, ks16, pool),
                  NGX_DECLINED);
    ASSERT_EQ_INT(jwe_decrypt_zero_seg(&tok, 1, 24, ks16, pool),
                  NGX_DECLINED);

    /*
     * GCMKW: header iv / tag of the wrong length.  The CEK is wrapped with
     * that iv / tag, so it authenticates and only the length check rejects.
     */
    for (i = 0; i < 2; i++) {
        test_jwe_gcmkw_iv_len = i == 0 ? 11 : 0;
        test_jwe_gcmkw_tag_len = i == 1 ? 15 : 0;
        tok = test_jwe_build("A128GCMKW", "A128GCM", NULL, jwe_secret, 16,
                             NULL, pt, sizeof(pt) - 1, pool);
        test_jwe_gcmkw_iv_len = 0;
        test_jwe_gcmkw_tag_len = 0;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks16, pool, &out),
                      NGX_DECLINED);
    }

    /* GCMKW: header iv / tag must be present and authenticate the key */
    for (i = 0; i < sizeof(gcmkw_hdr) / sizeof(gcmkw_hdr[0]); i++) {
        test_jwe_hdr_override = gcmkw_hdr[i];
        tok = test_jwe_build("A128GCMKW", "A128GCM", NULL, jwe_secret, 16,
                             NULL, pt, sizeof(pt) - 1, pool);
        test_jwe_hdr_override = NULL;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks16, pool, &out),
                      NGX_DECLINED);
    }

    nxe_jwx_jwks_free(ks16);
    return 0;
}


TEST(jwe_same_kid_multiple_keys){
    static const u_char pt[] = "payload";
    static const u_char other[16] = { 0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
                                      0xa5, 0xa5, 0xa5, 0xa5, 0xa5, 0xa5,
                                      0xa5, 0xa5, 0xa5, 0xa5 };
    ngx_str_t good = test_jwk_oct(jwe_secret, 16, "k1", "A128KW", pool);
    ngx_str_t wrong = test_jwk_oct(other, 16, "k1", "A128KW", pool);
    ngx_str_t pair[2], doc, tok, out;
    nxe_jwx_jwks_t *ks;

    tok = test_jwe_build("A128KW", "A128GCM", "k1", jwe_secret, 16, NULL, pt,
                         sizeof(pt) - 1, pool);
    ASSERT(tok.len > 0);

    /* every key sharing the kid is tried, whichever order it appears in */
    pair[0] = wrong;
    pair[1] = good;
    doc = test_jwks_build(pair, 2, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 2);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    nxe_jwx_jwks_free(ks);

    pair[0] = good;
    pair[1] = wrong;
    doc = test_jwks_build(pair, 2, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), 2);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_OK);
    nxe_jwx_jwks_free(ks);

    pair[0] = wrong;
    pair[1] = wrong;
    doc = test_jwks_build(pair, 2, pool);
    ks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(ks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    nxe_jwx_jwks_free(ks);
    return 0;
}

#endif /* NXE_JWX_HAVE_HMAC */


TEST(jws_kid_match_pins_to_that_key){
    /*
     * kid-strict policy: when the kid matches a key but its signature
     * fails (here the token is signed with rsa_b but kid="a" maps to
     * rsa_a), the verifier MUST NOT fall back to other compatible
     * keys -- doing so would let an attacker who knows any key in
     * the keyset forge tokens for any kid.  The kid-less rsa_b key
     * could verify the signature on its own merits, but pass 1 has
     * already pinned us to kid="a".
     */
    EVP_PKEY *rsa_a, *rsa_b;
    ngx_str_t parts[2], doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    rsa_a = test_gen_rsa(2048); ASSERT(rsa_a != NULL);
    rsa_b = test_gen_rsa(2048); ASSERT(rsa_b != NULL);

    parts[0] = test_jwk_rsa(rsa_a, "a", "RS256", pool);
    parts[1] = test_jwk_rsa(rsa_b, NULL, "RS256", pool);
    doc = test_jwks_build(parts, 2, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_count(jwks), 2);

    signing = test_signing_input(
        "{\"alg\":\"RS256\",\"kid\":\"a\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_sign(rsa_b, "SHA256", 0, 0,
                            signing.data, signing.len,
                            &sig, &sig_len, pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"RS256\",\"kid\":\"a\"}",
                         "{\"sub\":\"alice\"}", sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(rsa_a);
    EVP_PKEY_free(rsa_b);
    return 0;
}

TEST(jws_kty_mismatch){
    /*
     * Token signed with RSA key, but JWKS contains only EC key.
     * Verification must fail (NGX_DECLINED, not NGX_OK).
     */
    EVP_PKEY *rsa, *ec;
    ngx_str_t jwk, doc, signing, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char *sig;
    size_t sig_len;

    rsa = test_gen_rsa(2048); ASSERT(rsa != NULL);
    ec = test_gen_ec(NID_X9_62_prime256v1); ASSERT(ec != NULL);

    jwk = test_jwk_ec(ec, "P-256", 32, "k1", "ES256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    signing = test_signing_input(
        "{\"alg\":\"RS256\",\"kid\":\"k1\"}",
        "{\"sub\":\"alice\"}", pool);
    ASSERT_EQ_INT(test_sign(rsa, "SHA256", 0, 0,
                            signing.data, signing.len,
                            &sig, &sig_len, pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"RS256\",\"kid\":\"k1\"}",
                         "{\"sub\":\"alice\"}", sig, sig_len, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(rsa);
    EVP_PKEY_free(ec);
    return 0;
}

TEST(jws_ec_curve_mismatch){
    /*
     * JWKS has only a P-384 key; token advertises ES256 (which
     * requires a P-256 key).  No signature attempt should succeed
     * (incompatible curve), so verify must return NGX_DECLINED.
     * The signature bytes can be arbitrary 64 bytes since the curve
     * filter rejects the key before any verification is attempted.
     */
    EVP_PKEY *p384;
    ngx_str_t jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char fake_sig[64];

    p384 = test_gen_ec(NID_secp384r1); ASSERT(p384 != NULL);
    jwk = test_jwk_ec(p384, "P-384", 48, "k1", "ES384", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    memset(fake_sig, 0xAB, sizeof(fake_sig));
    jwt = test_jwt_build("{\"alg\":\"ES256\",\"kid\":\"k1\"}",
                         "{\"sub\":\"alice\"}",
                         fake_sig, sizeof(fake_sig), pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(p384);
    return 0;
}

TEST(jws_es256_bad_sig_length){
    /*
     * ES256 verification rejects an R||S signature whose length is
     * not exactly 64 bytes.
     */
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    u_char short_sig[10] = {0};

    pkey = test_gen_ec(NID_X9_62_prime256v1); ASSERT(pkey != NULL);
    jwk = test_jwk_ec(pkey, "P-256", 32, "k1", "ES256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    jwt = test_jwt_build("{\"alg\":\"ES256\",\"kid\":\"k1\"}",
                         "{\"sub\":\"alice\"}",
                         short_sig, sizeof(short_sig), pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(jws_null_args){
    ngx_str_t jwt = ngx_string(FIXTURE_TOKEN_OK);
    nxe_jwx_token_t *t;

    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);

    ASSERT_EQ_INT(nxe_jwx_jws_verify(NULL, NULL, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, NULL, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, NULL, NULL), NGX_ERROR);
    return 0;
}


/* === nxe_jwx_jwks_verify_raw (detached signatures) === */

TEST(verify_raw_eddsa_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string(
        "\"@method\": GET\n\"@target-uri\": https://example.com/\n");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, NULL, &msg, &sig_s,
                                          pool), NGX_OK);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_eddsa_tampered){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string(
        "\"@method\": GET\n\"@target-uri\": https://example.com/\n");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig[0] ^= 0xff;
    sig_s.data = sig;
    sig_s.len = sig_len;

    ERR_clear_error();
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, NULL, &msg, &sig_s,
                                          pool), NGX_DECLINED);
    ASSERT(ERR_peek_error() == 0);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_unknown_keyid){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    ngx_str_t bogus = ngx_string("does-not-exist-as-a-thumbprint");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &bogus, NULL, &msg, &sig_s,
                                          pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_rsa_alg_omitted_declined){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    nxe_jwx_jwks_t *jwks;
    static const u_char dummy_sig[] = "x";

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    sig_s.data = (u_char *) dummy_sig;
    sig_s.len = sizeof(dummy_sig) - 1;

    /* RSA is ambiguous (RS/PS family, digest) without an explicit alg. */
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, NULL, &msg, &sig_s,
                                          pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_alg_key_mismatch_declined){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    ngx_str_t alg = ngx_string("EdDSA");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ec(NID_X9_62_prime256v1); ASSERT(pkey != NULL);
    jwk = test_jwk_ec(pkey, "P-256", 32, "k1", "ES256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 32, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    /* Key is EC/P-256, but caller asserts EdDSA -> incompatible. */
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, &alg, &msg, &sig_s,
                                          pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_ec_alg_omitted_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ec(NID_X9_62_prime256v1); ASSERT(pkey != NULL);
    jwk = test_jwk_ec(pkey, "P-256", 32, "k1", "ES256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 32, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    /* alg omitted: EC is unambiguous, so ES256 must be inferred from
     * the key's P-256 curve. */
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, NULL, &msg, &sig_s,
                                          pool), NGX_OK);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_rsa_alg_explicit_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    ngx_str_t alg = ngx_string("RS256");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_rsa(2048); ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    /* RSA is ambiguous without alg, but an explicit RS256 resolves it. */
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, &alg, &msg, &sig_s,
                                          pool), NGX_OK);

    EVP_PKEY_free(pkey);
    return 0;
}

#if (NXE_JWX_HAVE_HMAC)
TEST(verify_raw_hmac_alg_explicit_ok){
    static const u_char secret[] = "0123456789abcdef0123456789abcdef";
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    ngx_str_t alg = ngx_string("HS256");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    jwk = test_jwk_oct(secret, sizeof(secret) - 1, "k1", "HS256", pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(test_hmac_sign(secret, sizeof(secret) - 1, "SHA256",
                                 msg.data, msg.len, &sig, &sig_len,
                                 pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    /* oct is ambiguous without alg, but an explicit HS256 resolves it. */
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, &alg, &msg, &sig_s,
                                          pool), NGX_OK);

    return 0;
}
#endif

TEST(verify_raw_empty_signature_declined){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid;
    ngx_str_t msg = ngx_string("some signature base");
    ngx_str_t sig_s = ngx_null_string;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, NULL, &msg, &sig_s,
                                          pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_null_args){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(NULL, &keyid, NULL, &msg, &sig_s,
                                          pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, NULL, NULL, &msg, &sig_s,
                                          pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, NULL, NULL, &sig_s,
                                          pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, NULL, &msg, NULL,
                                          pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &keyid, NULL, &msg, &sig_s,
                                          NULL), NGX_ERROR);

    EVP_PKEY_free(pkey);
    return 0;
}


/* === nxe_jwx_jwks_verify_raw_by_kid (detached signatures, by "kid") === */

TEST(verifiers_reject_decryption_keyset){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, doc, sig_s;
    ngx_str_t kid = ngx_string("k1");
    ngx_str_t alg = ngx_string("RS256");
    ngx_str_t msg = ngx_string("detached message");
    nxe_jwx_jwks_t *sigks, *encks;
    ngx_str_t tp, input, jwt;
    nxe_jwx_token_t *token;
    u_char *sig;
    size_t sig_len;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, "k1", NULL, 1, pool);
    doc = test_jwks_build(&jwk, 1, pool);
    encks = nxe_jwx_jwks_parse_enc(&doc, pool);
    ASSERT(encks != NULL);

    jwk = test_jwk_rsa_private(pkey, "k1", NULL, 0, pool);
    doc = test_jwks_build(&jwk, 1, pool);
    sigks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(sigks != NULL);

    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(sigks, &kid, &alg, &msg,
                                                 &sig_s, pool), NGX_OK);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(encks, &kid, &alg, &msg,
                                                 &sig_s, pool),
                  NGX_DECLINED);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(sigks, 0, &tp), NGX_OK);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(sigks, &tp, &alg, &msg, &sig_s,
                                          pool), NGX_OK);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(encks, &tp, &alg, &msg, &sig_s,
                                          pool), NGX_DECLINED);

    input = test_signing_input("{\"alg\":\"RS256\",\"kid\":\"k1\"}",
                               "{}", pool);
    ASSERT_EQ_INT(test_sign(pkey, "SHA256", 0, 0, input.data, input.len,
                            &sig, &sig_len, pool), NGX_OK);
    jwt = test_jwt_build("{\"alg\":\"RS256\",\"kid\":\"k1\"}", "{}",
                         sig, sig_len, pool);
    token = nxe_jwx_decode(&jwt, pool);
    ASSERT(token != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(token, sigks, pool), NGX_OK);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(token, encks, pool), NGX_DECLINED);

    nxe_jwx_jwks_free(sigks);
    nxe_jwx_jwks_free(encks);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_by_kid_ok){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, sig_s;
    ngx_str_t kid = ngx_string("k1");
    ngx_str_t msg = ngx_string(
        "\"@method\": GET\n\"@target-uri\": https://example.com/\n");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL, &msg,
                                                 &sig_s, pool), NGX_OK);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_by_kid_tampered){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, sig_s;
    ngx_str_t kid = ngx_string("k1");
    ngx_str_t msg = ngx_string(
        "\"@method\": GET\n\"@target-uri\": https://example.com/\n");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig[0] ^= 0xff;
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL, &msg,
                                                 &sig_s, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_rsa_pss_key_rs_alg_declined){
    static const char *const digests[] = { "SHA256", "SHA384", "SHA512" };
    static const char *const rs[] = { "RS256", "RS384", "RS512" };
    static const char *const ps[] = { "PS256", "PS384", "PS512" };
    EVP_PKEY *pkey = test_gen_rsa_pss(2048);
    ngx_str_t pem, doc, rs_alg, ps_alg, sig_s;
    ngx_str_t kid = ngx_string("k");
    ngx_str_t msg = ngx_string("detached message");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;
    ngx_uint_t i;
#if (OPENSSL_VERSION_NUMBER >= 0x1010105fL)
    ngx_str_t tp;
#endif

    ASSERT(pkey != NULL);
    pem = test_pem_pubkey(pkey, pool);
    ASSERT(pem.len > 0);
    doc = make_keyval_doc(&pem, pool);
    ASSERT(doc.data != NULL);
    jwks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(jwks != NULL);
#if (OPENSSL_VERSION_NUMBER >= 0x1010105fL)
    /* older releases cannot export an RSA-PSS key, so it has no thumbprint */
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &tp), NGX_OK);
#endif

    for (i = 0; i < 3; i++) {
        /* a genuine PSS signature, so only the key family can refuse RS* */
        ASSERT_EQ_INT(test_sign(pkey, digests[i], 1, 0, msg.data, msg.len,
                                &sig, &sig_len, pool), NGX_OK);
        sig_s.data = sig;
        sig_s.len = sig_len;
        rs_alg.data = (u_char *) rs[i];
        rs_alg.len = 5;
        ps_alg.data = (u_char *) ps[i];
        ps_alg.len = 5;

        ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, &ps_alg,
                                                     &msg, &sig_s, pool),
                      NGX_OK);
        ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, &rs_alg,
                                                     &msg, &sig_s, pool),
                      NGX_DECLINED);
#if (OPENSSL_VERSION_NUMBER >= 0x1010105fL)
        ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &tp, &ps_alg, &msg,
                                              &sig_s, pool), NGX_OK);
        ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &tp, &rs_alg, &msg,
                                              &sig_s, pool), NGX_DECLINED);
#endif
    }

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_str_without_data){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, sig_s, tp;
    ngx_str_t kid = ngx_string("k1");
    ngx_str_t msg = ngx_string("message");
    ngx_str_t alg = { 5, NULL };
    ngx_str_t msg_no_data = { 7, NULL };
    ngx_str_t sig_no_data = { 64, NULL };
    /* same length as "k1" so that an unguarded lookup compares the bytes */
    ngx_str_t kid_no_data = { 2, NULL };
    ngx_str_t tp_no_data = { 0, NULL };
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &tp), NGX_OK);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;
    tp_no_data.len = tp.len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &tp, &alg, &msg, &sig_s,
                                          pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, &alg, &msg,
                                                 &sig_s, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &tp_no_data, NULL, &msg,
                                          &sig_s, pool), NGX_ERROR);

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &tp, NULL, &msg_no_data,
                                          &sig_s, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw(jwks, &tp, NULL, &msg,
                                          &sig_no_data, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL,
                                                 &msg_no_data, &sig_s, pool),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL, &msg,
                                                 &sig_no_data, pool),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid_no_data, NULL,
                                                 &msg, &sig_s, pool),
                  NGX_ERROR);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_by_kid_unknown_kid){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    ngx_str_t bogus = ngx_string("does-not-exist-as-a-kid");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &bogus, NULL, &msg,
                                                 &sig_s, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_by_kid_thumbprint_is_not_a_kid){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, keyid, sig_s;
    ngx_str_t msg = ngx_string("some signature base");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);
    ASSERT_EQ_INT(nxe_jwx_jwks_thumbprint(jwks, 0, &keyid), NGX_OK);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    /* The RFC 7638 thumbprint is not the raw "kid": looking it up via
     * the kid path must not match, keeping the two selectors disjoint. */
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &keyid, NULL, &msg,
                                                 &sig_s, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_by_kid_empty_signature_declined){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc;
    ngx_str_t kid = ngx_string("k1");
    ngx_str_t msg = ngx_string("some signature base");
    ngx_str_t sig_s = ngx_null_string;
    nxe_jwx_jwks_t *jwks;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL, &msg,
                                                 &sig_s, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_by_kid_null_args){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, sig_s;
    ngx_str_t kid = ngx_string("k1");
    ngx_str_t msg = ngx_string("some signature base");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey = test_gen_ed25519(); ASSERT(pkey != NULL);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", "EdDSA", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    ASSERT_EQ_INT(test_sign(pkey, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(NULL, &kid, NULL, &msg,
                                                 &sig_s, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, NULL, NULL, &msg,
                                                 &sig_s, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL, NULL,
                                                 &sig_s, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL, &msg,
                                                 NULL, pool), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL, &msg,
                                                 &sig_s, NULL), NGX_ERROR);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(verify_raw_by_kid_duplicate_kid_tries_all_matches){
    EVP_PKEY *pkey_a, *pkey_b;
    ngx_str_t parts[2], doc, sig_s;
    ngx_str_t kid = ngx_string("dup");
    ngx_str_t msg = ngx_string("some signature base");
    nxe_jwx_jwks_t *jwks;
    u_char *sig;
    size_t sig_len;

    pkey_a = test_gen_ed25519(); ASSERT(pkey_a != NULL);
    pkey_b = test_gen_ed25519(); ASSERT(pkey_b != NULL);

    parts[0] = test_jwk_okp(pkey_a, "Ed25519", 32, "dup", "EdDSA", pool);
    parts[1] = test_jwk_okp(pkey_b, "Ed25519", 32, "dup", "EdDSA", pool);
    doc = test_jwks_build(parts, 2, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    /* Only the second key (pkey_b) can verify this signature. */
    ASSERT_EQ_INT(test_sign(pkey_b, NULL, 0, 0, msg.data, msg.len,
                            &sig, &sig_len, pool), NGX_OK);
    sig_s.data = sig;
    sig_s.len = sig_len;

    ASSERT_EQ_INT(nxe_jwx_jwks_verify_raw_by_kid(jwks, &kid, NULL, &msg,
                                                 &sig_s, pool), NGX_OK);

    EVP_PKEY_free(pkey_a);
    EVP_PKEY_free(pkey_b);
    return 0;
}


/* === JWS issuing (nxe_jwx_encode) round-trips === */

/*
 * Encode `claims` with `alg`/`kid`/`key`, then decode the result and
 * verify it against `jwks_doc`.  Returns the nxe_jwx_jws_verify status
 * (NGX_OK on a successful round-trip), or a negative sentinel when an
 * earlier step fails so the caller's ASSERT pinpoints the stage.
 */
static int
encode_then_verify(ngx_pool_t *pool, const char *alg, const char *kid,
    const char *claims_json, const ngx_str_t *key, const ngx_str_t *jwks_doc)
{
    ngx_str_t alg_s, kid_s = { 0, NULL }, claims_s, out;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;

    alg_s.data = (u_char *) alg;
    alg_s.len = strlen(alg);
    claims_s.data = (u_char *) claims_json;
    claims_s.len = strlen(claims_json);
    if (kid != NULL) {
        kid_s.data = (u_char *) kid;
        kid_s.len = strlen(kid);
    }

    if (nxe_jwx_encode(pool, &alg_s, kid != NULL ? &kid_s : NULL,
                       &claims_s, key, &out) != NGX_OK)
    {
        return -1;
    }
    /* token-string contract: NUL-terminated just past out->len. */
    if (out.data == NULL || out.data[out.len] != '\0') {
        return -2;
    }
    t = nxe_jwx_decode(&out, pool);
    if (t == NULL) {
        return -3;
    }
    jwks = nxe_jwx_jwks_parse(jwks_doc, pool);
    if (jwks == NULL) {
        return -4;
    }
    return (int) nxe_jwx_jws_verify(t, jwks, pool);
}


TEST(encode_rs256_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t priv, jwk, doc;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);
    jwk = test_jwk_rsa(pkey, "k1", NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT_EQ_INT(encode_then_verify(pool, "RS256", "k1",
                                     "{\"sub\":\"alice\"}", &priv, &doc),
                  NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(encode_ps256_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t priv, jwk, doc;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);
    jwk = test_jwk_rsa(pkey, "k1", NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT_EQ_INT(encode_then_verify(pool, "PS256", "k1",
                                     "{\"sub\":\"bob\"}", &priv, &doc),
                  NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(encode_es256_roundtrip){
    EVP_PKEY *pkey = test_gen_ec(NID_X9_62_prime256v1);
    ngx_str_t priv, jwk, doc;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);
    jwk = test_jwk_ec(pkey, "P-256", 32, "k1", NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT_EQ_INT(encode_then_verify(pool, "ES256", "k1",
                                     "{\"sub\":\"carol\"}", &priv, &doc),
                  NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(encode_es384_roundtrip){
    EVP_PKEY *pkey = test_gen_ec(NID_secp384r1);
    ngx_str_t priv, jwk, doc;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);
    jwk = test_jwk_ec(pkey, "P-384", 48, "k1", NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT_EQ_INT(encode_then_verify(pool, "ES384", "k1",
                                     "{\"sub\":\"dave\"}", &priv, &doc),
                  NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(encode_eddsa_roundtrip){
    EVP_PKEY *pkey = test_gen_ed25519();
    ngx_str_t priv, jwk, doc;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);
    jwk = test_jwk_okp(pkey, "Ed25519", 32, "k1", NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT_EQ_INT(encode_then_verify(pool, "EdDSA", "k1",
                                     "{\"sub\":\"erin\"}", &priv, &doc),
                  NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

#if (NXE_JWX_HAVE_HMAC)
TEST(encode_hs256_roundtrip){
    static const u_char secret[] = "0123456789abcdef0123456789abcdef";
    ngx_str_t key, jwk, doc;

    key.data = (u_char *) secret;
    key.len = sizeof(secret) - 1;
    jwk = test_jwk_oct(secret, sizeof(secret) - 1, "k1", NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT_EQ_INT(encode_then_verify(pool, "HS256", "k1",
                                     "{\"sub\":\"frank\"}", &key, &doc),
                  NGX_OK);
    return 0;
}
#endif

TEST(encode_no_kid_roundtrip){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t priv, jwk, doc;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);
    /* kid-less JWK so the kid-less token verifies via pass 2. */
    jwk = test_jwk_rsa(pkey, NULL, NULL, pool);
    ASSERT(jwk.len > 0);
    doc = test_jwks_build(&jwk, 1, pool);
    ASSERT_EQ_INT(encode_then_verify(pool, "RS256", NULL,
                                     "{\"sub\":\"grace\"}", &priv, &doc),
                  NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

/* Header carries alg + typ + kid; payload survives verbatim. */
TEST(encode_header_and_payload){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t priv, alg_s, kid_s, claims_s, out;
    nxe_jwx_token_t *t;
    nxe_json_t *header;
    ngx_str_t typ, sub;
    const ngx_str_t *got;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);

    alg_s.data = (u_char *) "RS256"; alg_s.len = 5;
    kid_s.data = (u_char *) "my-key"; kid_s.len = 6;
    claims_s.data = (u_char *) "{\"sub\":\"alice\",\"cid\":\"web\"}";
    claims_s.len = strlen((char *) claims_s.data);

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, &kid_s, &claims_s, &priv, &out),
                  NGX_OK);

    t = nxe_jwx_decode(&out, pool);
    ASSERT(t != NULL);

    got = nxe_jwx_token_alg(t);
    ASSERT(got != NULL);
    ASSERT_STR_EQ(got, "RS256");

    got = nxe_jwx_token_kid(t);
    ASSERT(got != NULL);
    ASSERT_STR_EQ(got, "my-key");

    header = nxe_jwx_token_header(t);
    ASSERT(header != NULL);
    ASSERT_EQ_INT(nxe_jwx_claims_get_string(header, "typ", &typ), NGX_OK);
    ASSERT_STR_EQ(&typ, "JWT");

    ASSERT_EQ_INT(nxe_jwx_claims_get_string(nxe_jwx_token_payload(t),
                                            "sub", &sub), NGX_OK);
    ASSERT_STR_EQ(&sub, "alice");

    EVP_PKEY_free(pkey);
    return 0;
}

/* kid containing a JSON metacharacter is escaped, not injected. */
TEST(encode_kid_is_json_escaped){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t priv, alg_s, kid_s, claims_s, out;
    nxe_jwx_token_t *t;
    const ngx_str_t *got;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);

    alg_s.data = (u_char *) "RS256"; alg_s.len = 5;
    kid_s.data = (u_char *) "a\"b"; kid_s.len = 3;   /* embedded quote */
    claims_s.data = (u_char *) "{\"sub\":\"x\"}";
    claims_s.len = strlen((char *) claims_s.data);

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, &kid_s, &claims_s, &priv, &out),
                  NGX_OK);

    /* The header must still parse (escaping kept it well-formed) and the
     * kid round-trips with the literal quote intact. */
    t = nxe_jwx_decode(&out, pool);
    ASSERT(t != NULL);
    got = nxe_jwx_token_kid(t);
    ASSERT(got != NULL);
    ASSERT_STR_EQ(got, "a\"b");

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(encode_alg_none_rejected){
    ngx_str_t alg_s = ngx_string("none");
    ngx_str_t key = ngx_string("secret");
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    ngx_str_t out;

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &key, &out),
                  NGX_ERROR);
    return 0;
}

TEST(encode_alg_unknown_rejected){
    ngx_str_t alg_s = ngx_string("FOO");
    ngx_str_t key = ngx_string("secret");
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    ngx_str_t out;

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &key, &out),
                  NGX_ERROR);
    return 0;
}

/* RS256 with an EC private key -> family mismatch -> NGX_ERROR. */
TEST(encode_key_mismatch_rejected){
    EVP_PKEY *pkey = test_gen_ec(NID_X9_62_prime256v1);
    ngx_str_t priv, alg_s, claims, out;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);
    alg_s.data = (u_char *) "RS256"; alg_s.len = 5;
    claims.data = (u_char *) "{\"sub\":\"x\"}";
    claims.len = strlen((char *) claims.data);

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &priv, &out),
                  NGX_ERROR);
    EVP_PKEY_free(pkey);
    return 0;
}

/* An RSA-PSS key must not sign under an RS* header. */
TEST(encode_rsa_pss_key_family){
    EVP_PKEY *pkey = test_gen_rsa_pss(2048);
    ngx_str_t priv, out;
    ngx_str_t rs = ngx_string("RS256");
    ngx_str_t ps = ngx_string("PS256");
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &rs, NULL, &claims, &priv, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &ps, NULL, &claims, &priv, &out),
                  NGX_OK);
    EVP_PKEY_free(pkey);
    return 0;
}

TEST(encode_encrypted_pem_rejected){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t priv, out;
    ngx_str_t alg_s = ngx_string("RS256");
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    UI_METHOD *method;
    const UI_METHOD *old;
    ngx_int_t rc;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey_encrypted(pkey, TEST_PASSPHRASE, pool);
    ASSERT(priv.len > 0);

    method = count_prompts_begin(&old);
    ASSERT(method != NULL);
    ERR_clear_error();
    rc = nxe_jwx_encode(pool, &alg_s, NULL, &claims, &priv, &out);
    count_prompts_end(method, old);

    ASSERT_EQ_INT(rc, NGX_ERROR);
    ASSERT_EQ_INT(g_prompts, 0);
    ASSERT_EQ_INT(ERR_peek_error(), 0);
    EVP_PKEY_free(pkey);
    return 0;
}

/* ES256 expects prime256v1; a P-384 key is the wrong curve -> NGX_ERROR. */
TEST(encode_ec_curve_mismatch_rejected){
    EVP_PKEY *pkey = test_gen_ec(NID_secp384r1);
    ngx_str_t priv, alg_s, claims, out;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);
    alg_s.data = (u_char *) "ES256"; alg_s.len = 5;
    claims.data = (u_char *) "{\"sub\":\"x\"}";
    claims.len = strlen((char *) claims.data);

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &priv, &out),
                  NGX_ERROR);
    EVP_PKEY_free(pkey);
    return 0;
}

/* A bad PEM that is not a private key at all -> NGX_ERROR. */
TEST(encode_bad_pem_rejected){
    ngx_str_t alg_s = ngx_string("RS256");
    ngx_str_t key = ngx_string("-----BEGIN PRIVATE KEY-----\nnot-base64\n"
                               "-----END PRIVATE KEY-----\n");
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    ngx_str_t out;

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &key, &out),
                  NGX_ERROR);
    return 0;
}

TEST(encode_claims_not_object_rejected){
    ngx_str_t alg_s = ngx_string("HS256");
    ngx_str_t key = ngx_string("0123456789abcdef0123456789abcdef");
    ngx_str_t out;
    ngx_str_t s_claims = ngx_string("\"hello\"");
    ngx_str_t a_claims = ngx_string("[1,2,3]");

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &s_claims, &key, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &a_claims, &key, &out),
                  NGX_ERROR);
    return 0;
}

TEST(encode_claims_invalid_json_rejected){
    ngx_str_t alg_s = ngx_string("HS256");
    ngx_str_t key = ngx_string("0123456789abcdef0123456789abcdef");
    ngx_str_t claims = ngx_string("{bad");
    ngx_str_t out;

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &key, &out),
                  NGX_ERROR);
    return 0;
}

/*
 * A kid large enough that the base64url-encoded header segment exceeds
 * NXE_JWX_MAX_JWT_HEADER must be rejected, mirroring the decode side's
 * per-segment cap (otherwise the issued token would be undecodable).
 */
TEST(encode_oversized_header_rejected){
    ngx_str_t alg_s = ngx_string("HS256");
    ngx_str_t key = ngx_string("0123456789abcdef0123456789abcdef");
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    ngx_str_t kid, out;

    /* 6500 ASCII bytes -> header JSON ~6.5 KiB -> base64url > 8 KiB. */
    kid.len = 6500;
    kid.data = ngx_pnalloc(pool, kid.len);
    ASSERT(kid.data != NULL);
    ngx_memset(kid.data, 'a', kid.len);

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, &kid, &claims, &key, &out),
                  NGX_ERROR);
    ASSERT(out.data == NULL && out.len == 0);
    return 0;
}

/*
 * A kid + claims combination where each individual cap (header segment,
 * raw claims) passes but the assembled compact token exceeds
 * NXE_JWX_MAX_JWT_SIZE must be rejected before emission.
 */
TEST(encode_oversized_token_rejected){
    ngx_str_t alg_s = ngx_string("HS256");
    ngx_str_t key = ngx_string("0123456789abcdef0123456789abcdef");
    ngx_str_t kid, claims, out;
    u_char *p;

    /* Header base64url ~8 KiB, under the 8 KiB segment cap. */
    kid.len = 6000;
    kid.data = ngx_pnalloc(pool, kid.len);
    ASSERT(kid.data != NULL);
    ngx_memset(kid.data, 'a', kid.len);

    /*
     * claims {"x":"aaa..."} ~7 KiB raw, under the 16 KiB claims cap, but
     * header + payload + signature together exceed 16 KiB.
     */
    claims.len = 7008;
    claims.data = ngx_pnalloc(pool, claims.len);
    ASSERT(claims.data != NULL);
    p = claims.data;
    ngx_memcpy(p, "{\"x\":\"", 6); p += 6;
    ngx_memset(p, 'a', claims.len - 8); p += claims.len - 8;
    ngx_memcpy(p, "\"}", 2);

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, &kid, &claims, &key, &out),
                  NGX_ERROR);
    ASSERT(out.data == NULL && out.len == 0);
    return 0;
}

TEST(encode_rsa_modulus_below_min_rejected){
    static const char *algs[] = { "RS256", "PS256" };
    /* primes with the top two bits set give a modulus of exactly 2047 bits */
    EVP_PKEY *pkey = test_gen_rsa_from_primes(1024, 1023);
    EVP_PKEY *control = test_gen_rsa_from_primes(1024, 1024);
    ngx_str_t priv, control_priv, alg_s, out;
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    size_t i;

    ASSERT(pkey != NULL && control != NULL);
    ASSERT_EQ_INT(EVP_PKEY_bits(pkey), 2047);
    priv = test_pem_privkey(pkey, pool);
    control_priv = test_pem_privkey(control, pool);
    ASSERT(priv.len > 0 && control_priv.len > 0);

    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        alg_s.data = (u_char *) algs[i];
        alg_s.len = strlen(algs[i]);
        /* the same construction signs at 2048 bits, so only size differs */
        ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims,
                                     &control_priv, &out), NGX_OK);
        ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &priv, &out),
                      NGX_ERROR);
        ASSERT(out.data == NULL && out.len == 0);
    }

    EVP_PKEY_free(pkey);
    EVP_PKEY_free(control);
    return 0;
}

TEST(encode_rsa_long_exponent_rejected){
    static const char *algs[] = { "RS256", "PS256" };
    EVP_PKEY *pkey = test_gen_rsa_long_exponent(2048);
    ngx_str_t priv, alg_s, out;
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    size_t i;

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);

    for (i = 0; i < sizeof(algs) / sizeof(algs[0]); i++) {
        alg_s.data = (u_char *) algs[i];
        alg_s.len = strlen(algs[i]);
        ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &priv, &out),
                      NGX_ERROR);
        ASSERT(out.data == NULL && out.len == 0);
    }

    EVP_PKEY_free(pkey);
    return 0;
}

#if (NXE_JWX_HAVE_HMAC)
TEST(encode_hmac_key_length){
    static const struct {
        const char *alg;
        size_t      min;
    } cases[] = { { "HS256", 32 }, { "HS384", 48 }, { "HS512", 64 } };
    u_char secret[64];
    ngx_str_t key, alg_s, out;
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    size_t i;

    ngx_memset(secret, 'k', sizeof(secret));
    key.data = secret;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        alg_s.data = (u_char *) cases[i].alg;
        alg_s.len = strlen(cases[i].alg);

        key.len = cases[i].min - 1;
        ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &key, &out),
                      NGX_ERROR);
        ASSERT(out.data == NULL && out.len == 0);

        key.len = cases[i].min;
        ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &key, &out),
                      NGX_OK);
    }

    return 0;
}

TEST(encode_hmac_pem_key_rejected){
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t priv, out;
    ngx_str_t alg_s = ngx_string("HS256");
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    ngx_str_t pub = ngx_string("-----BEGIN PUBLIC KEY-----\n"
                               "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n"
                               "-----END PUBLIC KEY-----\n");
    ngx_str_t preceded = ngx_string("Bag Attributes\n"
                                    "-----BEGIN CERTIFICATE-----\n"
                                    "MIIBszCCAVmgAwIBAgIUQ\n");

    ASSERT(pkey != NULL);
    priv = test_pem_privkey(pkey, pool);
    ASSERT(priv.len > 0);

    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &priv, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &pub, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &preceded, &out),
                  NGX_ERROR);
    ASSERT(out.data == NULL && out.len == 0);

    EVP_PKEY_free(pkey);
    return 0;
}
#endif

TEST(jwe_null_args_error){
    ngx_str_t tok = ngx_string("a.b.c.d.e");
    ngx_str_t no_data = { 4, NULL };
    ngx_str_t empty = { 0, NULL };
    ngx_str_t out;
    nxe_jwx_token_t *jwt;
    nxe_jwx_jwks_t *ks;
    EVP_PKEY *pkey = test_gen_rsa(2048);

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, NULL);
    ASSERT(ks != NULL);

    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(NULL, ks, pool, &out), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, NULL, pool, &out), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, NULL, &out), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, NULL), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&no_data, ks, pool, &out), NGX_ERROR);

    ASSERT_EQ_INT(nxe_jwx_jwe_decode(NULL, ks, pool, &jwt, NULL), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, NULL, pool, &jwt, NULL), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, NULL, &jwt, NULL), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, NULL, NULL), NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&no_data, ks, pool, &jwt, NULL),
                  NGX_ERROR);

    /* stale outputs must not survive an argument error */
    out = tok;
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(NULL, ks, pool, &out), NGX_ERROR);
    ASSERT(out.data == NULL && out.len == 0);

    out = tok;
    jwt = (nxe_jwx_token_t *) &tok;
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(NULL, ks, pool, &jwt, &out), NGX_ERROR);
    ASSERT(jwt == NULL);
    ASSERT(out.data == NULL && out.len == 0);

    out = tok;
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, NULL, &out), NGX_ERROR);
    ASSERT(out.data == NULL && out.len == 0);

    /* an aliased input is checked as it was before the output was cleared */
    out = no_data;
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&out, ks, pool, &out), NGX_ERROR);
    ASSERT(out.data == NULL && out.len == 0);

    out = no_data;
    jwt = (nxe_jwx_token_t *) &tok;
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&out, ks, pool, &jwt, &out), NGX_ERROR);
    ASSERT(jwt == NULL);
    ASSERT(out.data == NULL && out.len == 0);

    /* a declined token leaves no stale output either */
    out = tok;
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out), NGX_DECLINED);
    ASSERT(out.data == NULL && out.len == 0);

    out = tok;
    jwt = (nxe_jwx_token_t *) &tok;
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, pool, &jwt, &out),
                  NGX_DECLINED);
    ASSERT(jwt == NULL);
    ASSERT(out.data == NULL && out.len == 0);

    /* an empty token is malformed input, not a caller error */
    ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&empty, ks, pool, &out), NGX_DECLINED);
    ASSERT_EQ_INT(nxe_jwx_jwe_decode(&empty, ks, pool, &jwt, NULL),
                  NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}

TEST(encode_null_args_rejected){
    ngx_str_t alg_s = ngx_string("HS256");
    ngx_str_t key = ngx_string("0123456789abcdef0123456789abcdef");
    ngx_str_t claims = ngx_string("{\"sub\":\"x\"}");
    ngx_str_t empty = { 0, NULL };
    ngx_str_t rs = ngx_string("RS256");
    ngx_str_t alg_no_data = { 4, NULL };
    ngx_str_t key_no_data = { 32, NULL };
    ngx_str_t kid_no_data = { 2, NULL };
    ngx_str_t out;

    /* nxe-json would refuse this too, so only the result is checked */
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, &kid_no_data, &claims, &key,
                                 &out),
                  NGX_ERROR);

    /* a refusal after the argument check leaves no stale output either */
    out = claims;
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &rs, NULL, &claims, &key, &out),
                  NGX_ERROR);
    ASSERT(out.data == NULL && out.len == 0);

    /* nor does a refusal by the argument check */
    out = claims;
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, NULL, &out),
                  NGX_ERROR);
    ASSERT(out.data == NULL && out.len == 0);

    ASSERT_EQ_INT(nxe_jwx_encode(NULL, &alg_s, NULL, &claims, &key, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, NULL, NULL, &claims, &key, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, NULL, &key, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, NULL, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &key, NULL),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &empty, NULL, &claims, &key, &out),
                  NGX_ERROR);
    /* len 4 makes an unguarded alg reach the "none" comparison */
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_no_data, NULL, &claims, &key,
                                 &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &key_no_data,
                                 &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &rs, NULL, &claims, &key_no_data,
                                 &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &empty, &key, &out),
                  NGX_ERROR);
    ASSERT_EQ_INT(nxe_jwx_encode(pool, &alg_s, NULL, &claims, &empty, &out),
                  NGX_ERROR);
    return 0;
}


/* === Key purpose and field strictness === */

static ngx_str_t
jwk_add(ngx_str_t jwk, const char *member, ngx_pool_t *pool)
{
    ngx_str_t out = { 0, NULL };
    size_t size = jwk.len + strlen(member) + 2;

    out.data = ngx_pnalloc(pool, size);
    if (jwk.len == 0 || out.data == NULL) {
        return out;
    }
    out.len = (size_t) snprintf((char *) out.data, size, "%.*s,%s}",
                                (int) (jwk.len - 1), (char *) jwk.data,
                                member);
    return out;
}


/* number of keys kept from [sibling, jwk + member]; the sibling always is */
static int
count_with(ngx_str_t sibling, ngx_str_t jwk, const char *member, int enc,
    ngx_pool_t *pool)
{
    ngx_str_t pair[2], doc;
    nxe_jwx_jwks_t *ks;
    int n;

    pair[0] = sibling;
    pair[1] = jwk_add(jwk, member, pool);
    doc = test_jwks_build(pair, 2, pool);
    ks = enc ? nxe_jwx_jwks_parse_enc(&doc, pool)
             : nxe_jwx_jwks_parse(&doc, pool);
    if (ks == NULL) {
        return -1;
    }
    n = (int) nxe_jwx_jwks_count(ks);
    nxe_jwx_jwks_free(ks);
    return n;
}


static int
check_members(ngx_str_t sibling, ngx_str_t jwk, const char *const *members,
    int enc, int expected, ngx_pool_t *pool)
{
    for (; *members != NULL; members++) {
        if (count_with(sibling, jwk, *members, enc, pool) != expected) {
            fprintf(stderr, "  member: %s\n", *members);
            return -1;
        }
    }
    return 0;
}


TEST(jwks_sig_excludes_jwe_alg){
    static const char *const skipped[] = {
        "\"alg\":\"RSA-OAEP\"", "\"alg\":\"RSA-OAEP-256\"",
        "\"alg\":\"RSA-OAEP-384\"", "\"alg\":\"RSA-OAEP-512\"",
        "\"alg\":\"dir\"", "\"alg\":\"A128KW\"", "\"alg\":\"A192KW\"",
        "\"alg\":\"A256KW\"", "\"alg\":\"A128GCMKW\"",
        "\"alg\":\"A192GCMKW\"", "\"alg\":\"A256GCMKW\"",
        "\"alg\":\"A128GCM\"", "\"alg\":\"A192GCM\"",
        "\"alg\":\"A256GCM\"", "\"alg\":\"A128CBC-HS256\"",
        "\"alg\":\"A192CBC-HS384\"", "\"alg\":\"A256CBC-HS512\"",
        "\"alg\":\"RSA1_5\"", "\"alg\":\"ECDH-ES\"",
        "\"alg\":\"ECDH-ES+A128KW\"", "\"alg\":\"ECDH-ES+A192KW\"",
        "\"alg\":\"ECDH-ES+A256KW\"", "\"alg\":\"PBES2-HS256+A128KW\"",
        "\"alg\":\"PBES2-HS384+A192KW\"",
        "\"alg\":\"PBES2-HS512+A256KW\"", NULL
    };
    static const char *const kept[] = {
        "\"alg\":\"RS256\"", "\"alg\":\"unknown\"", NULL
    };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, NULL, NULL, pool);
    ASSERT(check_members(jwk, jwk, skipped, 0, 1, pool) == 0);
    ASSERT(check_members(jwk, jwk, kept, 0, 2, pool) == 0);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_enc_rsa_requires_oaep_alg){
    static const char *const skipped[] = {
        "\"alg\":\"RS256\"", "\"alg\":\"dir\"", "\"alg\":\"A128GCM\"",
        "\"alg\":\"RSA1_5\"", "\"alg\":\"unknown\"", NULL
    };
    static const char *const kept[] = {
        "\"alg\":\"RSA-OAEP\"", "\"alg\":\"RSA-OAEP-512\"", NULL
    };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa_private(pkey, NULL, NULL, 1, pool);
    ASSERT(check_members(jwk, jwk, skipped, 1, 1, pool) == 0);
    ASSERT(check_members(jwk, jwk, kept, 1, 2, pool) == 0);
    EVP_PKEY_free(pkey);
    return 0;
}


#if (NXE_JWX_HAVE_HMAC)
TEST(jwks_enc_oct_requires_jwe_alg){
    static const char *const skipped[] = {
        "\"alg\":\"HS256\"", "\"alg\":\"RSA-OAEP\"", "\"alg\":\"unknown\"",
        NULL
    };
    static const char *const kept[] = {
        "\"alg\":\"dir\"", "\"alg\":\"A128KW\"", "\"alg\":\"A128GCMKW\"",
        "\"alg\":\"A128GCM\"", NULL
    };
    ngx_str_t sibling, jwk;

    sibling = test_jwk_oct(jwe_secret, 16, NULL, "dir", pool);
    jwk = test_jwk_oct(jwe_secret, 16, NULL, NULL, pool);
    ASSERT(check_members(sibling, jwk, skipped, 1, 1, pool) == 0);
    ASSERT(check_members(sibling, jwk, kept, 1, 2, pool) == 0);
    return 0;
}
#endif


TEST(jwks_key_ops){
    static const char *const sig_skipped[] = {
        "\"key_ops\":[\"sign\"]", "\"key_ops\":[\"decrypt\"]",
        "\"key_ops\":[]", "\"key_ops\":\"verify\"", "\"key_ops\":null",
        "\"key_ops\":[\"verify\",1]",
        "\"use\":\"enc\",\"key_ops\":[\"verify\"]",
        "\"use\":\"sig\",\"key_ops\":[\"sign\"]", NULL
    };
    static const char *const sig_kept[] = {
        "\"key_ops\":[\"verify\"]", "\"key_ops\":[\"sign\",\"verify\"]",
        NULL
    };
    static const char *const enc_skipped[] = {
        "\"key_ops\":[\"verify\"]", "\"key_ops\":[\"encrypt\",\"wrapKey\"]",
        "\"key_ops\":[]", "\"use\":\"sig\",\"key_ops\":[\"decrypt\"]", NULL
    };
    static const char *const enc_kept[] = {
        "\"key_ops\":[\"decrypt\"]", "\"key_ops\":[\"unwrapKey\"]", NULL
    };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t pub, priv;

    ASSERT(pkey != NULL);
    pub = test_jwk_rsa(pkey, NULL, NULL, pool);
    priv = test_jwk_rsa_private(pkey, NULL, NULL, 1, pool);
    ASSERT(check_members(pub, pub, sig_skipped, 0, 1, pool) == 0);
    ASSERT(check_members(pub, pub, sig_kept, 0, 2, pool) == 0);
    ASSERT(check_members(priv, priv, enc_skipped, 1, 1, pool) == 0);
    ASSERT(check_members(priv, priv, enc_kept, 1, 2, pool) == 0);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_use){
    static const char *const sig_skipped[] = {
        "\"use\":\"enc\"", "\"use\":\"SIG\"", "\"use\":\"foo\"",
        "\"use\":\"\"", "\"use\":7", "\"use\":null", "\"use\":[\"sig\"]",
        NULL
    };
    static const char *const sig_kept[] = { "\"use\":\"sig\"", NULL };
    static const char *const enc_skipped[] = {
        "\"use\":\"sig\"", "\"use\":\"ENC\"", "\"use\":\"foo\"",
        "\"use\":\"\"", "\"use\":7", "\"use\":null", "\"use\":[\"enc\"]",
        NULL
    };
    static const char *const enc_kept[] = { "\"use\":\"enc\"", NULL };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t pub, priv;

    ASSERT(pkey != NULL);
    pub = test_jwk_rsa(pkey, NULL, NULL, pool);
    priv = test_jwk_rsa_private(pkey, NULL, NULL, 1, pool);
    ASSERT(check_members(pub, pub, sig_skipped, 0, 1, pool) == 0);
    ASSERT(check_members(pub, pub, sig_kept, 0, 2, pool) == 0);
    ASSERT(check_members(priv, priv, enc_skipped, 1, 1, pool) == 0);
    ASSERT(check_members(priv, priv, enc_kept, 1, 2, pool) == 0);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_invalid_kid_alg_skipped){
    static const char *const skipped[] = {
        "\"kid\":7", "\"kid\":null", "\"kid\":[\"a\"]", "\"alg\":7",
        "\"alg\":null", "\"alg\":\"\"", NULL
    };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t pub, priv;

    ASSERT(pkey != NULL);
    pub = test_jwk_rsa(pkey, NULL, NULL, pool);
    priv = test_jwk_rsa_private(pkey, NULL, NULL, 1, pool);
    ASSERT(check_members(pub, pub, skipped, 0, 1, pool) == 0);
    ASSERT(check_members(priv, priv, skipped, 1, 1, pool) == 0);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jws_verify_invalid_token_kid_declined){
    static const char *const headers[] = {
        "{\"alg\":\"RS256\"}", "{\"alg\":\"RS256\",\"kid\":\"k1\"}",
        "{\"alg\":\"RS256\",\"kid\":\"\"}", "{\"alg\":\"RS256\",\"kid\":7}",
        "{\"alg\":\"RS256\",\"kid\":null}"
    };
    static const ngx_int_t expected[] = {
        NGX_OK, NGX_OK, NGX_DECLINED, NGX_DECLINED, NGX_DECLINED
    };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    ngx_uint_t i;

    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    for (i = 0; i < 5; i++) {
        ASSERT(make_signed_token(&jwt, headers[i], "{}", pkey, "SHA256", 0,
                                 0, pool) == NGX_OK);
        /* decoding stays lenient; only verification refuses */
        t = nxe_jwx_decode(&jwt, pool);
        ASSERT(t != NULL);
        ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), expected[i]);
    }

    EVP_PKEY_free(pkey);
    return 0;
}


#if (NXE_JWX_HAVE_HMAC)
TEST(jwe_invalid_token_kid_declined){
    static const char *const headers[] = {
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"kid\":\"k1\"}",
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"kid\":\"\"}",
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"kid\":7}",
        "{\"alg\":\"dir\",\"enc\":\"A128GCM\",\"kid\":null}"
    };
    static const u_char pt[] = "x";
    nxe_jwx_jwks_t *ks;
    ngx_str_t tok, out;
    ngx_uint_t i;

    ks = jwe_oct_keyset(pool, jwe_secret, 16, "k1", "dir");
    ASSERT(ks != NULL);
    for (i = 0; i < 4; i++) {
        test_jwe_hdr_override = headers[i];
        tok = test_jwe_build("dir", "A128GCM", NULL, jwe_secret, 16, NULL,
                             pt, 1, pool);
        test_jwe_hdr_override = NULL;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      i == 0 ? NGX_OK : NGX_DECLINED);
    }
    nxe_jwx_jwks_free(ks);
    return 0;
}
#endif


TEST(jwe_rsa_invalid_token_kid_declined){
    static const char *const headers[] = {
        "{\"alg\":\"RSA-OAEP\",\"enc\":\"A128GCM\",\"kid\":\"k1\"}",
        "{\"alg\":\"RSA-OAEP\",\"enc\":\"A128GCM\",\"kid\":\"\"}",
        "{\"alg\":\"RSA-OAEP\",\"enc\":\"A128GCM\",\"kid\":7}",
        "{\"alg\":\"RSA-OAEP\",\"enc\":\"A128GCM\",\"kid\":null}"
    };
    static const u_char pt[] = "x";
    EVP_PKEY *pkey = test_gen_rsa(2048);
    nxe_jwx_jwks_t *ks;
    ngx_str_t tok, out;
    ngx_uint_t i;

    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, "k1");
    ASSERT(ks != NULL);
    for (i = 0; i < 4; i++) {
        test_jwe_hdr_override = headers[i];
        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey,
                             pt, 1, pool);
        test_jwe_hdr_override = NULL;
        ASSERT(tok.len > 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, pool, &out),
                      i == 0 ? NGX_OK : NGX_DECLINED);
    }
    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(jwks_rsa_invalid_exponent_skipped){
    /*
     * 1, 2, 65536, a value wider than the modulus and the smallest odd
     * value over 64 bits are skipped; 3 and the largest 64-bit value stay
     */
    static const u_char e1[] = { 1 }, e2[] = { 2 }, ee[] = { 1, 0, 0 };
    static const u_char e3[] = { 3 };
    static const u_char e65[] = { 1, 0, 0, 0, 0, 0, 0, 0, 1 };
    static const u_char e64[] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    };
    u_char n[256], big[257];
    const u_char *e[] = { e1, e2, ee, big, e65, e3, e64 };
    const size_t elen[] = {
        1, 1, 3, sizeof(big), sizeof(e65), 1, sizeof(e64)
    };
    EVP_PKEY *pkey = test_gen_rsa(2048);
    ngx_str_t good, jwk, pair[2], doc, n_b64, e_b64;
    nxe_jwx_jwks_t *ks;
    ngx_uint_t i;

    ASSERT(pkey != NULL);
    good = test_jwk_rsa(pkey, NULL, NULL, pool);
    memset(n, 0xff, sizeof(n));
    memset(big, 0xff, sizeof(big));
    n_b64 = test_b64url(n, sizeof(n), pool);

    for (i = 0; i < 7; i++) {
        e_b64 = test_b64url(e[i], elen[i], pool);
        jwk.data = ngx_pnalloc(pool, n_b64.len + e_b64.len + 64);
        ASSERT(jwk.data != NULL);
        jwk.len = (size_t) sprintf((char *) jwk.data,
                                   "{\"kty\":\"RSA\",\"n\":\"%.*s\","
                                   "\"e\":\"%.*s\"}",
                                   (int) n_b64.len, n_b64.data,
                                   (int) e_b64.len, e_b64.data);
        pair[0] = good;
        pair[1] = jwk;
        doc = test_jwks_build(pair, 2, pool);
        ks = nxe_jwx_jwks_parse(&doc, pool);
        ASSERT(ks != NULL);
        ASSERT_EQ_INT(nxe_jwx_jwks_count(ks), i >= 5 ? 2 : 1);
        nxe_jwx_jwks_free(ks);
    }
    EVP_PKEY_free(pkey);
    return 0;
}


/* SubjectPublicKeyInfo of a 2048-bit RSA key with a one-byte exponent */
static ngx_str_t
rsa_pem_with_exponent(u_char e, ngx_pool_t *pool)
{
    static const u_char head[] = {
        0x30, 0x82, 0x01, 0x20, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48,
        0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01,
        0x0d, 0x00, 0x30, 0x82, 0x01, 0x08, 0x02, 0x82, 0x01, 0x01, 0x00
    };
    u_char der[sizeof(head) + 256 + 3], *p;
    ngx_str_t pem = { 0, NULL };
    BIO *bio;
    char *data;
    long len;

    memcpy(der, head, sizeof(head));
    p = der + sizeof(head);
    memset(p, 0xff, 256);
    p += 256;
    *p++ = 0x02;
    *p++ = 0x01;
    *p = e;

    bio = BIO_new(BIO_s_mem());
    if (bio == NULL
        || PEM_write_bio(bio, "PUBLIC KEY", "", der, sizeof(der)) <= 0)
    {
        BIO_free(bio);
        return pem;
    }
    len = BIO_get_mem_data(bio, &data);
    pem.data = ngx_pnalloc(pool, (size_t) len);
    if (pem.data != NULL) {
        memcpy(pem.data, data, (size_t) len);
        pem.len = (size_t) len;
    }
    BIO_free(bio);
    return pem;
}


TEST(jwks_keyval_rsa_invalid_exponent_rejected){
    ngx_str_t pem, doc;
    nxe_jwx_jwks_t *ks;

    pem = rsa_pem_with_exponent(3, pool);
    ASSERT(pem.len > 0);
    doc = make_keyval_doc(&pem, pool);
    ks = nxe_jwx_jwks_parse_keyval(&doc, pool);
    ASSERT(ks != NULL);
    nxe_jwx_jwks_free(ks);

    pem = rsa_pem_with_exponent(1, pool);
    doc = make_keyval_doc(&pem, pool);
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);

    pem = rsa_pem_with_exponent(2, pool);
    doc = make_keyval_doc(&pem, pool);
    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}


/* === log values === */

TEST(log_value_escapes_unsafe_bytes){
    u_char buf[NXE_JWX_LOG_VALUE_SIZE];
    ngx_str_t in = ngx_string("a ~\r\n\0\x1f\x7f\x80\xe2\x80\xa8\xff\"\\");
    ngx_str_t out = nxe_jwx_log_value(buf, &in);

    (void) pool;
    ASSERT_STR_EQ(&out, "a ~\\x0D\\x0A\\x00\\x1F\\x7F\\x80"
                  "\\xE2\\x80\\xA8\\xFF\\x22\\x5C");
    return 0;
}


TEST(log_value_truncates_long_input){
    u_char buf[NXE_JWX_LOG_VALUE_SIZE];
    u_char data[NXE_JWX_LOG_VALUE_MAX + 1];
    ngx_str_t in, out;

    (void) pool;
    memset(data, 0x01, sizeof(data));
    in.data = data;

    in.len = NXE_JWX_LOG_VALUE_MAX;
    out = nxe_jwx_log_value(buf, &in);
    ASSERT_EQ_INT(out.len, NXE_JWX_LOG_VALUE_MAX * 4);

    in.len = NXE_JWX_LOG_VALUE_MAX + 1;
    out = nxe_jwx_log_value(buf, &in);
    ASSERT_EQ_INT(out.len, NXE_JWX_LOG_VALUE_SIZE);
    ASSERT(memcmp(out.data + out.len - 3, "...", 3) == 0);
    return 0;
}


TEST(log_value_empty){
    u_char buf[NXE_JWX_LOG_VALUE_SIZE];
    ngx_str_t in = ngx_null_string;
    ngx_str_t out = nxe_jwx_log_value(buf, &in);

    (void) pool;
    ASSERT_EQ_INT(out.len, 0);
    return 0;
}


/*
 * The verbose test log cannot format %V, so these only drive the escaping
 * through real call sites (for ASan) and check the outcome.
 */
#define LONG_LOG_VALUE                                                        \
        "\\r\\n0123456789012345678901234567890123456789012345678901234567890123"


TEST(log_value_jws_hostile_alg){
    EVP_PKEY *pkey;
    ngx_str_t jwk, doc, jwt;
    nxe_jwx_jwks_t *jwks;
    nxe_jwx_token_t *t;
    static const u_char fake[] = "AAAA";

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    jwk = test_jwk_rsa(pkey, "k1", "RS256", pool);
    doc = test_jwks_build(&jwk, 1, pool);
    jwks = nxe_jwx_jwks_parse(&doc, pool);
    ASSERT(jwks != NULL);

    jwt = test_jwt_build("{\"alg\":\"" LONG_LOG_VALUE "\"}",
                         "{\"sub\":\"alice\"}",
                         fake, sizeof(fake) - 1, pool);
    t = nxe_jwx_decode(&jwt, pool);
    ASSERT(t != NULL);
    ASSERT_EQ_INT(nxe_jwx_jws_verify(t, jwks, pool), NGX_DECLINED);

    EVP_PKEY_free(pkey);
    return 0;
}


TEST(log_value_keyval_hostile_kid){
    ngx_str_t doc = ngx_string("{\"" LONG_LOG_VALUE "\":\"not a PEM\"}");

    ASSERT(nxe_jwx_jwks_parse_keyval(&doc, pool) == NULL);
    return 0;
}


/* === JSON parse failure logs === */

#define LOG_MARKER  "s3cr3tMARKER"

/* truncated inside a string: jansson quotes the input in its error text */
#define BROKEN_JSON  "{\"k\":\"" LOG_MARKER

/* exceeds NXE_JSON_MAX_DEPTH: rejected after a successful parse */
#define DEEP_JSON  "{\"a\":[[[[[[[[[[[[1]]]]]]]]]]]]}"


typedef struct {
    ngx_log_t   log;
    ngx_pool_t *pool;
    char        text[4096];
} log_capture_t;


static int
log_capture_start(log_capture_t *c)
{
    memset(c, 0, sizeof(*c));
    c->log.log_level = NGX_LOG_DEBUG;
    c->log.stream = tmpfile();
    if (c->log.stream == NULL) {
        return -1;
    }
    c->pool = ngx_create_pool(0, &c->log);
    return c->pool != NULL ? 0 : -1;
}


/* Read back what was logged and release the pool. */
static void
log_capture_stop(log_capture_t *c)
{
    size_t n;

    ngx_destroy_pool(c->pool);
    rewind(c->log.stream);
    n = fread(c->text, 1, sizeof(c->text) - 1, c->log.stream);
    c->text[n] = '\0';
    fclose(c->log.stream);
}


static int
log_capture_is_clean(const log_capture_t *c)
{
    return strstr(c->text, "nxe_json") == NULL
           && strstr(c->text, LOG_MARKER) == NULL;
}


TEST(parse_log_decode){
    static const struct {
        const char *header;
        const char *payload;
        const char *expected;
    } cases[] = {
        { BROKEN_JSON,         "{}",        "failed to parse header"  },
        { DEEP_JSON,           "{}",        "failed to parse header"  },
        { "{\"alg\":\"RS256\"}", BROKEN_JSON, "failed to parse payload" },
        { "{\"alg\":\"RS256\"}", DEEP_JSON,   "failed to parse payload" }
    };
    static const u_char sig[] = "AAAA";
    log_capture_t c;
    ngx_str_t jwt;
    ngx_uint_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        jwt = test_jwt_build(cases[i].header, cases[i].payload,
                             sig, sizeof(sig) - 1, pool);
        ASSERT(log_capture_start(&c) == 0);
        ASSERT(nxe_jwx_decode(&jwt, c.pool) == NULL);
        log_capture_stop(&c);

        ASSERT(log_capture_is_clean(&c));
        ASSERT(strstr(c.text, cases[i].expected) != NULL);
        ASSERT_EQ_INT(c.log.most_severe, NGX_LOG_DEBUG);
    }
    return 0;
}


TEST(parse_log_jwe_header){
    static const char *bad[] = { BROKEN_JSON, DEEP_JSON };
    EVP_PKEY *pkey;
    log_capture_t c;
    nxe_jwx_jwks_t *ks;
    ngx_str_t tok, plain;
    ngx_uint_t i;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, "k1");
    ASSERT(ks != NULL);

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        tok = jwe_fake(bad[i], pool);
        ASSERT(tok.len > 0);

        ASSERT(log_capture_start(&c) == 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decrypt(&tok, ks, c.pool, &plain),
                      NGX_DECLINED);
        log_capture_stop(&c);

        ASSERT(log_capture_is_clean(&c));
        ASSERT(strstr(c.text, "failed to parse JWE header") != NULL);
        ASSERT_EQ_INT(c.log.most_severe, NGX_LOG_DEBUG);
    }

    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(parse_log_jwe_plaintext){
    static const char *bad[] = { BROKEN_JSON, DEEP_JSON };
    EVP_PKEY *pkey;
    log_capture_t c;
    nxe_jwx_jwks_t *ks;
    nxe_jwx_token_t *jwt;
    ngx_str_t tok;
    ngx_uint_t i;

    pkey = test_gen_rsa(2048);
    ASSERT(pkey != NULL);
    ks = jwe_rsa_keyset(pool, pkey, "k1");
    ASSERT(ks != NULL);

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        tok = test_jwe_build("RSA-OAEP", "A128GCM", NULL, NULL, 0, pkey,
                             (const u_char *) bad[i], strlen(bad[i]), pool);
        ASSERT(tok.len > 0);

        ASSERT(log_capture_start(&c) == 0);
        ASSERT_EQ_INT(nxe_jwx_jwe_decode(&tok, ks, c.pool, &jwt, NULL),
                      NGX_DECLINED);
        log_capture_stop(&c);

        ASSERT(log_capture_is_clean(&c));
        ASSERT(strstr(c.text, "failed to parse payload") != NULL);
        ASSERT_EQ_INT(c.log.most_severe, NGX_LOG_DEBUG);
    }

    nxe_jwx_jwks_free(ks);
    EVP_PKEY_free(pkey);
    return 0;
}


TEST(parse_log_key_documents){
    static const char *bad[] = {
        BROKEN_JSON, DEEP_JSON,
        /* duplicate keys: jansson quotes the key name */
        "{\"" LOG_MARKER "\":1,\"" LOG_MARKER "\":2}"
    };
    log_capture_t c;
    ngx_str_t doc;
    ngx_uint_t i;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        doc.data = (u_char *) bad[i];
        doc.len = strlen(bad[i]);

        ASSERT(log_capture_start(&c) == 0);
        ASSERT(nxe_jwx_jwks_parse(&doc, c.pool) == NULL);
        log_capture_stop(&c);
        ASSERT(log_capture_is_clean(&c));
        ASSERT(strstr(c.text, "failed to parse JWKS") != NULL);
        ASSERT_EQ_INT(c.log.most_severe, NGX_LOG_ERR);

        ASSERT(log_capture_start(&c) == 0);
        ASSERT(nxe_jwx_jwks_parse_enc(&doc, c.pool) == NULL);
        log_capture_stop(&c);
        ASSERT(log_capture_is_clean(&c));
        ASSERT(strstr(c.text, "failed to parse JWKS") != NULL);
        ASSERT_EQ_INT(c.log.most_severe, NGX_LOG_ERR);

        ASSERT(log_capture_start(&c) == 0);
        ASSERT(nxe_jwx_jwks_parse_keyval(&doc, c.pool) == NULL);
        log_capture_stop(&c);
        ASSERT(log_capture_is_clean(&c));
        ASSERT(strstr(c.text, "failed to parse keyval") != NULL);
        ASSERT_EQ_INT(c.log.most_severe, NGX_LOG_ERR);
    }
    return 0;
}


TEST(encode_claims_without_data_silent){
    ngx_str_t alg = ngx_string("HS256");
    ngx_str_t key = ngx_string("0123456789abcdef0123456789abcdef");
    ngx_str_t claims = { 11, NULL };
    log_capture_t c;
    ngx_str_t out;

    /*
     * nxe-json would refuse these claims too, but with a log line: silence
     * shows that the argument check did.
     */
    ASSERT(log_capture_start(&c) == 0);
    ASSERT_EQ_INT(nxe_jwx_encode(c.pool, &alg, NULL, &claims, &key, &out),
                  NGX_ERROR);
    log_capture_stop(&c);
    ASSERT(c.text[0] == '\0');
    return 0;
}


TEST(parse_log_encode_claims){
    static const char *bad[] = { BROKEN_JSON, DEEP_JSON };
    ngx_str_t alg = ngx_string("RS256");
    ngx_str_t key = ngx_string("unused");
    log_capture_t c;
    ngx_str_t claims, out;
    ngx_uint_t i;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        claims.data = (u_char *) bad[i];
        claims.len = strlen(bad[i]);

        ASSERT(log_capture_start(&c) == 0);
        ASSERT_EQ_INT(nxe_jwx_encode(c.pool, &alg, NULL, &claims, &key, &out),
                      NGX_ERROR);
        log_capture_stop(&c);

        ASSERT(log_capture_is_clean(&c));
        ASSERT(strstr(c.text, "claims are not a JSON object") != NULL);
        ASSERT_EQ_INT(c.log.most_severe, NGX_LOG_ERR);
    }
    return 0;
}


/* === version === */

TEST(version_matches_changelog){
    FILE *fp;
    char line[256], version[32], number_as_string[32];
    int found = 0;

    /* relative to tests/, where the Makefile runs the binary */
    fp = fopen("../CHANGELOG.md", "r");
    ASSERT(fp != NULL);

    while (fgets(line, sizeof(line), fp) != NULL) {
        /* the digit class skips the "[Unreleased]" heading */
        if (sscanf(line, "## [%31[0-9.]]", version) == 1) {
            found = 1;
            break;
        }
    }
    fclose(fp);

    ASSERT(found);
    ASSERT(strcmp(version, NXE_JWX_VERSION) == 0);

    snprintf(number_as_string, sizeof(number_as_string), "%d.%d.%d",
             nxe_jwx_version / 1000000,
             nxe_jwx_version / 1000 % 1000,
             nxe_jwx_version % 1000);
    ASSERT(strcmp(number_as_string, NXE_JWX_VERSION) == 0);
    return 0;
}


/* === main === */

int
main(void)
{
    ngx_log_t log = { 0 };

    log.log_level = (getenv("NXE_JWX_TEST_VERBOSE") != NULL)
        ? NGX_LOG_DEBUG : NGX_LOG_STDERR;

    /* log values */
    RUN(log_value_escapes_unsafe_bytes);
    RUN(log_value_truncates_long_input);
    RUN(log_value_empty);
    RUN(log_value_jws_hostile_alg);
    RUN(log_value_keyval_hostile_kid);

    /* claims */
    RUN(claims_get_string_ok);
    RUN(claims_get_string_missing);
    RUN(claims_get_string_wrong_type);
    RUN(claims_get_string_null_out);
    RUN(claims_get_integer_ok);
    RUN(claims_get_integer_missing);
    RUN(claims_get_integer_wrong_type);
    RUN(claims_get_integer_null_out);
    RUN(claims_get_boolean_ok);
    RUN(claims_get_boolean_missing);
    RUN(claims_get_boolean_wrong_type);
    RUN(claims_get_boolean_null_out);
    RUN(claims_get_array_ok);
    RUN(claims_get_array_missing);
    RUN(claims_get_array_wrong_type);
    RUN(claims_get_array_null_out);
    RUN(claims_get_object_ok);
    RUN(claims_get_object_missing);
    RUN(claims_get_object_wrong_type);
    RUN(claims_get_object_null_out);
    RUN(claims_null_args);

    /* decode */
    RUN(decode_ok);
    RUN(decode_too_few_segments);
    RUN(decode_too_many_segments);
    RUN(decode_empty_signature_accepted);
    RUN(decode_empty_segment);
    RUN(decode_invalid_base64);
    RUN(decode_header_not_object);
    RUN(decode_token_too_large);
    RUN(decode_null_pool);
    RUN(decode_null_token);
    RUN(decode_empty_token);
    RUN(decode_token_alg_kid_null_args);
    RUN(decode_no_alg_no_kid);
    RUN(decode_alg_not_string);
    RUN(decode_invalid_b64_payload);
    RUN(decode_invalid_b64_signature);
    RUN(decode_payload_not_object);
    RUN(decode_payload_invalid_json);
    RUN(decode_header_too_large);

    /* jwks */
    RUN(jwks_root_not_object);
    RUN(jwks_missing_keys_array);
    RUN(jwks_empty_keys_array);
    RUN(jwks_unsupported_kty_only);
    RUN(jwks_size_too_large);
    RUN(jwks_null_args);
    RUN(jwks_invalid_json);
    RUN(jwks_missing_kty);
    RUN(jwks_keys_entry_not_object);
    RUN(jwks_too_many_keys);
    RUN(jwks_rsa_ok);
    RUN(jwks_free_explicit);
    RUN(jwks_free_null);
    RUN(jwks_rsa_modulus_too_small);
    RUN(jwks_rsa_modulus_too_large);
    RUN(jwks_rsa_missing_n);
    RUN(jwks_rsa_missing_e);
    RUN(jwks_ec_p256_ok);
    RUN(jwks_ec_p384_ok);
    RUN(jwks_ec_p521_ok);
    RUN(jwks_ec_secp256k1_ok);
    RUN(jwks_ec_unsupported_crv);
    RUN(jwks_ec_missing_crv);
    RUN(jwks_ec_wrong_coord_len);
    RUN(jwks_ec_missing_y);
    RUN(jwks_okp_ed25519_ok);
    RUN(jwks_okp_unsupported_crv);
    RUN(jwks_okp_missing_crv);
    RUN(jwks_okp_wrong_x_len);
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwks_oct_ok);
#endif
    RUN(jwks_oct_missing_k);
    RUN(jwks_rsa_corrupt_base64_n);
    RUN(jwks_rsa_corrupt_base64_e);
    RUN(jwks_ec_corrupt_base64_x);
    RUN(jwks_okp_corrupt_base64_x);
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwks_oct_corrupt_base64_k);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwks_multi_keys);
#endif
    RUN(jwks_empty_kid_skipped);
    RUN(jwks_empty_kid_only_rejected);
    RUN(jwks_kid_field_absent_ok);

    /* JWK thumbprints (RFC 7638) */
    RUN(thumbprint_rsa_rfc7638_vector);
    RUN(thumbprint_okp_rfc8037_vector);
    RUN(thumbprint_ec_p256_self_consistent);
#if (NXE_JWX_HAVE_HMAC)
    RUN(thumbprint_oct_self_consistent);
#endif
    RUN(thumbprint_out_of_range);
    RUN(thumbprint_null_args);
    RUN(has_thumbprint_basic);

    /* jwks keyval */
    RUN(jwks_keyval_pem_ok);
    RUN(jwks_keyval_ec_pem_verifies);
    RUN(jwks_keyval_ec_thumbprint_matches_jwks);
    RUN(jwks_keyval_okp_thumbprint_matches_jwks);
    RUN(jwks_keyval_small_rsa_rejected);
    RUN(jwks_keyval_small_rsa_skipped);
    RUN(jwks_keyval_encrypted_pem_rejected);
    RUN(jwks_keyval_rsa_pss_key_family);
    RUN(jwks_keyval_rsa_rs256_verify);
    RUN(jwks_keyval_empty_object);
    RUN(jwks_keyval_empty_kid_skipped);
    RUN(jwks_keyval_empty_kid_only_rejected);
    RUN(jwks_keyval_multi_kid_pem);
    RUN(jwks_keyval_non_pem_rejected);
    RUN(jwks_keyval_pem_looking_corrupt_rejected);
    RUN(jwks_keyval_multi_kid_hmac_rejected);
    RUN(jwks_keyval_root_not_object);
    RUN(jwks_keyval_invalid_json);
    RUN(jwks_keyval_null_args);
    RUN(jwks_keyval_too_large);

    /* jws verify */
    RUN(jws_rs256_roundtrip);
    RUN(jws_rs384_roundtrip);
    RUN(jws_rs512_roundtrip);
    RUN(jws_ps256_roundtrip);
    RUN(jws_ps384_roundtrip);
    RUN(jws_ps512_roundtrip);
    RUN(jws_es256_roundtrip);
    RUN(jws_es384_roundtrip);
    RUN(jws_es512_roundtrip);
    RUN(jws_es256k_roundtrip);
    RUN(jws_eddsa_roundtrip);
#if (NXE_JWX_HAVE_HMAC)
    RUN(jws_hs256_roundtrip);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jws_hs384_roundtrip);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jws_hs512_roundtrip);
#endif
    RUN(jws_alg_none_rejected);
    RUN(jws_empty_signature_rejected);
    RUN(jws_alg_unknown_rejected);
    RUN(jws_no_alg_rejected);
    RUN(jws_signature_tampered);
    RUN(jws_kid_no_match_falls_back);
    RUN(jwks_has_kid_basic);
    RUN(jws_kid_mismatch_with_other_kid_only_rejected);
    RUN(jws_alg_pinned_in_jwk);
    RUN(jwks_use_enc_skipped);
    RUN(jwks_enc_rsa_private_crt_ok);
    RUN(jwks_enc_rsa_private_no_crt_ok);
    RUN(jwks_enc_rsa_private_padded_field_rejected);
    RUN(jwks_enc_rsa_private_mismatched_d_rejected);
    RUN(jwks_enc_rsa_private_wrong_d_with_crt_rejected);
    RUN(jwks_enc_rsa_private_d_passing_base2_rejected);
    RUN(jwks_enc_rsa_degenerate_factor_keeps_valid_key);
    RUN(jwks_enc_rsa_composite_factor_keeps_valid_key);
    RUN(jwks_enc_rsa_crt_coefficient_out_of_range_rejected);
    RUN(jwks_enc_rsa_private_bad_crt_rejected);
    RUN(jwks_enc_rsa_private_invalid_crt_member_skipped);
    RUN(jwks_enc_invalid_alg_skipped);
    RUN(jwks_enc_rsa_invalid_public_exponent_rejected);
    RUN(jwks_enc_rsa_inconsistent_crt_rejected);
    RUN(jwks_enc_public_only_rejected);
    RUN(jwks_enc_use_sig_skipped);
    RUN(jwks_enc_ec_skipped_rsa_kept);
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwks_enc_oct_kept);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwe_oct_matrix_roundtrip);
    RUN(jwks_enc_oct_without_alg_skipped);
    RUN(jwe_rejects_verification_keyset);
#endif
    RUN(jwe_rsa_oaep_roundtrip);
    RUN(jwe_rsa_oaep_short_encrypted_key_rejected);
    RUN(jwe_decrypt_aliased_output);
    RUN(jwe_decode_aliased_output);
    RUN(jwe_rsa_tamper_rejected);
    RUN(jwe_rsa_wrong_key_rejected);
    RUN(jwe_rsa_kid_policy);
    RUN(jwe_rsa_unsupported_rejected);
    RUN(jwe_rsa_unsupported_header_members_rejected);
    RUN(jwe_rsa_padded_segment_rejected);
    RUN(jwe_gcm_empty_plaintext_ok);
    RUN(jwe_rsa_malformed_rejected);
    RUN(jwe_rsa_public_only_malformed_skipped);
    RUN(jwe_rsa_decode_claims);
#if !(NXE_JWX_HAVE_HMAC)
    RUN(jwe_oct_algs_rejected_without_hmac);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwe_tamper_rejected);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwe_wrong_key_rejected);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwe_kid_policy);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwe_dir_unsupported_header_members_rejected);
    RUN(jwe_dir_alg_pin);
    RUN(jwe_unsupported_rejected);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwe_malformed_rejected);
#endif
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwe_decode_claims);
    RUN(jwe_decode_rejects_nested_jwt_cty);
#endif
    RUN(jwe_rfc7516_a1_vector);
    RUN(jwe_rsa_structure_anomalies_rejected);
    RUN(jwe_rsa_trial_limit);
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwe_rfc7516_a3_vector);
    RUN(jwe_oct_structure_anomalies_rejected);
    RUN(jwe_same_kid_multiple_keys);
#endif
    RUN(jws_kid_match_pins_to_that_key);
    RUN(jws_kty_mismatch);
    RUN(jws_ec_curve_mismatch);
    RUN(jws_es256_bad_sig_length);
    RUN(jws_null_args);

    /* verify_raw (detached signatures) */
    RUN(verify_raw_eddsa_ok);
    RUN(verify_raw_eddsa_tampered);
    RUN(verify_raw_unknown_keyid);
    RUN(verify_raw_rsa_alg_omitted_declined);
    RUN(verify_raw_alg_key_mismatch_declined);
    RUN(verify_raw_ec_alg_omitted_ok);
    RUN(verify_raw_rsa_alg_explicit_ok);
#if (NXE_JWX_HAVE_HMAC)
    RUN(verify_raw_hmac_alg_explicit_ok);
#endif
    RUN(verify_raw_empty_signature_declined);
    RUN(verify_raw_null_args);

    /* verify_raw_by_kid (detached signatures, selected by raw "kid") */
    RUN(verify_raw_by_kid_ok);
    RUN(verifiers_reject_decryption_keyset);
    RUN(verify_raw_by_kid_tampered);
    RUN(verify_raw_rsa_pss_key_rs_alg_declined);
    RUN(verify_raw_str_without_data);
    RUN(verify_raw_by_kid_unknown_kid);
    RUN(verify_raw_by_kid_thumbprint_is_not_a_kid);
    RUN(verify_raw_by_kid_empty_signature_declined);
    RUN(verify_raw_by_kid_null_args);
    RUN(verify_raw_by_kid_duplicate_kid_tries_all_matches);

    /* encode (issuing) */
    RUN(encode_rs256_roundtrip);
    RUN(encode_ps256_roundtrip);
    RUN(encode_es256_roundtrip);
    RUN(encode_es384_roundtrip);
    RUN(encode_eddsa_roundtrip);
#if (NXE_JWX_HAVE_HMAC)
    RUN(encode_hs256_roundtrip);
#endif
    RUN(encode_no_kid_roundtrip);
    RUN(encode_header_and_payload);
    RUN(encode_kid_is_json_escaped);
    RUN(encode_alg_none_rejected);
    RUN(encode_alg_unknown_rejected);
    RUN(encode_key_mismatch_rejected);
    RUN(encode_ec_curve_mismatch_rejected);
    RUN(encode_rsa_pss_key_family);
    RUN(encode_encrypted_pem_rejected);
    RUN(encode_bad_pem_rejected);
    RUN(encode_claims_not_object_rejected);
    RUN(encode_claims_invalid_json_rejected);
    RUN(encode_oversized_header_rejected);
    RUN(encode_oversized_token_rejected);
    RUN(encode_rsa_modulus_below_min_rejected);
    RUN(encode_rsa_long_exponent_rejected);
#if (NXE_JWX_HAVE_HMAC)
    RUN(encode_hmac_key_length);
    RUN(encode_hmac_pem_key_rejected);
#endif
    RUN(jwe_null_args_error);
    RUN(encode_null_args_rejected);

    RUN(jwks_sig_excludes_jwe_alg);
    RUN(jwks_enc_rsa_requires_oaep_alg);
    RUN(jwks_key_ops);
    RUN(jwks_use);
    RUN(jwks_invalid_kid_alg_skipped);
    RUN(jws_verify_invalid_token_kid_declined);
    RUN(jwe_rsa_invalid_token_kid_declined);
    RUN(jwks_rsa_invalid_exponent_skipped);
    RUN(jwks_keyval_rsa_invalid_exponent_rejected);
#if (NXE_JWX_HAVE_HMAC)
    RUN(jwks_enc_oct_requires_jwe_alg);
    RUN(jwe_invalid_token_kid_declined);
#endif

    /* JSON parse failure logs */
    RUN(parse_log_decode);
    RUN(parse_log_jwe_header);
    RUN(parse_log_jwe_plaintext);
    RUN(parse_log_key_documents);
    RUN(encode_claims_without_data_silent);
    RUN(parse_log_encode_claims);

    /* version */
    RUN(version_matches_changelog);

    printf("\n%d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
