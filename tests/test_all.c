#include "p521_schnorr.h"
#include "backend.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#if defined(P521_HAVE_THREADS) && (defined(__unix__) || defined(__APPLE__))
#include <pthread.h>
#define P521_RUN_PTHREAD_TEST 1
#define TOTAL_SUITES 7
#else
#define TOTAL_SUITES 6
#endif

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static int all_zero(const void *buf, size_t len) {
    const unsigned char *p = buf;
    for (size_t i = 0; i < len; ++i) {
        if (p[i] != 0) return 0;
    }
    return 1;
}

static void hex_to_bytes(uint8_t *out, size_t out_len, const char *hex) {
    CHECK(strlen(hex) == out_len * 2);
    for (size_t i = 0; i < out_len; ++i) {
        unsigned int v = 0;
        CHECK(sscanf(hex + i * 2, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* ============================================================================
 * 1. Key & Point Validation Tests
 * ============================================================================ */

static void test_msm_window(p521_ctx_t *ctx, size_t n_terms) {
    enum { POOL = 16 };
    p521_scalar_t base_c[POOL];
    p521_point_t *base_P[POOL];
    for (size_t j = 0; j < POOL; ++j) {
        CHECK(p521_scalar_random(ctx, &base_c[j]) == P521_OK);
        base_P[j] = p521_point_new(ctx);
        CHECK(base_P[j] != NULL);
        CHECK(p521_point_mul_gen(ctx, base_P[j], &base_c[j]) == P521_OK);
    }

    p521_scalar_t *scalars = calloc(n_terms, sizeof(*scalars));
    p521_point_t **points  = calloc(n_terms, sizeof(*points));
    CHECK(scalars && points);

    p521_scalar_t g_s, total_s, prod;
    CHECK(p521_scalar_random(ctx, &g_s) == P521_OK);
    total_s = g_s;

    uint8_t n_minus_1_bytes[P521_SCALAR_SIZE];
    hex_to_bytes(n_minus_1_bytes, sizeof(n_minus_1_bytes),
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
        "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408");

    for (size_t i = 0; i < n_terms; ++i) {
        size_t pool_idx = i % POOL;
        points[i] = base_P[pool_idx];
        if (i == 0) {
            /* Exercise n - 1 (top signed-digit carry propagation) */
            CHECK(p521_scalar_from_bytes(ctx, &scalars[i], n_minus_1_bytes) == P521_OK);
        } else if (i == 1) {
            /* Short 32-bit scalar */
            CHECK(p521_scalar_from_u64(&scalars[i], 0xDEADBEEFULL) == P521_OK);
        } else if (i == 2) {
            /* Zero scalar term */
            CHECK(p521_scalar_from_u64(&scalars[i], 0) == P521_OK);
        } else {
            /* Deterministic pseudo-random 521-bit scalars via SHAKE256 */
            uint8_t idx_be[4] = {
                (uint8_t)(i >> 24), (uint8_t)(i >> 16), (uint8_t)(i >> 8), (uint8_t)i
            };
            uint8_t wide[P521_WIDE_SCALAR_SIZE];
            CHECK(p521_tagged_hash("P521/Custom/msm_test", idx_be, 4, wide, sizeof(wide)) == P521_OK);
            CHECK(p521_scalar_from_wide_bytes(ctx, &scalars[i], wide, sizeof(wide)) == P521_OK);
        }
        CHECK(p521_scalar_mul(ctx, &prod, &scalars[i], &base_c[pool_idx]) == P521_OK);
        CHECK(p521_scalar_add(ctx, &total_s, &total_s, &prod) == P521_OK);
    }

    p521_point_t *msm_res = p521_point_new(ctx);
    p521_point_t *exp_res = p521_point_new(ctx);
    CHECK(msm_res && exp_res);
    CHECK(p521_point_msm(ctx, msm_res, &g_s, n_terms, scalars, points) == P521_OK);
    CHECK(p521_point_mul_gen(ctx, exp_res, &total_s) == P521_OK);
    CHECK(p521_point_equal(ctx, msm_res, exp_res) == 1);

    p521_point_free(msm_res);
    p521_point_free(exp_res);
    free(scalars);
    free(points);
    for (size_t j = 0; j < POOL; ++j) {
        p521_point_free(base_P[j]);
        p521_scalar_clear(&base_c[j]);
    }
}

static void verify_tagged_hash_against_raw_shake(const char *tag) {
    static const uint8_t sample_msg[] = "domain-tag-consistency-probe";
    uint8_t th[P521_HASH_SIZE];
    uint8_t expected[P521_HASH_SIZE];
    uint8_t actual[P521_HASH_SIZE];

    p521_shake_ctx_t *s1 = p521_backend_shake256_new();
    CHECK(s1 != NULL);
    CHECK(p521_backend_shake256_update(s1, (const uint8_t *)tag, strlen(tag)) == P521_OK);
    CHECK(p521_backend_shake256_final(s1, th, sizeof(th)) == P521_OK);
    p521_backend_shake256_free(s1);

    p521_shake_ctx_t *s2 = p521_backend_shake256_new();
    CHECK(s2 != NULL);
    CHECK(p521_backend_shake256_update(s2, th, sizeof(th)) == P521_OK);
    CHECK(p521_backend_shake256_update(s2, th, sizeof(th)) == P521_OK);
    CHECK(p521_backend_shake256_update(s2, sample_msg, sizeof(sample_msg) - 1) == P521_OK);
    CHECK(p521_backend_shake256_final(s2, expected, sizeof(expected)) == P521_OK);
    p521_backend_shake256_free(s2);

    CHECK(p521_tagged_hash(tag, sample_msg, sizeof(sample_msg) - 1, actual, sizeof(actual)) == P521_OK);
    CHECK(memcmp(expected, actual, sizeof(expected)) == 0);
}

static void test_keys_and_points(p521_ctx_t *ctx) {
    printf("[1/%d] Testing key, keypair, point, and domain-tag validation...\n", TOTAL_SUITES);

    /* Verify all 14 precomputed domain tags + dynamic fallback match raw SHAKE256 */
    static const char *const ALL_TAGS[] = {
        "P521/BIP340/aux",
        "P521/BIP340/nonce",
        "P521/BIP340/challenge",
        "P521/KeyAgg list",
        "P521/KeyAgg coefficient",
        "P521/MuSig/aux",
        "P521/MuSig/nonce",
        "P521/MuSig/noncecoef",
        "P521/FROST/nonce",
        "P521/FROST/roster",
        "P521/FROST/rho",
        "P521/FROST/dkg_pop",
        "P521/BIP32/master",
        "P521/BIP32/child",
        "P521/BIP32/fingerprint",
        "P521/Custom/dynamic_fallback",
    };
    for (size_t i = 0; i < sizeof(ALL_TAGS) / sizeof(ALL_TAGS[0]); ++i) {
        verify_tagged_hash_against_raw_shake(ALL_TAGS[i]);
    }

    uint8_t zero[P521_SCALAR_SIZE] = {0};
    CHECK(p521_seckey_verify(ctx, zero) == P521_ERR_INVALID_KEY);

    uint8_t all_ff[P521_SCALAR_SIZE];
    memset(all_ff, 0xFF, sizeof(all_ff));
    CHECK(p521_seckey_verify(ctx, all_ff) == P521_ERR_INVALID_KEY);

    /* Exact group order n must be rejected; n - 1 must be accepted and invert/wrap cleanly */
    uint8_t exact_n[P521_SCALAR_SIZE];
    uint8_t n_minus_1[P521_SCALAR_SIZE];
    uint8_t one_s[P521_SCALAR_SIZE] = {0};
    one_s[P521_SCALAR_SIZE - 1] = 1;
    hex_to_bytes(exact_n, sizeof(exact_n),
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
        "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409");
    memcpy(n_minus_1, exact_n, sizeof(n_minus_1));
    n_minus_1[P521_SCALAR_SIZE - 1] = 0x08;
    CHECK(p521_seckey_verify(ctx, exact_n) == P521_ERR_INVALID_KEY);
    CHECK(p521_seckey_verify(ctx, n_minus_1) == P521_OK);
    uint8_t wrap_out[P521_SCALAR_SIZE];
    /* (n - 1) + 1 == 0 mod n -> invalid secret key */
    CHECK(p521_seckey_tweak_add(ctx, wrap_out, n_minus_1, one_s) == P521_ERR_INVALID_KEY);
    /* (n - 1) + (n - 1) == n - 2 mod n -> valid secret key */
    CHECK(p521_seckey_tweak_add(ctx, wrap_out, n_minus_1, n_minus_1) == P521_OK);
    CHECK(wrap_out[P521_SCALAR_SIZE - 1] == 0x07);
    CHECK(memcmp(wrap_out, n_minus_1, P521_SCALAR_SIZE - 1) == 0);

    uint8_t sk[P521_SCALAR_SIZE];
    uint8_t pk[P521_PUBKEY_SIZE];
    uint8_t xpk[P521_XONLY_PUBKEY_SIZE];
    int parity = -1;

    CHECK(p521_seckey_generate(ctx, sk) == P521_OK);
    CHECK(p521_seckey_verify(ctx, sk) == P521_OK);
    CHECK(p521_pubkey_create(ctx, pk, sk) == P521_OK);
    CHECK(p521_pubkey_verify(ctx, pk) == P521_OK);
    CHECK(p521_xonly_pubkey_create(ctx, xpk, &parity, sk) == P521_OK);
    CHECK(p521_xonly_pubkey_verify(ctx, xpk) == P521_OK);
    CHECK(parity == (pk[0] == 0x03 ? 1 : 0));
    CHECK(memcmp(xpk, pk + 1, P521_XONLY_PUBKEY_SIZE) == 0);

    /* Keypair helpers */
    p521_keypair_t kp;
    uint8_t kp_pk[P521_PUBKEY_SIZE], kp_xpk[P521_XONLY_PUBKEY_SIZE], kp_sk[P521_SCALAR_SIZE];
    int kp_parity = -1;
    CHECK(p521_keypair_create(ctx, &kp, zero) == P521_ERR_INVALID_KEY);
    CHECK(p521_keypair_create(ctx, &kp, exact_n) == P521_ERR_INVALID_KEY);
    CHECK(p521_keypair_create(ctx, &kp, sk) == P521_OK);
    CHECK(p521_keypair_pub(ctx, kp_pk, &kp) == P521_OK);
    CHECK(p521_keypair_xonly_pub(ctx, kp_xpk, &kp_parity, &kp) == P521_OK);
    CHECK(p521_keypair_sec(ctx, kp_sk, &kp) == P521_OK);
    CHECK(memcmp(kp_pk, pk, P521_PUBKEY_SIZE) == 0);
    CHECK(memcmp(kp_xpk, xpk, P521_XONLY_PUBKEY_SIZE) == 0);
    CHECK(kp_parity == parity);
    CHECK(memcmp(kp_sk, sk, P521_SCALAR_SIZE) == 0);
    p521_memzero(&kp, sizeof(kp));
    p521_memzero(kp_sk, sizeof(kp_sk));

    /* Invalid compressed prefix */
    uint8_t bad_pk[P521_PUBKEY_SIZE];
    memcpy(bad_pk, pk, sizeof(bad_pk));
    bad_pk[0] = 0x04;
    CHECK(p521_pubkey_verify(ctx, bad_pk) == P521_ERR_INVALID_POINT);

    /* Non-canonical x >= p (p = 2^521 - 1) and x > p */
    uint8_t bad_x[P521_XONLY_PUBKEY_SIZE];
    memset(bad_x, 0xFF, sizeof(bad_x));
    bad_x[0] = 0x01; /* exactly 2^521 - 1 == p */
    CHECK(p521_xonly_pubkey_verify(ctx, bad_x) == P521_ERR_INVALID_POINT);
    bad_x[0] = 0x02; /* top 7 bits non-zero */
    CHECK(p521_xonly_pubkey_verify(ctx, bad_x) == P521_ERR_INVALID_POINT);

    /* At x = 3 the curve RHS is a quadratic non-residue (independent Python check). */
    ERR_clear_error();
    uint8_t non_curve_x[P521_XONLY_PUBKEY_SIZE] = {0};
    non_curve_x[P521_XONLY_PUBKEY_SIZE - 1] = 3;
    CHECK(p521_xonly_pubkey_verify(ctx, non_curve_x) == P521_ERR_INVALID_POINT);
    CHECK(ERR_peek_error() == 0);

    /* Pre-existing caller errors on OpenSSL's queue must be preserved undisturbed */
    ERR_new();
    ERR_set_debug("caller_app.c", 42, "caller_fn");
    ERR_set_error(ERR_LIB_USER, 777, NULL);
    unsigned long sentinel_err = ERR_peek_error();
    CHECK(sentinel_err != 0);
    CHECK(p521_xonly_pubkey_verify(ctx, non_curve_x) == P521_ERR_INVALID_POINT);
    CHECK(p521_pubkey_verify(ctx, pk) == P521_OK);
    uint8_t digest[P521_HASH_SIZE];
    CHECK(p521_tagged_hash("P521/BIP340/aux", pk, sizeof(pk), digest, sizeof(digest)) == P521_OK);
    CHECK(p521_seckey_generate(ctx, kp_sk) == P521_OK);
    p521_memzero(kp_sk, sizeof(kp_sk));
    CHECK(ERR_peek_error() == sentinel_err);
    CHECK(ERR_peek_last_error() == sentinel_err);
    ERR_clear_error();

    /* Direct scalar aliasing, inversion, >144-byte wide reduction, & 521-bit blinding buckets */
    {
        p521_scalar_t a, b, inv_a, one_sc, zero_sc, nm1_sc;
        CHECK(p521_scalar_from_u64(&zero_sc, 0) == P521_OK);
        CHECK(p521_scalar_from_u64(&one_sc, 1) == P521_OK);
        CHECK(p521_scalar_from_bytes(ctx, &nm1_sc, n_minus_1) == P521_OK);

        /* 0^-1 must fail; 1^-1 == 1; (n-1)^-1 == n-1 (in-place aliased) */
        CHECK(p521_scalar_inv(ctx, &inv_a, &zero_sc) == P521_ERR_INVALID_SCALAR);
        inv_a = one_sc;
        CHECK(p521_scalar_inv(ctx, &inv_a, &inv_a) == P521_OK);
        CHECK(p521_scalar_is_one(&inv_a) == 1);
        inv_a = nm1_sc;
        CHECK(p521_scalar_inv(ctx, &inv_a, &inv_a) == P521_OK);
        uint8_t inv_nm1_bytes[P521_SCALAR_SIZE];
        CHECK(p521_scalar_to_bytes(ctx, inv_nm1_bytes, &inv_a) == P521_OK);
        CHECK(memcmp(inv_nm1_bytes, n_minus_1, P521_SCALAR_SIZE) == 0);

        /* In-place aliasing for add, sub, mul, neg, inv */
        CHECK(p521_scalar_random(ctx, &a) == P521_OK);
        b = a;
        CHECK(p521_scalar_add(ctx, &a, &a, &a) == P521_OK); /* a = 2b */
        CHECK(p521_scalar_sub(ctx, &a, &a, &b) == P521_OK); /* a = b */
        inv_a = a;
        CHECK(p521_scalar_inv(ctx, &inv_a, &inv_a) == P521_OK);
        CHECK(p521_scalar_mul(ctx, &inv_a, &inv_a, &a) == P521_OK);
        CHECK(p521_scalar_is_one(&inv_a) == 1);
        CHECK(p521_scalar_mul(ctx, &a, &a, &a) == P521_OK); /* a = b^2 */
        p521_scalar_t b_sq;
        CHECK(p521_scalar_mul(ctx, &b_sq, &b, &b) == P521_OK);
        CHECK(p521_scalar_sub(ctx, &a, &a, &b_sq) == P521_OK);
        CHECK(p521_scalar_is_zero(&a) == 1);
        a = b;
        CHECK(p521_scalar_neg(ctx, &a, &a) == P521_OK);
        CHECK(p521_scalar_add(ctx, &a, &a, &b) == P521_OK);
        CHECK(p521_scalar_is_zero(&a) == 1);

        /* >144-byte wide reduction: 200-byte input vs Horner byte accumulation mod n */
        uint8_t wide200[200];
        for (size_t i = 0; i < sizeof(wide200); ++i) {
            wide200[i] = (uint8_t)((i * 73U + 19U) & 0xFFU);
        }
        p521_scalar_t w_fast, w_ref, base256, byte_sc;
        CHECK(p521_scalar_from_wide_bytes(ctx, &w_fast, wide200, sizeof(wide200)) == P521_OK);
        CHECK(p521_scalar_from_u64(&w_ref, 0) == P521_OK);
        CHECK(p521_scalar_from_u64(&base256, 256) == P521_OK);
        for (size_t i = 0; i < sizeof(wide200); ++i) {
            CHECK(p521_scalar_mul(ctx, &w_ref, &w_ref, &base256) == P521_OK);
            CHECK(p521_scalar_from_u64(&byte_sc, wide200[i]) == P521_OK);
            CHECK(p521_scalar_add(ctx, &w_ref, &w_ref, &byte_sc) == P521_OK);
        }
        CHECK(p521_scalar_sub(ctx, &w_ref, &w_ref, &w_fast) == P521_OK);
        CHECK(p521_scalar_is_zero(&w_ref) == 1);

        /* 521-bit fixed-MSB blinding buckets (top2 = 0, 1, 2, 3) for mul_gen & mul */
        p521_scalar_t three_sc, k_sc, prod_sc;
        CHECK(p521_scalar_from_u64(&three_sc, 3) == P521_OK);
        p521_point_t *P3 = p521_point_new(ctx);
        p521_point_t *R_gen = p521_point_new(ctx);
        p521_point_t *R_pt1 = p521_point_new(ctx);
        p521_point_t *R_pt2 = p521_point_new(ctx);
        CHECK(P3 && R_gen && R_pt1 && R_pt2);
        CHECK(p521_point_mul_gen(ctx, P3, &three_sc) == P521_OK);

        static const uint64_t BUCKET_D8[6] = {
            0x000ULL, /* k = 0 / 1 (top2 == 0) */
            0x040ULL, /* 2^518 (top2 == 0) */
            0x080ULL, /* 2^519 (top2 == 1) */
            0x100ULL, /* 2^520 (top2 == 2) */
            0x180ULL, /* 2^520 + 2^519 (top2 == 3) */
            0x1FFULL  /* n - 1 (top2 == 3) */
        };
        for (size_t bi = 0; bi < 6; ++bi) {
            if (bi == 0) {
                CHECK(p521_scalar_from_u64(&k_sc, 0) == P521_OK);
                CHECK(p521_point_mul_gen(ctx, R_gen, &k_sc) == P521_OK);
                CHECK(p521_point_is_infinity(ctx, R_gen) == 1);
                CHECK(p521_point_mul(ctx, R_pt1, &k_sc, P3) == P521_OK);
                CHECK(p521_point_is_infinity(ctx, R_pt1) == 1);
                CHECK(p521_scalar_from_u64(&k_sc, 1) == P521_OK);
            } else if (bi == 5) {
                k_sc = nm1_sc;
            } else {
                memset(&k_sc, 0, sizeof(k_sc));
                k_sc.d[0] = 5ULL;
                k_sc.d[8] = BUCKET_D8[bi];
            }
            CHECK(p521_point_mul(ctx, R_pt1, &k_sc, P3) == P521_OK);
            CHECK(p521_scalar_mul(ctx, &prod_sc, &k_sc, &three_sc) == P521_OK);
            CHECK(p521_point_mul_gen(ctx, R_pt2, &prod_sc) == P521_OK);
            CHECK(p521_point_equal(ctx, R_pt1, R_pt2) == 1);
        }
        p521_point_free(P3);
        p521_point_free(R_gen);
        p521_point_free(R_pt1);
        p521_point_free(R_pt2);
    }

    /* Direct MSM tests across Strauss (2, 8, 36) and Pippenger w=5/6/7 (37, 150, 520) */
    test_msm_window(ctx, 2);
    test_msm_window(ctx, 8);
    test_msm_window(ctx, 36);
    test_msm_window(ctx, 37);
    test_msm_window(ctx, 150);
    test_msm_window(ctx, 520);

    /* Signed 5-bit comb, Jacobian mul_add special cases, x-only even check, and scalar_inv */
    {
        p521_point_t *G_pt = p521_point_new(ctx);
        p521_point_t *neg_G = p521_point_new(ctx);
        p521_point_t *inf_pt = p521_point_new(ctx);
        p521_point_t *R1 = p521_point_new(ctx);
        p521_point_t *R2 = p521_point_new(ctx);
        CHECK(G_pt && neg_G && inf_pt && R1 && R2);
        CHECK(p521_point_set_generator(ctx, G_pt) == P521_OK);
        CHECK(p521_point_neg(ctx, neg_G, G_pt) == P521_OK);
        CHECK(p521_point_set_infinity(ctx, inf_pt) == P521_OK);

        /* Booth boundary scalars: 0, 1, 15, 16, 17, 31, 32, 2^520 - 1, 2^520, n - 2, n - 1 */
        uint8_t nm2_bytes[P521_SCALAR_SIZE];
        hex_to_bytes(nm2_bytes, sizeof(nm2_bytes),
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
            "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386407");
        p521_scalar_t nm1_sc, nm2_sc, p520_sc, p520m1_sc, sc_zero, sc_one;
        CHECK(p521_scalar_from_bytes(ctx, &nm2_sc, nm2_bytes) == P521_OK);
        CHECK(p521_scalar_from_u64(&sc_zero, 0) == P521_OK);
        CHECK(p521_scalar_from_u64(&sc_one, 1) == P521_OK);
        CHECK(p521_scalar_add(ctx, &nm1_sc, &nm2_sc, &sc_one) == P521_OK);
        memset(&p520_sc, 0, sizeof(p520_sc));
        p520_sc.d[8] = 0x100ULL;
        memset(&p520m1_sc, 0, sizeof(p520m1_sc));
        for (size_t i = 0; i < 8; ++i) p520m1_sc.d[i] = UINT64_MAX;
        p520m1_sc.d[8] = 0x0FFULL;

        p521_scalar_t edge_scalars[11];
        CHECK(p521_scalar_from_u64(&edge_scalars[0], 0) == P521_OK);
        CHECK(p521_scalar_from_u64(&edge_scalars[1], 1) == P521_OK);
        CHECK(p521_scalar_from_u64(&edge_scalars[2], 15) == P521_OK);
        CHECK(p521_scalar_from_u64(&edge_scalars[3], 16) == P521_OK);
        CHECK(p521_scalar_from_u64(&edge_scalars[4], 17) == P521_OK);
        CHECK(p521_scalar_from_u64(&edge_scalars[5], 31) == P521_OK);
        CHECK(p521_scalar_from_u64(&edge_scalars[6], 32) == P521_OK);
        edge_scalars[7] = p520m1_sc;
        edge_scalars[8] = p520_sc;
        edge_scalars[9] = nm2_sc;
        edge_scalars[10] = nm1_sc;

        for (size_t i = 0; i < 11; ++i) {
            CHECK(p521_point_mul_gen(ctx, R1, &edge_scalars[i]) == P521_OK);
            CHECK(p521_point_mul(ctx, R2, &edge_scalars[i], G_pt) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);
            CHECK(p521_point_mul_add(ctx, R2, &edge_scalars[i], NULL, NULL) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);
            CHECK(p521_point_mul_add(ctx, R2, NULL, &edge_scalars[i], G_pt) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);

            /* Scalar inversion check for every nonzero edge scalar */
            if (!p521_scalar_is_zero(&edge_scalars[i])) {
                p521_scalar_t inv_s, prod_chk;
                CHECK(p521_scalar_inv(ctx, &inv_s, &edge_scalars[i]) == P521_OK);
                CHECK(p521_scalar_mul(ctx, &prod_chk, &edge_scalars[i], &inv_s) == P521_OK);
                CHECK(p521_scalar_is_one(&prod_chk) == 1);
            }
        }

        /* Jacobian mul_add edge cases: equal-point doubling (H==0,R==0), inverse cancellation, unit, inf */
        p521_scalar_t s_rand, neg_s, two_s, sc_two, sc_four;
        CHECK(p521_scalar_random(ctx, &s_rand) == P521_OK);
        CHECK(p521_scalar_neg(ctx, &neg_s, &s_rand) == P521_OK);
        CHECK(p521_scalar_add(ctx, &two_s, &s_rand, &s_rand) == P521_OK);
        CHECK(p521_scalar_from_u64(&sc_two, 2) == P521_OK);
        CHECK(p521_scalar_from_u64(&sc_four, 4) == P521_OK);

        CHECK(p521_point_mul_add(ctx, R1, &s_rand, &s_rand, G_pt) == P521_OK);
        CHECK(p521_point_mul_gen(ctx, R2, &two_s) == P521_OK);
        CHECK(p521_point_equal(ctx, R1, R2) == 1);

        /* Direct H==0 doubling inside Strauss loop: 2*G + 2*G == 4*G, and 2*G + 2*(-G) == O */
        CHECK(p521_point_mul_add(ctx, R1, &sc_two, &sc_two, G_pt) == P521_OK);
        CHECK(p521_point_mul_gen(ctx, R2, &sc_four) == P521_OK);
        CHECK(p521_point_equal(ctx, R1, R2) == 1);

        CHECK(p521_point_mul_add(ctx, R1, &sc_two, &sc_two, neg_G) == P521_OK);
        CHECK(p521_point_is_infinity(ctx, R1) == 1);

        CHECK(p521_point_mul_add(ctx, R1, &s_rand, &neg_s, G_pt) == P521_OK);
        CHECK(p521_point_is_infinity(ctx, R1) == 1);

        CHECK(p521_point_mul_add(ctx, R1, &s_rand, &s_rand, neg_G) == P521_OK);
        CHECK(p521_point_is_infinity(ctx, R1) == 1);

        CHECK(p521_point_mul_add(ctx, R1, &sc_one, &sc_one, G_pt) == P521_OK);
        CHECK(p521_point_add(ctx, R2, G_pt, G_pt) == P521_OK);
        CHECK(p521_point_equal(ctx, R1, R2) == 1);

        CHECK(p521_point_mul_add(ctx, R1, &sc_one, &sc_one, neg_G) == P521_OK);
        CHECK(p521_point_is_infinity(ctx, R1) == 1);

        CHECK(p521_point_mul_add(ctx, R1, &s_rand, &s_rand, inf_pt) == P521_OK);
        CHECK(p521_point_mul_gen(ctx, R2, &s_rand) == P521_OK);
        CHECK(p521_point_equal(ctx, R1, R2) == 1);

        CHECK(p521_point_mul_add(ctx, R1, &sc_zero, &sc_zero, G_pt) == P521_OK);
        CHECK(p521_point_is_infinity(ctx, R1) == 1);

        /* Strauss w=6 (n_terms = 160) & XYZZ Pippenger (n_terms = 164 > 160) cancellation + doubling */
        {
            p521_scalar_t cancel_s[164];
            p521_point_t *cancel_p[164];
            for (size_t i = 0; i < 82; ++i) {
                cancel_s[2U * i] = s_rand;
                cancel_s[2U * i + 1U] = s_rand;
                cancel_p[2U * i] = G_pt;
                cancel_p[2U * i + 1U] = neg_G;
            }
            /* Exact boundary of Co-Z Strauss (160 terms) */
            CHECK(p521_point_msm(ctx, R1, NULL, 160U, cancel_s, cancel_p) == P521_OK);
            CHECK(p521_point_is_infinity(ctx, R1) == 1);
            /* XYZZ Pippenger path (164 > 160 terms): bucket-level cancellation to infinity */
            CHECK(p521_point_msm(ctx, R1, NULL, 164U, cancel_s, cancel_p) == P521_OK);
            CHECK(p521_point_is_infinity(ctx, R1) == 1);

            /* All 164 terms identical: forces XYZZ bucket doubling in every window */
            for (size_t i = 0; i < 164; ++i) {
                cancel_s[i] = s_rand;
                cancel_p[i] = G_pt;
            }
            p521_scalar_t sc_164, exp_s;
            CHECK(p521_scalar_from_u64(&sc_164, 164) == P521_OK);
            CHECK(p521_scalar_mul(ctx, &exp_s, &sc_164, &s_rand) == P521_OK);
            CHECK(p521_point_msm(ctx, R1, NULL, 164U, cancel_s, cancel_p) == P521_OK);
            CHECK(p521_point_mul_gen(ctx, R2, &exp_s) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);

            /* Short-scalar (< 260-bit) Strauss w=5 + split-G path */
            p521_scalar_t short_s[4];
            p521_point_t *short_p[4] = { G_pt, neg_G, G_pt, G_pt };
            CHECK(p521_scalar_from_u64(&short_s[0], 7) == P521_OK);
            CHECK(p521_scalar_from_u64(&short_s[1], 3) == P521_OK);
            CHECK(p521_scalar_from_u64(&short_s[2], 11) == P521_OK);
            CHECK(p521_scalar_from_u64(&short_s[3], 5) == P521_OK);
            /* s_rand*G + (7 - 3 + 11 + 5)*G = (s_rand + 20)*G */
            p521_scalar_t sc_20, exp_short;
            CHECK(p521_scalar_from_u64(&sc_20, 20) == P521_OK);
            CHECK(p521_scalar_add(ctx, &exp_short, &s_rand, &sc_20) == P521_OK);
            CHECK(p521_point_msm(ctx, R1, &s_rand, 4U, short_s, short_p) == P521_OK);
            CHECK(p521_point_mul_gen(ctx, R2, &exp_short) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);

            /*
             * XYZZ affine shortcut regression: P=(1, y_even) and Q=(0, y_even) give
             * P + Q with ZZ == 1, ZZZ == -1 (since x_Q - x_P = -1). Must not drop Y sign.
             */
            uint8_t x0[P521_XONLY_PUBKEY_SIZE], x1[P521_XONLY_PUBKEY_SIZE];
            memset(x0, 0, sizeof(x0));
            memset(x1, 0, sizeof(x1));
            x1[P521_XONLY_PUBKEY_SIZE - 1] = 1U;
            p521_point_t *P_x1 = p521_point_new(ctx);
            p521_point_t *Q_x0 = p521_point_new(ctx);
            CHECK(P_x1 && Q_x0);
            CHECK(p521_point_from_xonly(ctx, P_x1, x1) == P521_OK);
            CHECK(p521_point_from_xonly(ctx, Q_x0, x0) == P521_OK);
            p521_scalar_t zz_s[161];
            p521_point_t *zz_p[161];
            memset(zz_s, 0, sizeof(zz_s));
            CHECK(p521_scalar_from_u64(&zz_s[0], 2) == P521_OK);
            CHECK(p521_scalar_from_u64(&zz_s[1], 2) == P521_OK);
            zz_p[0] = P_x1;
            zz_p[1] = Q_x0;
            for (size_t i = 2; i < 161U; ++i) zz_p[i] = P_x1;
            CHECK(p521_point_msm(ctx, R1, NULL, 161U, zz_s, zz_p) == P521_OK);
            CHECK(p521_point_add(ctx, R2, P_x1, Q_x0) == P521_OK);
            CHECK(p521_point_add(ctx, R2, R2, R2) == P521_OK);
            CHECK(p521_point_is_infinity(ctx, R1) == 0);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);
            p521_point_free(P_x1);
            p521_point_free(Q_x0);

            /* Pippenger w = 7 (400 full-width terms) and w = 8 (800 full-width terms) */
            const size_t pip_sizes[2] = { 400U, 800U };
            for (size_t pi = 0; pi < 2U; ++pi) {
                size_t nt = pip_sizes[pi];
                p521_scalar_t *ps = calloc(nt, sizeof(*ps));
                p521_point_t **pp = calloc(nt, sizeof(*pp));
                CHECK(ps && pp);
                p521_scalar_t sum_s, cur_s, step_s;
                CHECK(p521_scalar_from_u64(&sum_s, 0) == P521_OK);
                CHECK(p521_scalar_from_u64(&step_s, 0x9E3779B97F4A7C15ULL) == P521_OK);
                cur_s = nm2_sc; /* 521-bit full-width scalar */
                for (size_t i = 0; i < nt; ++i) {
                    /* Ensure top bit stays set (bit 520 = 1 -> eff_terms == nt) */
                    CHECK(p521_scalar_sub(ctx, &cur_s, &cur_s, &step_s) == P521_OK);
                    ps[i] = cur_s;
                    if ((i & 1U) == 0U) {
                        pp[i] = G_pt;
                        CHECK(p521_scalar_add(ctx, &sum_s, &sum_s, &cur_s) == P521_OK);
                    } else {
                        pp[i] = neg_G;
                        CHECK(p521_scalar_sub(ctx, &sum_s, &sum_s, &cur_s) == P521_OK);
                    }
                }
                CHECK(p521_point_msm(ctx, R1, &s_rand, nt, ps, pp) == P521_OK);
                CHECK(p521_scalar_add(ctx, &sum_s, &sum_s, &s_rand) == P521_OK);
                CHECK(p521_point_mul_gen(ctx, R2, &sum_s) == P521_OK);
                CHECK(p521_point_equal(ctx, R1, R2) == 1);
                free(ps);
                free(pp);
            }
        }

        /* CT Jacobian p521_point_mul edge cases: P=O, r==p aliasing, and k = n - 18 (is_dbl branch) */
        CHECK(p521_point_mul(ctx, R1, &s_rand, inf_pt) == P521_OK);
        CHECK(p521_point_is_infinity(ctx, R1) == 1);
        CHECK(p521_point_copy(R1, G_pt) == P521_OK);
        CHECK(p521_point_mul(ctx, R1, &s_rand, R1) == P521_OK);
        CHECK(p521_point_mul_gen(ctx, R2, &s_rand) == P521_OK);
        CHECK(p521_point_equal(ctx, R1, R2) == 1);
        {
            p521_scalar_t sc_18, nm18;
            CHECK(p521_scalar_from_u64(&sc_18, 18) == P521_OK);
            CHECK(p521_scalar_neg(ctx, &nm18, &sc_18) == P521_OK);
            /* Trigger is_dbl in pt521_jac_madd_ct (acc == -9*P, sel == -9*P) for P = G */
            CHECK(p521_point_mul(ctx, R1, &nm18, G_pt) == P521_OK);
            CHECK(p521_point_mul_gen(ctx, R2, &nm18) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);
            /* Same for a random projective point P with Z != 1 */
            p521_point_t *P_proj = p521_point_new(ctx);
            CHECK(P_proj != NULL);
            CHECK(p521_point_mul_gen(ctx, P_proj, &s_rand) == P521_OK);
            CHECK(p521_point_mul(ctx, R1, &nm18, P_proj) == P521_OK);
            CHECK(p521_point_mul_add(ctx, R2, NULL, &nm18, P_proj) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);
            p521_point_free(P_proj);
        }

        /* Direct differential tests of Lehmer Jacobi (vs Euler) and Lehmer Half-GCD */
        {
            uint64_t a[9];
            /* Edge cases: 0..64, p - 1..p - 8, 2^k, 2^k - 1, p - 2^k (hits steps == 0 fallback) */
            for (uint64_t v = 0; v <= 64ULL; ++v) {
                memset(a, 0, sizeof(a));
                a[0] = v;
                CHECK(p521_test_jacobi_p_vs_euler(a) == 1);
                /* p - v */
                for (int j = 0; j < 8; ++j) a[j] = ~0ULL;
                a[8] = 0x1FFULL;
                if (v > 0ULL) a[0] -= v;
                CHECK(p521_test_jacobi_p_vs_euler(a) == 1);
            }
            for (unsigned int bit = 0; bit <= 520U; bit += 13U) {
                memset(a, 0, sizeof(a));
                a[bit / 64U] = 1ULL << (bit % 64U);
                CHECK(p521_test_jacobi_p_vs_euler(a) == 1);
                /* 2^bit - 1 */
                for (unsigned int j = 0; j < bit / 64U; ++j) a[j] = ~0ULL;
                if (bit % 64U == 0U) {
                    a[bit / 64U] = 0ULL;
                } else {
                    a[bit / 64U] = (1ULL << (bit % 64U)) - 1ULL;
                }
                CHECK(p521_test_jacobi_p_vs_euler(a) == 1);
                /* p - 2^bit */
                for (int j = 0; j < 8; ++j) a[j] = ~0ULL;
                a[8] = 0x1FFULL;
                a[bit / 64U] ^= (1ULL << (bit % 64U));
                CHECK(p521_test_jacobi_p_vs_euler(a) == 1);
            }
            /* Seeded pseudorandom 521-bit values (guaranteed < p) */
            uint64_t prng = 0xD1B54A32D192ED03ULL;
            for (int iter = 0; iter < 256; ++iter) {
                for (int j = 0; j < 8; ++j) {
                    prng = prng * 6364136223846793005ULL + 1442695040888963407ULL;
                    a[j] = prng;
                }
                prng = prng * 6364136223846793005ULL + 1442695040888963407ULL;
                a[8] = prng & 0x1FFULL;
                if (a[8] == 0x1FFULL && a[0] == ~0ULL) a[0] ^= 1ULL;
                CHECK(p521_test_jacobi_p_vs_euler(a) == 1);
            }

            /* Half-GCD: edge values, large-quotient ratios, and 256 seeded random scalars */
            p521_scalar_t hg_cases[40];
            size_t n_hg = 0;
            hg_cases[n_hg++] = sc_one;
            hg_cases[n_hg++] = sc_two;
            hg_cases[n_hg++] = nm1_sc;
            hg_cases[n_hg++] = nm2_sc;
            hg_cases[n_hg++] = s_rand;
            /* (n + 1) / 2 = inv(2) */
            CHECK(p521_scalar_inv(ctx, &hg_cases[n_hg++], &sc_two) == P521_OK);
            /* Powers 2^k and 2^k +/- 1 near 260 and across [1, 520] */
            const unsigned int hg_bits[] = { 1, 2, 63, 64, 128, 255, 259, 260, 261, 262, 320, 448, 512, 520 };
            for (size_t bi = 0; bi < sizeof(hg_bits) / sizeof(hg_bits[0]); ++bi) {
                p521_scalar_t p2;
                memset(&p2, 0, sizeof(p2));
                p2.d[hg_bits[bi] / 64U] = 1ULL << (hg_bits[bi] % 64U);
                hg_cases[n_hg++] = p2;
                if (hg_bits[bi] == 260U || hg_bits[bi] == 261U) {
                    CHECK(p521_scalar_sub(ctx, &hg_cases[n_hg++], &p2, &sc_one) == P521_OK);
                    CHECK(p521_scalar_add(ctx, &hg_cases[n_hg++], &p2, &sc_one) == P521_OK);
                }
            }
            for (size_t i = 0; i < n_hg + 256U; ++i) {
                p521_scalar_t e_sc;
                if (i < n_hg) {
                    e_sc = hg_cases[i];
                } else {
                    for (int j = 0; j < 8; ++j) {
                        prng = prng * 6364136223846793005ULL + 1442695040888963407ULL;
                        e_sc.d[j] = prng;
                    }
                    prng = prng * 6364136223846793005ULL + 1442695040888963407ULL;
                    e_sc.d[8] = prng & 0xFFULL; /* < 2^520 < n */
                    if (p521_scalar_is_zero(&e_sc)) e_sc = sc_one;
                }
                uint64_t v0_w[5], v1_w[5];
                int v0_neg = 0;
                p521_test_half_gcd_n(v0_w, &v0_neg, v1_w, e_sc.d);
                /* Bounds: 1 <= v0 < 2^261 (v0[4] < 32), 1 <= v1 < 2^260 (v1[4] < 16) */
                CHECK(v0_w[4] < (1ULL << 5));
                CHECK(v1_w[4] < (1ULL << 4));
                p521_scalar_t v0_s, v1_s, prod_s;
                memset(&v0_s, 0, sizeof(v0_s));
                memset(&v1_s, 0, sizeof(v1_s));
                memcpy(v0_s.d, v0_w, sizeof(v0_w));
                memcpy(v1_s.d, v1_w, sizeof(v1_w));
                CHECK(!p521_scalar_is_zero(&v0_s));
                CHECK(!p521_scalar_is_zero(&v1_s));
                CHECK(p521_scalar_mul(ctx, &prod_s, &v0_s, &e_sc) == P521_OK);
                if (v0_neg) CHECK(p521_scalar_neg(ctx, &prod_s, &prod_s) == P521_OK);
                CHECK(memcmp(prod_s.d, v1_s.d, sizeof(prod_s.d)) == 0);
            }
        }

        /* Jacobi pubkey validation parity with full point decompression */
        {
            uint8_t cand[P521_PUBKEY_SIZE];
            p521_point_t *tmp_pt = p521_point_new(ctx);
            CHECK(tmp_pt != NULL);
            CHECK(p521_point_to_compressed(ctx, cand, G_pt) == P521_OK);
            CHECK(p521_point_check_compressed(ctx, cand) == P521_OK);
            CHECK(p521_point_check_xonly(ctx, cand + 1) == P521_OK);
            cand[0] ^= 0x01U; /* flip parity: still on curve */
            CHECK(p521_point_check_compressed(ctx, cand) == P521_OK);
            cand[0] = 0x04U; /* bad prefix */
            CHECK(p521_point_check_compressed(ctx, cand) == P521_ERR_INVALID_POINT);
            /* Sweep 32 consecutive x coordinates (hits both QR and non-QR values) */
            cand[0] = 0x02U;
            memset(cand + 1, 0, P521_XONLY_PUBKEY_SIZE);
            for (uint8_t xlo = 0; xlo < 32U; ++xlo) {
                cand[P521_PUBKEY_SIZE - 1] = xlo;
                p521_status_t st_chk = p521_point_check_compressed(ctx, cand);
                p521_status_t st_dec = p521_point_from_compressed(ctx, tmp_pt, cand);
                CHECK(st_chk == st_dec);
                CHECK(p521_point_check_xonly(ctx, cand + 1) == st_dec);
            }
            /* Non-canonical x == p (2^521 - 1) must be rejected */
            memset(cand + 1, 0xFF, P521_XONLY_PUBKEY_SIZE);
            cand[1] = 0x01U;
            CHECK(p521_point_check_compressed(ctx, cand) == P521_ERR_INVALID_POINT);
            CHECK(p521_point_check_xonly(ctx, cand + 1) == P521_ERR_INVALID_POINT);
            p521_point_free(tmp_pt);
        }

        /* Batch point serialization: n=0, 1, 20 (> stack fast path 16), and infinity rejection */
        {
            p521_point_t *bpts[20];
            uint8_t bout[20][P521_PUBKEY_SIZE];
            uint8_t *bptrs[20];
            for (size_t i = 0; i < 20; ++i) {
                bpts[i] = p521_point_new(ctx);
                CHECK(bpts[i] != NULL);
                p521_scalar_t ki;
                CHECK(p521_scalar_from_u64(&ki, (uint64_t)(i + 1U)) == P521_OK);
                CHECK(p521_point_mul_gen(ctx, bpts[i], &ki) == P521_OK);
                bptrs[i] = bout[i];
            }
            CHECK(p521_points_to_compressed_batch(ctx, NULL, NULL, 0U) == P521_OK);
            CHECK(p521_points_to_compressed_batch(ctx, bptrs, bpts, 1U) == P521_OK);
            CHECK(p521_points_to_compressed_batch(ctx, bptrs, bpts, 20U) == P521_OK);
            for (size_t i = 0; i < 20; ++i) {
                uint8_t ref_c[P521_PUBKEY_SIZE];
                CHECK(p521_point_to_compressed(ctx, ref_c, bpts[i]) == P521_OK);
                CHECK(memcmp(bout[i], ref_c, P521_PUBKEY_SIZE) == 0);
            }
            p521_point_t *bad_bpts[3] = { bpts[0], inf_pt, bpts[2] };
            CHECK(p521_points_to_compressed_batch(ctx, bptrs, bad_bpts, 3U) == P521_ERR_INVALID_POINT);
            for (size_t i = 0; i < 20; ++i) p521_point_free(bpts[i]);
        }

        /* Antipa Half-GCD Schnorr equation verifier: edge scalars, inf, and tampered inputs */
        {
            p521_scalar_t a_sk, a_k, a_s, a_tmp;
            p521_point_t *a_P = p521_point_new(ctx);
            p521_point_t *a_R = p521_point_new(ctx);
            CHECK(a_P && a_R);
            CHECK(p521_scalar_random(ctx, &a_sk) == P521_OK);
            CHECK(p521_scalar_random(ctx, &a_k) == P521_OK);
            CHECK(p521_point_mul_gen(ctx, a_P, &a_sk) == P521_OK);
            CHECK(p521_point_mul_gen(ctx, a_R, &a_k) == P521_OK);

            /* Edge challenges including 0, 1, 2^260-1, 2^260, 2^260+1, n-1, random */
            p521_scalar_t e_cases[8];
            e_cases[0] = sc_zero;
            e_cases[1] = sc_one;
            e_cases[2] = nm1_sc;
            e_cases[3] = nm2_sc;
            e_cases[4] = s_rand;
            memset(&e_cases[5], 0, sizeof(e_cases[5]));
            e_cases[5].d[4] = 0x10ULL; /* 2^260 */
            CHECK(p521_scalar_sub(ctx, &e_cases[6], &e_cases[5], &sc_one) == P521_OK); /* 2^260 - 1 */
            CHECK(p521_scalar_add(ctx, &e_cases[7], &e_cases[5], &sc_one) == P521_OK); /* 2^260 + 1 */

            for (size_t i = 0; i < 8; ++i) {
                CHECK(p521_scalar_mul(ctx, &a_tmp, &e_cases[i], &a_sk) == P521_OK);
                CHECK(p521_scalar_add(ctx, &a_s, &a_k, &a_tmp) == P521_OK);
                CHECK(p521_point_verify_schnorr_eq(ctx, &a_s, &e_cases[i], a_P, a_R) == 1);
                CHECK(p521_scalar_add(ctx, &a_tmp, &a_s, &sc_one) == P521_OK);
                CHECK(p521_point_verify_schnorr_eq(ctx, &a_tmp, &e_cases[i], a_P, a_R) == 0);
            }
            /* R == O edge case: s*G - e*P == O when s == e*sk */
            CHECK(p521_scalar_mul(ctx, &a_s, &s_rand, &a_sk) == P521_OK);
            CHECK(p521_point_verify_schnorr_eq(ctx, &a_s, &s_rand, a_P, inf_pt) == 1);
            CHECK(p521_point_verify_schnorr_eq(ctx, &a_k, &s_rand, a_P, inf_pt) == 0);
            /* P == O edge case: s*G == R when s == k */
            CHECK(p521_point_verify_schnorr_eq(ctx, &a_k, &s_rand, inf_pt, a_R) == 1);
            CHECK(p521_point_verify_schnorr_eq(ctx, &sc_zero, &s_rand, inf_pt, inf_pt) == 1);

            p521_point_free(a_P);
            p521_point_free(a_R);
        }

        /* Jacobian Horner polynomial evaluation: x=0, x=1, x=77, affine + projective + infinity */
        {
            p521_point_t *cpts[4];
            for (size_t i = 0; i < 4; ++i) {
                cpts[i] = p521_point_new(ctx);
                CHECK(cpts[i] != NULL);
            }
            p521_scalar_t csc[4];
            CHECK(p521_scalar_from_u64(&csc[0], 3) == P521_OK);
            CHECK(p521_scalar_from_u64(&csc[1], 0) == P521_OK); /* infinity middle coeff */
            CHECK(p521_scalar_from_u64(&csc[2], 5) == P521_OK);
            CHECK(p521_scalar_from_u64(&csc[3], 11) == P521_OK);
            for (size_t i = 0; i < 4; ++i) {
                CHECK(p521_point_mul_gen(ctx, cpts[i], &csc[i]) == P521_OK);
            }
            CHECK(p521_point_eval_poly_u32(ctx, R1, cpts, 0U, 77U) == P521_OK);
            CHECK(p521_point_is_infinity(ctx, R1) == 1);
            CHECK(p521_point_eval_poly_u32(ctx, R1, cpts, 4U, 0U) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, cpts[0]) == 1);
            /* 3 + 0*77 + 5*77^2 + 11*77^3 = 3 + 29645 + 5021863 = 5051511 */
            CHECK(p521_point_eval_poly_u32(ctx, R1, cpts, 4U, 77U) == P521_OK);
            p521_scalar_t exp_poly;
            CHECK(p521_scalar_from_u64(&exp_poly, 5051511ULL) == P521_OK);
            CHECK(p521_point_mul_gen(ctx, R2, &exp_poly) == P521_OK);
            CHECK(p521_point_equal(ctx, R1, R2) == 1);
            for (size_t i = 0; i < 4; ++i) p521_point_free(cpts[i]);
        }

        /* Direct verify_xonly_even checks: even-Y, odd-Y (reject), wrong-X (reject), inf, non-canonical */
        uint8_t gx[P521_XONLY_PUBKEY_SIZE], rx[P521_XONLY_PUBKEY_SIZE];
        int g_odd = 0;
        CHECK(p521_point_to_xonly(ctx, gx, &g_odd, G_pt) == P521_OK);
        CHECK(p521_point_verify_xonly_even(ctx, G_pt, gx) == (g_odd == 0));
        CHECK(p521_point_verify_xonly_even(ctx, neg_G, gx) == (g_odd == 1));
        CHECK(p521_point_verify_xonly_even(ctx, inf_pt, gx) == 0);

        /* Projective point (Z != 1) with even y vs odd y and wrong x */
        int r_odd = 0;
        CHECK(p521_point_to_xonly(ctx, rx, &r_odd, R2) == P521_OK);
        if (r_odd) CHECK(p521_point_neg(ctx, R2, R2) == P521_OK);
        CHECK(p521_point_verify_xonly_even(ctx, R2, rx) == 1);
        CHECK(p521_point_neg(ctx, R1, R2) == P521_OK);
        CHECK(p521_point_verify_xonly_even(ctx, R1, rx) == 0);
        rx[P521_XONLY_PUBKEY_SIZE - 1] ^= 0x01U;
        CHECK(p521_point_verify_xonly_even(ctx, R2, rx) == 0);
        uint8_t bad_fe[P521_XONLY_PUBKEY_SIZE];
        memset(bad_fe, 0xFF, sizeof(bad_fe));
        CHECK(p521_point_verify_xonly_even(ctx, R2, bad_fe) == 0);

        p521_point_free(G_pt);
        p521_point_free(neg_G);
        p521_point_free(inf_pt);
        p521_point_free(R1);
        p521_point_free(R2);
    }

    /* Unreduced p + y Mersenne limb parity regression checks (small y = 3 and y = p - 5) */
    {
        uint8_t pt_y3[P521_PUBKEY_SIZE], pt_even_y[P521_PUBKEY_SIZE], out_comp[P521_PUBKEY_SIZE];
        hex_to_bytes(pt_y3, sizeof(pt_y3),
            "0300d0e33072977c55c20e3ce3b2b5c3c852c1a490cc94d4e72da69aeb16ac8d4a79"
            "e7910bd77daca38fed81c58feba02abdc9c1b03cfa4f4b8ecc0492d4c39edb8593");
        hex_to_bytes(pt_even_y, sizeof(pt_even_y),
            "0201ffd8039dc64fe6497ece809915d331305b319b4c0e3e4082a802fac04a1b7fee"
            "5817f10ac2d9aa339f4e38bd7400eadf0732f8849d50046864e77fd8040c523fe5");

        p521_point_t *P_a = p521_point_new(ctx);
        p521_point_t *P_b = p521_point_new(ctx);
        p521_scalar_t one_sc;
        CHECK(P_a && P_b);
        CHECK(p521_scalar_from_u64(&one_sc, 1) == P521_OK);

        CHECK(p521_point_from_compressed(ctx, P_a, pt_y3) == P521_OK);
        CHECK(p521_point_mul(ctx, P_b, &one_sc, P_a) == P521_OK);
        CHECK(p521_point_equal(ctx, P_a, P_b) == 1);
        CHECK(p521_point_has_odd_y(ctx, P_b) == 1);
        CHECK(p521_point_to_compressed(ctx, out_comp, P_b) == P521_OK);
        CHECK(memcmp(out_comp, pt_y3, P521_PUBKEY_SIZE) == 0);

        CHECK(p521_point_from_compressed(ctx, P_a, pt_even_y) == P521_OK);
        CHECK(p521_point_has_odd_y(ctx, P_a) == 0);
        CHECK(p521_point_to_compressed(ctx, out_comp, P_a) == P521_OK);
        CHECK(memcmp(out_comp, pt_even_y, P521_PUBKEY_SIZE) == 0);

        p521_point_free(P_a);
        p521_point_free(P_b);
    }
}

/* ============================================================================
 * 2. Schnorr Signatures (including Python cross-vector & Batch Verify)
 * ============================================================================ */

static void test_schnorr(p521_ctx_t *ctx) {
    printf("[2/%d] Testing BIP340-style P-521 Schnorr, keypair signing & batch verify...\n", TOTAL_SUITES);

    /* Cross-implementation test vector from scripts/ref_p521_schnorr.py */
    uint8_t sk1[P521_SCALAR_SIZE];
    uint8_t expected_pk1[P521_PUBKEY_SIZE];
    uint8_t expected_sig1[P521_SIG_SIZE];
    hex_to_bytes(sk1, sizeof(sk1),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0");
    hex_to_bytes(expected_pk1, sizeof(expected_pk1),
        "0200a830660337cedf2e838340f9eb9ea2432aedae19c20bdd5aec90c87b584e3287"
        "16a73c67f549974a552f44584bc7a2e32d56e31acb94929125afc7a9104db2ebc4");
    hex_to_bytes(expected_sig1, sizeof(expected_sig1),
        "01c9d7f06d37c5511d62723c7ae18b2be34fc2ff044c1bff3b3e4f8fe205c3464bf4"
        "bf6ca855888e17c13488ac385aed61bc227a19c861c30c7d5f45af5676b40d920137"
        "c628fa72ac681d4ff7603d76917e1291fb25391a5040f684c94487bf2e1edfcf8ce7"
        "936e7d9f279f425f1afee634a74b1df67c262fb14d79fffe03b231927765");

    uint8_t pk1[P521_PUBKEY_SIZE];
    CHECK(p521_pubkey_create(ctx, pk1, sk1) == P521_OK);
    CHECK(memcmp(pk1, expected_pk1, P521_PUBKEY_SIZE) == 0);

    uint8_t aux1[P521_AUX_RAND_SIZE];
    for (size_t i = 0; i < sizeof(aux1); ++i) aux1[i] = (uint8_t)i;
    const uint8_t *msg1 = (const uint8_t *)"p521-schnorr test vector 1";
    size_t msg1_len = strlen((const char *)msg1);

    uint8_t sig1[P521_SIG_SIZE];
    CHECK(p521_schnorr_sign(ctx, sig1, msg1, msg1_len, sk1, aux1) == P521_OK);
    CHECK(memcmp(sig1, expected_sig1, P521_SIG_SIZE) == 0);
    CHECK(p521_schnorr_verify(ctx, sig1, msg1, msg1_len, pk1 + 1) == P521_OK);

    /* Keypair fast-path must produce bit-identical signatures for both even-y (sk1) and odd-y (sk2) */
    p521_keypair_t kp1;
    uint8_t sig1_kp[P521_SIG_SIZE];
    CHECK(p521_keypair_create(ctx, &kp1, sk1) == P521_OK);
    CHECK(p521_schnorr_sign_keypair(ctx, sig1_kp, msg1, msg1_len, &kp1, aux1) == P521_OK);
    CHECK(memcmp(sig1_kp, expected_sig1, P521_SIG_SIZE) == 0);

    /* Self-verification must finish before writing to overlapping message storage. */
    memcpy(sig1_kp, msg1, msg1_len);
    CHECK(p521_schnorr_sign_and_verify(ctx, sig1_kp, sig1_kp, msg1_len, sk1, aux1) == P521_OK);
    CHECK(memcmp(sig1_kp, expected_sig1, P521_SIG_SIZE) == 0);
    memcpy(sig1_kp, msg1, msg1_len);
    CHECK(p521_schnorr_sign_keypair_and_verify(ctx, sig1_kp, sig1_kp, msg1_len, &kp1, aux1) == P521_OK);
    CHECK(memcmp(sig1_kp, expected_sig1, P521_SIG_SIZE) == 0);

    /* Each signer allocates a public point and R. Only self-checks need a third. */
    p521_test_fail_nth_point_alloc(3);
    CHECK(p521_schnorr_sign(ctx, sig1_kp, msg1, msg1_len, sk1, aux1) == P521_OK);
    p521_test_fail_nth_point_alloc(3);
    CHECK(p521_schnorr_sign_and_verify(ctx, sig1_kp, msg1, msg1_len, sk1, aux1) == P521_ERR_ALLOC);
    CHECK(all_zero(sig1_kp, sizeof(sig1_kp)));
    p521_test_fail_nth_point_alloc(3);
    CHECK(p521_schnorr_sign_keypair(ctx, sig1_kp, msg1, msg1_len, &kp1, aux1) == P521_OK);
    p521_test_fail_nth_point_alloc(3);
    CHECK(p521_schnorr_sign_keypair_and_verify(ctx, sig1_kp, msg1, msg1_len, &kp1, aux1) == P521_ERR_ALLOC);
    CHECK(all_zero(sig1_kp, sizeof(sig1_kp)));
    p521_memzero(&kp1, sizeof(kp1));

    uint8_t sk2_odd[P521_SCALAR_SIZE];
    hex_to_bytes(sk2_odd, sizeof(sk2_odd),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
    p521_keypair_t kp2_odd;
    uint8_t sig2_a[P521_SIG_SIZE], sig2_b[P521_SIG_SIZE];
    CHECK(p521_keypair_create(ctx, &kp2_odd, sk2_odd) == P521_OK);
    CHECK(kp2_odd.pubkey[0] == 0x03);
    CHECK(p521_schnorr_sign(ctx, sig2_a, msg1, msg1_len, sk2_odd, aux1) == P521_OK);
    CHECK(p521_schnorr_sign_keypair(ctx, sig2_b, msg1, msg1_len, &kp2_odd, aux1) == P521_OK);
    CHECK(memcmp(sig2_a, sig2_b, P521_SIG_SIZE) == 0);
    CHECK(p521_schnorr_verify(ctx, sig2_b, msg1, msg1_len, kp2_odd.pubkey + 1) == P521_OK);

    /* Checked signing detects inconsistent cached keys. Both modes validate encodings. */
    {
        uint8_t bad_sig[P521_SIG_SIZE];
        uint8_t zero_tw[P521_SCALAR_SIZE] = {0};

        /* 1. Secret sk1 paired with sk2_odd's public key -> must fail with INVALID_KEY */
        p521_keypair_t mismatch_kp;
        CHECK(p521_keypair_create(ctx, &mismatch_kp, sk1) == P521_OK);
        memcpy(mismatch_kp.pubkey, kp2_odd.pubkey, P521_PUBKEY_SIZE);
        memset(bad_sig, 0xA5, sizeof(bad_sig));
        CHECK(p521_schnorr_sign_keypair_and_verify(ctx, bad_sig, msg1, msg1_len,
                                                   &mismatch_kp, aux1) == P521_ERR_INVALID_KEY);
        CHECK(all_zero(bad_sig, sizeof(bad_sig)));
        /* Even a zero tweak on a mismatched keypair must fail and wipe keypair */
        CHECK(p521_keypair_xonly_tweak_add(ctx, &mismatch_kp, zero_tw) == P521_ERR_INVALID_KEY);
        CHECK(all_zero(&mismatch_kp, sizeof(mismatch_kp)));

        /* 2. Flipped parity byte (0x03 -> 0x02) on kp2_odd -> must fail with INVALID_KEY */
        p521_keypair_t bad_par_kp = kp2_odd;
        bad_par_kp.pubkey[0] = 0x02U;
        CHECK(p521_schnorr_sign_keypair_and_verify(ctx, bad_sig, msg1, msg1_len,
                                                   &bad_par_kp, aux1) == P521_ERR_INVALID_KEY);
        CHECK(p521_keypair_xonly_tweak_add(ctx, &bad_par_kp, zero_tw) == P521_ERR_INVALID_KEY);

        /* 3. Canonical off-curve x coordinate in keypair.pubkey -> must fail with INVALID_KEY */
        p521_keypair_t off_curve_kp = kp2_odd;
        memset(off_curve_kp.pubkey + 1, 0, P521_XONLY_PUBKEY_SIZE);
        off_curve_kp.pubkey[P521_PUBKEY_SIZE - 1] = 3;
        CHECK(p521_schnorr_sign_keypair(ctx, bad_sig, msg1, msg1_len, &off_curve_kp, aux1) == P521_ERR_INVALID_KEY);
        CHECK(p521_schnorr_sign_keypair_and_verify(ctx, bad_sig, msg1, msg1_len,
                                                   &off_curve_kp, aux1) == P521_ERR_INVALID_KEY);
        p521_memzero(&off_curve_kp, sizeof(off_curve_kp));
    }
    p521_memzero(&kp2_odd, sizeof(kp2_odd));

    /* Bit flips must fail */
    sig1[0] ^= 0x01;
    CHECK(p521_schnorr_verify(ctx, sig1, msg1, msg1_len, pk1 + 1) == P521_ERR_VERIFY_FAILED);
    sig1[0] ^= 0x01;
    sig1[P521_SIG_SIZE - 1] ^= 0x01;
    CHECK(p521_schnorr_verify(ctx, sig1, msg1, msg1_len, pk1 + 1) == P521_ERR_VERIFY_FAILED);
    sig1[P521_SIG_SIZE - 1] ^= 0x01;
    CHECK(p521_schnorr_verify(ctx, sig1, (const uint8_t *)"wrong", 5, pk1 + 1) == P521_ERR_VERIFY_FAILED);

    /* Empty message + NULL aux_rand (CSPRNG) */
    uint8_t empty_sig[P521_SIG_SIZE];
    CHECK(p521_schnorr_sign(ctx, empty_sig, (const uint8_t *)"", 0, sk1, NULL) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, empty_sig, (const uint8_t *)"", 0, pk1 + 1) == P521_OK);
    CHECK(p521_schnorr_sign_and_verify(ctx, empty_sig, NULL, 0, sk1, NULL) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, empty_sig, NULL, 0, pk1 + 1) == P521_OK);

    /* Batch verification (0, 1, and 16 signatures -> exercises w=5 signed-digit Pippenger) */
    enum { BATCH_N = 16 };
    uint8_t sks[BATCH_N][P521_SCALAR_SIZE];
    uint8_t xpks[BATCH_N][P521_XONLY_PUBKEY_SIZE];
    uint8_t sigs[BATCH_N][P521_SIG_SIZE];
    uint8_t msgs[BATCH_N][16];
    const uint8_t *sig_ptrs[BATCH_N];
    const uint8_t *msg_ptrs[BATCH_N];
    size_t msg_lens[BATCH_N];
    const uint8_t *pk_ptrs[BATCH_N];

    for (size_t i = 0; i < BATCH_N; ++i) {
        CHECK(p521_seckey_generate(ctx, sks[i]) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ctx, xpks[i], NULL, sks[i]) == P521_OK);
        memset(msgs[i], (int)(i + 1), sizeof(msgs[i]));
        CHECK(p521_schnorr_sign(ctx, sigs[i], msgs[i], sizeof(msgs[i]), sks[i], NULL) == P521_OK);
        sig_ptrs[i] = sigs[i];
        msg_ptrs[i] = msgs[i];
        msg_lens[i] = sizeof(msgs[i]);
        pk_ptrs[i] = xpks[i];
    }
    CHECK(p521_schnorr_batch_verify(ctx, 0, NULL, NULL, NULL, NULL) == P521_OK);
    CHECK(p521_schnorr_batch_verify(ctx, 1, sig_ptrs, msg_ptrs, msg_lens, pk_ptrs) == P521_OK);
    CHECK(p521_schnorr_batch_verify(ctx, BATCH_N, sig_ptrs, msg_ptrs, msg_lens, pk_ptrs) == P521_OK);

    /* Corrupt one signature in batch -> must fail */
    sigs[5][100] ^= 0x80;
    CHECK(p521_schnorr_batch_verify(ctx, BATCH_N, sig_ptrs, msg_ptrs, msg_lens, pk_ptrs) == P521_ERR_VERIFY_FAILED);
}

/* ============================================================================
 * 3. Key Tweaking (Plain & X-Only)
 * ============================================================================ */

static void test_tweaking(p521_ctx_t *ctx) {
    printf("[3/%d] Testing plain, x-only, and keypair tweaking (with Python KAT)...\n", TOTAL_SUITES);

    /* Python KAT vector: x-only tweak on an ODD-y secret key (sk2 -> 0x03 prefix) */
    uint8_t sk2[P521_SCALAR_SIZE], tw_scalar[P521_SCALAR_SIZE];
    uint8_t expected_tw_sk2[P521_SCALAR_SIZE], expected_tw_xpk2[P521_XONLY_PUBKEY_SIZE];
    hex_to_bytes(sk2, sizeof(sk2),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
    hex_to_bytes(tw_scalar, sizeof(tw_scalar),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");
    hex_to_bytes(expected_tw_sk2, sizeof(expected_tw_sk2),
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9"
        "53abcfef4de16b6289f951bc8dc382cf4deb2234285e2cb5d5ad17a238025119");
    hex_to_bytes(expected_tw_xpk2, sizeof(expected_tw_xpk2),
        "00f3545cca37a6adf82867591c804b9ad0a719ae9a1655f24b1da231b47603e00cb4"
        "70cae87e267f48c3f8e71cb1bf533526d3adeabbfe142d531f215c1fdf3d0e7e");

    uint8_t xpk2_in[P521_XONLY_PUBKEY_SIZE];
    int in_par = -1;
    CHECK(p521_xonly_pubkey_create(ctx, xpk2_in, &in_par, sk2) == P521_OK);
    CHECK(in_par == 1); /* confirms sk2*G has odd y */

    uint8_t kat_sk_out[P521_SCALAR_SIZE], kat_xpk_out[P521_XONLY_PUBKEY_SIZE];
    int kat_par = -1;
    CHECK(p521_xonly_seckey_tweak_add(ctx, kat_sk_out, sk2, tw_scalar) == P521_OK);
    CHECK(p521_xonly_pubkey_tweak_add(ctx, kat_xpk_out, &kat_par, xpk2_in, tw_scalar) == P521_OK);
    CHECK(memcmp(kat_sk_out, expected_tw_sk2, P521_SCALAR_SIZE) == 0);
    CHECK(memcmp(kat_xpk_out, expected_tw_xpk2, P521_XONLY_PUBKEY_SIZE) == 0);
    CHECK(kat_par == 0);

    /* p521_keypair_xonly_tweak_add must produce identical seckey and compressed pubkey */
    p521_keypair_t kp2;
    CHECK(p521_keypair_create(ctx, &kp2, sk2) == P521_OK);
    CHECK(p521_keypair_xonly_tweak_add(ctx, &kp2, tw_scalar) == P521_OK);
    CHECK(memcmp(kp2.seckey, expected_tw_sk2, P521_SCALAR_SIZE) == 0);
    CHECK(kp2.pubkey[0] == 0x02);
    CHECK(memcmp(kp2.pubkey + 1, expected_tw_xpk2, P521_XONLY_PUBKEY_SIZE) == 0);

    /* Tweaking to the point at infinity (d_even + tweak == 0 mod n):
     * since sk2 has odd y, d_even = n - sk2, so tweak = sk2 cancels d_even to 0! */
    uint8_t inf_sk[P521_SCALAR_SIZE], inf_xpk[P521_XONLY_PUBKEY_SIZE];
    CHECK(p521_xonly_seckey_tweak_add(ctx, inf_sk, sk2, sk2) == P521_ERR_INVALID_KEY);
    CHECK(p521_xonly_pubkey_tweak_add(ctx, inf_xpk, NULL, xpk2_in, sk2) == P521_ERR_INVALID_POINT);
    CHECK(p521_keypair_create(ctx, &kp2, sk2) == P521_OK);
    CHECK(p521_keypair_xonly_tweak_add(ctx, &kp2, sk2) == P521_ERR_INVALID_KEY);
    CHECK(all_zero(&kp2, sizeof(kp2)));
    CHECK(p521_keypair_create(ctx, &kp2, sk2) == P521_OK);
    CHECK(p521_keypair_xonly_tweak_add(ctx, &kp2, NULL) == P521_ERR_INVALID_ARG);
    CHECK(all_zero(&kp2, sizeof(kp2)));
    for (size_t i = 1; i <= 3; ++i) {
        CHECK(p521_keypair_create(ctx, &kp2, sk2) == P521_OK);
        p521_test_fail_nth_point_alloc(i);
        CHECK(p521_keypair_xonly_tweak_add(ctx, &kp2, tw_scalar) == P521_ERR_ALLOC);
        CHECK(all_zero(&kp2, sizeof(kp2)));
    }

    for (int trial = 0; trial < 8; ++trial) {
        uint8_t sk[P521_SCALAR_SIZE], tweak[P521_SCALAR_SIZE];
        uint8_t pk[P521_PUBKEY_SIZE], xpk[P521_XONLY_PUBKEY_SIZE];
        CHECK(p521_seckey_generate(ctx, sk) == P521_OK);
        CHECK(p521_seckey_generate(ctx, tweak) == P521_OK);
        CHECK(p521_pubkey_create(ctx, pk, sk) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ctx, xpk, NULL, sk) == P521_OK);

        /* Plain tweak */
        uint8_t sk_tw[P521_SCALAR_SIZE], pk_tw1[P521_PUBKEY_SIZE], pk_tw2[P521_PUBKEY_SIZE];
        CHECK(p521_seckey_tweak_add(ctx, sk_tw, sk, tweak) == P521_OK);
        CHECK(p521_pubkey_tweak_add(ctx, pk_tw1, pk, tweak) == P521_OK);
        CHECK(p521_pubkey_create(ctx, pk_tw2, sk_tw) == P521_OK);
        CHECK(memcmp(pk_tw1, pk_tw2, P521_PUBKEY_SIZE) == 0);

        /* X-only tweak + sign/verify */
        uint8_t xsk_tw[P521_SCALAR_SIZE], xpk_tw1[P521_XONLY_PUBKEY_SIZE], xpk_tw2[P521_XONLY_PUBKEY_SIZE];
        int p1 = -1, p2 = -1;
        CHECK(p521_xonly_seckey_tweak_add(ctx, xsk_tw, sk, tweak) == P521_OK);
        CHECK(p521_xonly_pubkey_tweak_add(ctx, xpk_tw1, &p1, xpk, tweak) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ctx, xpk_tw2, &p2, xsk_tw) == P521_OK);
        CHECK(memcmp(xpk_tw1, xpk_tw2, P521_XONLY_PUBKEY_SIZE) == 0);
        CHECK(p1 == p2);

        const uint8_t msg[] = "tweaked message";
        uint8_t sig[P521_SIG_SIZE];
        CHECK(p521_schnorr_sign(ctx, sig, msg, sizeof(msg) - 1, xsk_tw, NULL) == P521_OK);
        CHECK(p521_schnorr_verify(ctx, sig, msg, sizeof(msg) - 1, xpk_tw1) == P521_OK);
    }
}

/* ============================================================================
 * 4. MuSig2 (BIP327-Adapted)
 * ============================================================================ */

static void test_musig2(p521_ctx_t *ctx) {
    printf("[4/%d] Testing MuSig2 (KeyAgg, duplicate-key KAT, tweaking, signing)...\n", TOTAL_SUITES);

    /* Cross-verify KeyAgg against Python reference */
    uint8_t sk1[P521_SCALAR_SIZE], sk2[P521_SCALAR_SIZE];
    uint8_t pk1[P521_PUBKEY_SIZE], pk2[P521_PUBKEY_SIZE];
    uint8_t expected_Q[P521_PUBKEY_SIZE];
    hex_to_bytes(sk1, sizeof(sk1),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0");
    hex_to_bytes(sk2, sizeof(sk2),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
    hex_to_bytes(expected_Q, sizeof(expected_Q),
        "030096131ffcfe3ffeaa198d2226a0dd5c86ff31bb28c75710b6574138bc4ad7ba33"
        "837fa4232c225d8f871d11ff4878ba5c5342b9542052ed52c6bfa507a1e137e015");

    CHECK(p521_pubkey_create(ctx, pk1, sk1) == P521_OK);
    CHECK(p521_pubkey_create(ctx, pk2, sk2) == P521_OK);

    const uint8_t *pks2[2] = { pk1, pk2 };
    p521_musig_keyagg_t keyagg;
    uint8_t agg_xpk[P521_XONLY_PUBKEY_SIZE];
    CHECK(p521_musig_keyagg(ctx, &keyagg, agg_xpk, pks2, 2) == P521_OK);
    CHECK(memcmp(keyagg.Q, expected_Q, P521_PUBKEY_SIZE) == 0);

    /* Python KAT vector: 3-signer duplicate-key [pk1, pk1, pk2] + plain & x-only tweaks */
    {
        const uint8_t *pks_dup[3] = { pk1, pk1, pk2 };
        p521_musig_keyagg_t ka_dup;
        uint8_t xpk_dup[P521_XONLY_PUBKEY_SIZE];
        CHECK(p521_musig_keyagg(ctx, &ka_dup, xpk_dup, pks_dup, 3) == P521_OK);
        CHECK(ka_dup.has_pk2 == 1);
        CHECK(memcmp(ka_dup.pk2, pk2, P521_PUBKEY_SIZE) == 0);

        /* An odd aggregate entering the x-only step must negate both accumulators. */
        p521_musig_keyagg_t odd_ka = ka_dup;
        uint8_t small[P521_SCALAR_SIZE] = {0};
        int odd = -1;
        small[P521_SCALAR_SIZE - 1] = 2;
        CHECK(p521_musig_keyagg_tweak(ctx, &odd_ka, NULL, &odd, small, 0) == P521_OK);
        CHECK(odd == 1);
        small[P521_SCALAR_SIZE - 1] = 7;
        CHECK(p521_musig_keyagg_tweak(ctx, &odd_ka, NULL, &odd, small, 1) == P521_OK);
        CHECK(odd == 1);
        small[P521_SCALAR_SIZE - 1] = 5;
        CHECK(memcmp(odd_ka.tacc, small, sizeof(small)) == 0);
        hex_to_bytes(small, sizeof(small),
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
            "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408");
        CHECK(memcmp(odd_ka.gacc, small, sizeof(small)) == 0);

        uint8_t tw_plain[P521_SCALAR_SIZE], tw_xonly[P521_SCALAR_SIZE];
        uint8_t expected_dup_Q[P521_PUBKEY_SIZE], expected_dup_sig[P521_SIG_SIZE];
        uint8_t expected_dup_psigs[3][P521_MUSIG_PARTIAL_SIZE];
        hex_to_bytes(tw_plain, sizeof(tw_plain),
            "00000000000000000000000000000000000000000000000000000000000000000000"
            "1111111111111111111111111111111111111111111111111111111111111111");
        hex_to_bytes(tw_xonly, sizeof(tw_xonly),
            "00000000000000000000000000000000000000000000000000000000000000000000"
            "2222222222222222222222222222222222222222222222222222222222222222");
        hex_to_bytes(expected_dup_Q, sizeof(expected_dup_Q),
            "0301caf0d8dfb3972b027bba7d8d0bad055519b2c66d81fd9e61212164907be4c0de"
            "169b090f969fbaa172d971d569881de4674d8810e83799c627da0efdf68545b46a");
        hex_to_bytes(expected_dup_psigs[0], P521_MUSIG_PARTIAL_SIZE,
            "00393251b35275eff423f5fd4f956d61fb26c5006344da26ca579335431136664abb"
            "bea948f3ebb176e5252e1734d7842708a8928857528e6c58e5e1354501909c61");
        hex_to_bytes(expected_dup_psigs[1], P521_MUSIG_PARTIAL_SIZE,
            "0058d282e156c00c3661df6dbd0c72ab67f4242d5979dbd4115b0406f1d1569aae91"
            "db5a9768b5f1f7ceb6fbfbdc6b6d1da599df4f77812da7b1a1cc87b5899d1371");
        hex_to_bytes(expected_dup_psigs[2], P521_MUSIG_PARTIAL_SIZE,
            "018779352fca5d6d903f2a07e9516ce2171d081f95246a2eb7c113a7f09600c1efd0"
            "8858f1ffed49a0b83f02058bdc6c6a3153895fa9c55929f64bf5636f989463eb");
        hex_to_bytes(expected_dup_sig, sizeof(expected_dup_sig),
            "01ab47a229fee2d6001c62ff6078fca3f3a78c98124c51b963ebaac5a08bedf5c240"
            "863d3382e40f200ee97f999e951c0605751d27b1846a06d17cf77dfd0bfa633701d5"
            "63d22978f5473b7cae3fb8edcb74e1602efd5d89ec7792ac2899e67a18f5874d7cd8"
            "1a70621dfd6d9e6ec6c1312082cb3900a7df5e46c42054143fe1532968fb");

        CHECK(p521_musig_keyagg_tweak(ctx, &ka_dup, xpk_dup, NULL, tw_plain, 0) == P521_OK);
        CHECK(p521_musig_keyagg_tweak(ctx, &ka_dup, xpk_dup, NULL, tw_xonly, 1) == P521_OK);
        CHECK(memcmp(ka_dup.Q, expected_dup_Q, P521_PUBKEY_SIZE) == 0);

        const uint8_t dup_msg[] = "MuSig2 duplicate-key tweaked KAT";
        const size_t dup_msg_len = sizeof(dup_msg) - 1;
        uint8_t r0[64], r1_seed[64], r2_seed[64];
        for (size_t i = 0; i < 64; ++i) {
            r0[i] = (uint8_t)(0x10U + i);
            r1_seed[i] = (uint8_t)(0x50U + i);
            r2_seed[i] = (uint8_t)(0x90U + i);
        }
        p521_musig_secnonce_t d_sn[3];
        uint8_t d_pn[3][P521_MUSIG_PUBNONCE_SIZE];
        CHECK(p521_musig_nonce_gen_internal_det(ctx, &d_sn[0], d_pn[0], r0,
                                                sk1, pk1, xpk_dup, dup_msg, dup_msg_len, NULL, 0) == P521_OK);
        CHECK(p521_musig_nonce_gen_internal_det(ctx, &d_sn[1], d_pn[1], r1_seed,
                                                NULL, pk1, NULL, NULL, 0,
                                                (const uint8_t *)"ctx", 3) == P521_OK);
        CHECK(p521_musig_nonce_gen_internal_det(ctx, &d_sn[2], d_pn[2], r2_seed,
                                                sk2, pk2, xpk_dup, dup_msg, dup_msg_len,
                                                (const uint8_t *)"ctx2", 4) == P521_OK);

        const uint8_t *d_pn_ptrs[3] = { d_pn[0], d_pn[1], d_pn[2] };
        uint8_t d_aggnonce[P521_MUSIG_AGGNONCE_SIZE];
        p521_musig_session_t d_sess;
        CHECK(p521_musig_nonce_agg(ctx, d_aggnonce, d_pn_ptrs, 3) == P521_OK);
        CHECK(p521_musig_nonce_process(ctx, &d_sess, d_aggnonce, dup_msg, dup_msg_len, &ka_dup) == P521_OK);

        const uint8_t *d_sks[3] = { sk1, sk1, sk2 };
        uint8_t d_psigs[3][P521_MUSIG_PARTIAL_SIZE];
        const uint8_t *d_psig_ptrs[3] = { d_psigs[0], d_psigs[1], d_psigs[2] };
        for (size_t i = 0; i < 3; ++i) {
            /* Both types of signer interoperate in a single aggregate. */
            p521_status_t st = (i == 0)
                ? p521_musig_partial_sign_and_verify(ctx, d_psigs[i], &d_sn[i], d_sks[i], &ka_dup, &d_sess)
                : p521_musig_partial_sign(ctx, d_psigs[i], &d_sn[i], d_sks[i], &ka_dup, &d_sess);
            CHECK(st == P521_OK);
            CHECK(all_zero(&d_sn[i], sizeof(d_sn[i])));
            CHECK(memcmp(d_psigs[i], expected_dup_psigs[i], P521_MUSIG_PARTIAL_SIZE) == 0);
            CHECK(p521_musig_partial_sig_verify(ctx, d_psigs[i], d_pn[i], pks_dup[i], &ka_dup, &d_sess) == P521_OK);
        }
        uint8_t d_sig[P521_SIG_SIZE];
        CHECK(p521_musig_partial_sig_agg(ctx, d_sig, &d_sess, d_psig_ptrs, 3) == P521_OK);
        CHECK(memcmp(d_sig, expected_dup_sig, P521_SIG_SIZE) == 0);
        CHECK(p521_schnorr_verify(ctx, d_sig, dup_msg, dup_msg_len, xpk_dup) == P521_OK);
    }

    /* All-identical pubkeys [pk1, pk1] (has_pk2 == 0) end-to-end check */
    {
        const uint8_t *pks_same[2] = { pk1, pk1 };
        p521_musig_keyagg_t ka_same;
        uint8_t xpk_same[P521_XONLY_PUBKEY_SIZE];
        CHECK(p521_musig_keyagg(ctx, &ka_same, xpk_same, pks_same, 2) == P521_OK);
        CHECK(ka_same.has_pk2 == 0);

        p521_musig_secnonce_t s_sn[2];
        uint8_t s_pn[2][P521_MUSIG_PUBNONCE_SIZE];
        const uint8_t *s_pn_ptrs[2] = { s_pn[0], s_pn[1] };
        const uint8_t same_msg[] = "identical-keys";
        for (size_t i = 0; i < 2; ++i) {
            CHECK(p521_musig_nonce_gen(ctx, &s_sn[i], s_pn[i], NULL, sk1, pk1,
                                       xpk_same, same_msg, sizeof(same_msg) - 1, NULL, 0) == P521_OK);
        }
        uint8_t s_agg[P521_MUSIG_AGGNONCE_SIZE];
        p521_musig_session_t s_sess;
        CHECK(p521_musig_nonce_agg(ctx, s_agg, s_pn_ptrs, 2) == P521_OK);
        CHECK(p521_musig_nonce_process(ctx, &s_sess, s_agg, same_msg, sizeof(same_msg) - 1, &ka_same) == P521_OK);
        uint8_t s_ps[2][P521_MUSIG_PARTIAL_SIZE];
        const uint8_t *s_ps_ptrs[2] = { s_ps[0], s_ps[1] };
        for (size_t i = 0; i < 2; ++i) {
            CHECK(p521_musig_partial_sign(ctx, s_ps[i], &s_sn[i], sk1, &ka_same, &s_sess) == P521_OK);
            CHECK(p521_musig_partial_sig_verify(ctx, s_ps[i], s_pn[i], pk1, &ka_same, &s_sess) == P521_OK);
        }
        uint8_t s_sig[P521_SIG_SIZE];
        CHECK(p521_musig_partial_sig_agg(ctx, s_sig, &s_sess, s_ps_ptrs, 2) == P521_OK);
        CHECK(p521_schnorr_verify(ctx, s_sig, same_msg, sizeof(same_msg) - 1, xpk_same) == P521_OK);
    }

    /* Full 3-of-3 signing with chained plain + x-only tweaks */
    enum { N_SIGNERS = 3 };
    uint8_t sks[N_SIGNERS][P521_SCALAR_SIZE];
    uint8_t pks[N_SIGNERS][P521_PUBKEY_SIZE];
    const uint8_t *pk_ptrs[N_SIGNERS];
    for (size_t i = 0; i < N_SIGNERS; ++i) {
        CHECK(p521_seckey_generate(ctx, sks[i]) == P521_OK);
        CHECK(p521_pubkey_create(ctx, pks[i], sks[i]) == P521_OK);
        pk_ptrs[i] = pks[i];
    }

    CHECK(p521_musig_keyagg(ctx, &keyagg, agg_xpk, pk_ptrs, N_SIGNERS) == P521_OK);

    uint8_t tw1[P521_SCALAR_SIZE], tw2[P521_SCALAR_SIZE];
    CHECK(p521_seckey_generate(ctx, tw1) == P521_OK);
    CHECK(p521_seckey_generate(ctx, tw2) == P521_OK);
    CHECK(p521_musig_keyagg_tweak(ctx, &keyagg, agg_xpk, NULL, tw1, 0) == P521_OK);
    CHECK(p521_musig_keyagg_tweak(ctx, &keyagg, agg_xpk, NULL, tw2, 1) == P521_OK);

    const uint8_t msg[] = "P-521 MuSig2 tweaked aggregate signature";
    p521_musig_secnonce_t secnonces[N_SIGNERS];
    uint8_t pubnonces[N_SIGNERS][P521_MUSIG_PUBNONCE_SIZE];
    const uint8_t *pn_ptrs[N_SIGNERS];

    /* Two nonce points precede key derivation (pubkey validation uses no heap point). */
    for (size_t i = 1; i <= 3; ++i) {
        p521_test_fail_nth_point_alloc(i);
        CHECK(p521_musig_nonce_gen(ctx, &secnonces[0], pubnonces[0], NULL, sks[0], pks[0],
                                   agg_xpk, msg, sizeof(msg) - 1, NULL, 0) == P521_ERR_ALLOC);
        CHECK(all_zero(&secnonces[0], sizeof(secnonces[0])));
    }

    for (size_t i = 0; i < N_SIGNERS; ++i) {
        CHECK(p521_musig_nonce_gen(ctx, &secnonces[i], pubnonces[i],
                                   NULL, sks[i], pks[i], agg_xpk,
                                   msg, sizeof(msg) - 1, NULL, 0) == P521_OK);
        pn_ptrs[i] = pubnonces[i];
    }

    uint8_t aggnonce[P521_MUSIG_AGGNONCE_SIZE];
    CHECK(p521_musig_nonce_agg(ctx, aggnonce, pn_ptrs, N_SIGNERS) == P521_OK);

    p521_musig_session_t session;
    p521_test_fail_nth_point_alloc(4); /* bR2 scratch point */
    CHECK(p521_musig_nonce_process(ctx, &session, aggnonce, msg, sizeof(msg) - 1, &keyagg) == P521_ERR_ALLOC);
    CHECK(p521_musig_nonce_process(ctx, &session, aggnonce, msg, sizeof(msg) - 1, &keyagg) == P521_OK);

    uint8_t psigs[N_SIGNERS][P521_MUSIG_PARTIAL_SIZE];
    const uint8_t *psig_ptrs[N_SIGNERS];
    for (size_t i = 0; i < N_SIGNERS; ++i) {
        /* Sign-only allocates the signer's public key, then stops. */
        p521_test_fail_nth_point_alloc(2);
        CHECK(p521_musig_partial_sign(ctx, psigs[i], &secnonces[i], sks[i], &keyagg, &session) == P521_OK);
        p521_test_fail_nth_point_alloc(0);
        /* Reusing the same secnonce MUST fail with P521_ERR_NONCE_REUSED */
        uint8_t dummy[P521_MUSIG_PARTIAL_SIZE];
        CHECK(p521_musig_partial_sign(ctx, dummy, &secnonces[i], sks[i], &keyagg, &session) == P521_ERR_NONCE_REUSED);

        CHECK(p521_musig_partial_sig_verify(ctx, psigs[i], pubnonces[i], pks[i], &keyagg, &session) == P521_OK);
        psig_ptrs[i] = psigs[i];
    }

    p521_test_fail_nth_point_alloc(4); /* verification scratch point */
    CHECK(p521_musig_partial_sig_verify(ctx, psigs[0], pubnonces[0], pks[0], &keyagg, &session) == P521_ERR_ALLOC);
    uint8_t bad_final_sig[P521_SIG_SIZE];
    p521_test_fail_nth_point_alloc(2);
    CHECK(p521_musig_partial_sig_agg(ctx, bad_final_sig, &session, psig_ptrs, N_SIGNERS) == P521_ERR_ALLOC);

    /* Corrupted partial sig must fail verification AND must fail partial_sig_agg */
    psigs[1][0] ^= 0x01;
    CHECK(p521_musig_partial_sig_verify(ctx, psigs[1], pubnonces[1], pks[1], &keyagg, &session) == P521_ERR_VERIFY_FAILED);
    CHECK(p521_musig_partial_sig_agg(ctx, bad_final_sig, &session, psig_ptrs, N_SIGNERS) == P521_ERR_VERIFY_FAILED);
    psigs[1][0] ^= 0x01;

    uint8_t final_sig[P521_SIG_SIZE];
    CHECK(p521_musig_partial_sig_agg(ctx, final_sig, &session, psig_ptrs, N_SIGNERS) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, final_sig, msg, sizeof(msg) - 1, agg_xpk) == P521_OK);

    /* Mismatched seckey vs pubkey in nonce_gen must fail */
    p521_musig_secnonce_t bad_sn;
    uint8_t tmp_pn[P521_MUSIG_PUBNONCE_SIZE];
    CHECK(p521_musig_nonce_gen(ctx, &bad_sn, tmp_pn, NULL, sks[0], pks[1],
                               agg_xpk, msg, sizeof(msg) - 1, NULL, 0) == P521_ERR_INVALID_KEY);

    /* Repeated static session_rand in musig_nonce_gen must produce distinct nonces */
    uint8_t static_rand[P521_AUX_RAND_SIZE] = {0x99};
    p521_musig_secnonce_t sn1, sn2;
    uint8_t pn1[P521_MUSIG_PUBNONCE_SIZE], pn2[P521_MUSIG_PUBNONCE_SIZE];
    CHECK(p521_musig_nonce_gen(ctx, &sn1, pn1, static_rand, sks[0], pks[0],
                               NULL, NULL, 0, NULL, 0) == P521_OK);
    CHECK(p521_musig_nonce_gen(ctx, &sn2, pn2, static_rand, sks[0], pks[0],
                               NULL, NULL, 0, NULL, 0) == P521_OK);
    CHECK(memcmp(pn1, pn2, P521_MUSIG_PUBNONCE_SIZE) != 0);
    /* A different cached public nonce must fail the optional partial self-check. */
    memcpy(sn2.pubnonce, pn1, sizeof(pn1));
    uint8_t dummy_psig[P521_MUSIG_PARTIAL_SIZE];
    memset(dummy_psig, 0xA5, sizeof(dummy_psig));
    CHECK(p521_musig_partial_sign_and_verify(ctx, dummy_psig, &sn2, sks[0], &keyagg,
                                            &session) == P521_ERR_VERIFY_FAILED);
    CHECK(all_zero(&sn2, sizeof(sn2)));
    CHECK(all_zero(dummy_psig, sizeof(dummy_psig)));

    /* Desynchronized keyagg (tweaked after nonce_process) must be rejected & wipe secnonce */
    p521_musig_keyagg_t desync_ka = keyagg;
    CHECK(p521_musig_keyagg_tweak(ctx, &desync_ka, NULL, NULL, tw1, 0) == P521_OK);
    CHECK(p521_musig_partial_sig_verify(ctx, psigs[0], pubnonces[0], pks[0], &desync_ka, &session) == P521_ERR_INVALID_ARG);
    CHECK(p521_musig_partial_sign(ctx, dummy_psig, &sn1, sks[0], &desync_ka, &session) == P521_ERR_INVALID_ARG);
    CHECK(all_zero(&sn1, sizeof(sn1)));

    /* Opposite public points cancel in both components, so R falls back to G. */
    uint8_t opposite[P521_MUSIG_PUBNONCE_SIZE], zero_aggnonce[P521_MUSIG_AGGNONCE_SIZE];
    memcpy(opposite, pn1, sizeof(opposite));
    opposite[0] ^= 1U;
    opposite[P521_PUBKEY_SIZE] ^= 1U;
    const uint8_t *cancel[2] = { pn1, opposite };
    CHECK(p521_musig_nonce_agg(ctx, zero_aggnonce, cancel, 2) == P521_OK);
    CHECK(all_zero(zero_aggnonce, sizeof(zero_aggnonce)));
    p521_musig_session_t inf_sess;
    CHECK(p521_musig_nonce_process(ctx, &inf_sess, zero_aggnonce, msg, sizeof(msg) - 1, &keyagg) == P521_OK);
    uint8_t one[P521_SCALAR_SIZE] = {0}, gx[P521_XONLY_PUBKEY_SIZE];
    one[P521_SCALAR_SIZE - 1] = 1;
    CHECK(p521_xonly_pubkey_create(ctx, gx, NULL, one) == P521_OK);
    CHECK(memcmp(inf_sess.R_x, gx, sizeof(gx)) == 0);
    CHECK(inf_sess.r_negated == 0);
    CHECK(p521_musig_partial_sig_agg(ctx, bad_final_sig, &inf_sess, psig_ptrs, N_SIGNERS) == P521_ERR_VERIFY_FAILED);
}

/* ============================================================================
 * 5. FROST (Trusted Dealer + Pedersen DKG + 2-Round Signing)
 * ============================================================================ */

static void test_frost_sign_subset(p521_ctx_t *ctx,
                                   const p521_frost_key_share_t *all_shares,
                                   const p521_frost_pub_share_t *all_pubs,
                                   const size_t *subset_idx,
                                   size_t k,
                                   const char *msg_str) {
    const uint8_t *msg = (const uint8_t *)msg_str;
    size_t msg_len = strlen(msg_str);

    p521_frost_secnonce_t *secnonces = calloc(k, sizeof(*secnonces));
    p521_frost_commitment_t *comms = calloc(k, sizeof(*comms));
    p521_frost_sig_share_t *sig_shares = calloc(k, sizeof(*sig_shares));
    p521_frost_pub_share_t *sub_pubs = calloc(k, sizeof(*sub_pubs));
    p521_frost_signer_t *signers = calloc(k, sizeof(*signers));
    CHECK(secnonces && comms && sig_shares && sub_pubs && signers);
    for (size_t i = 0; i < k; ++i) {
        signers[i].id = all_shares[subset_idx[i]].id;
        signers[i].profile = P521_FROST_PROFILE_ID;
    }
    const p521_frost_roster_t roster = { P521_FROST_PROFILE_ID, signers, k };
    CHECK(p521_frost_check_roster(&roster) == P521_OK);

    /* Round 1 (intentionally put in reverse order to test sorting) */
    for (size_t i = 0; i < k; ++i) {
        size_t idx = subset_idx[k - 1 - i];
        CHECK(p521_frost_nonce_gen(ctx, &secnonces[i], &comms[i], &all_shares[idx], &roster, NULL) == P521_OK);
        sub_pubs[i] = all_pubs[idx];
    }

    /* Round 2 */
    for (size_t i = 0; i < k; ++i) {
        size_t idx = subset_idx[k - 1 - i];
        CHECK(p521_frost_sign_share(ctx, &sig_shares[i], &secnonces[i],
                                    &all_shares[idx], comms, k, msg, msg_len) == P521_OK);
        /* Nonce reuse protection */
        p521_frost_sig_share_t dummy;
        CHECK(p521_frost_sign_share(ctx, &dummy, &secnonces[i],
                                    &all_shares[idx], comms, k, msg, msg_len) == P521_ERR_NONCE_REUSED);
    }

    /* Cheater detection */
    sig_shares[0].share[10] ^= 0x01;
    CHECK(p521_frost_verify_share(ctx, &sig_shares[0], &sub_pubs[0],
                                  all_shares[0].group_pubkey, comms, k,
                                  msg, msg_len) == P521_ERR_VERIFY_FAILED);
    sig_shares[0].share[10] ^= 0x01;

    /* Aggregate with public shares in an independent order, then without them. */
    p521_frost_pub_share_t tmp = sub_pubs[0];
    sub_pubs[0] = sub_pubs[k - 1];
    sub_pubs[k - 1] = tmp;
    uint8_t sig[P521_SIG_SIZE], sig_without_pubs[P521_SIG_SIZE];
    CHECK(p521_frost_aggregate(ctx, sig_without_pubs, all_shares[0].group_pubkey,
                               comms, k, sig_shares, k, NULL, msg, msg_len) == P521_OK);
    CHECK(p521_frost_aggregate(ctx, sig, all_shares[0].group_pubkey,
                               comms, k, sig_shares, k, sub_pubs,
                               msg, msg_len) == P521_OK);
    CHECK(memcmp(sig, sig_without_pubs, P521_SIG_SIZE) == 0);
    CHECK(p521_schnorr_verify(ctx, sig, msg, msg_len, all_shares[0].group_pubkey + 1) == P521_OK);

    free(secnonces);
    free(comms);
    free(sig_shares);
    free(sub_pubs);
    free(signers);
}

static void test_frost_profiles(p521_ctx_t *ctx) {
    p521_frost_key_share_t keys[3];
    CHECK(p521_frost_keygen_dealer(ctx, 2, 3, NULL, keys, NULL) == P521_OK);
    p521_frost_signer_t signers[] = { {1, 0}, {2, 0} };
    p521_frost_roster_t roster = {0, signers, 2};
    p521_frost_secnonce_t sn[2];
    p521_frost_commitment_t cm[2];
    p521_frost_sig_share_t z[2];
    p521_frost_pub_share_t ps[2];
    for (size_t i = 0; i < 2; ++i) {
        ps[i].id = keys[i].id;
        memcpy(ps[i].public_share, keys[i].public_share, P521_PUBKEY_SIZE);
    }

    /* All combinations of absent, old, current and unknown announcements. */
    const uint32_t profiles[] = {0, 1, 2, UINT32_MAX};
    for (unsigned i = 0; i < 64; ++i) {
        roster.coordinator_profile = profiles[i >> 4];
        signers[0].profile = profiles[(i >> 2) & 3U];
        signers[1].profile = profiles[i & 3U];
        if (roster.coordinator_profile == 2 && signers[0].profile == 2 && signers[1].profile == 2) {
            CHECK(p521_frost_check_roster(&roster) == P521_OK);
            continue;
        }
        CHECK(p521_frost_check_roster(&roster) == P521_ERR_PROFILE_MISMATCH);
        memset(&sn[0], 0xA5, sizeof(sn[0]));
        memset(&cm[0], 0xA5, sizeof(cm[0]));
        CHECK(p521_frost_nonce_gen(ctx, sn, cm, keys, &roster, NULL) == P521_ERR_PROFILE_MISMATCH);
        CHECK(all_zero(sn, sizeof(sn[0])) && all_zero(cm, sizeof(cm[0])));
    }
    roster.coordinator_profile = signers[0].profile = signers[1].profile = P521_FROST_PROFILE_ID;
    CHECK(p521_frost_nonce_gen(ctx, sn, cm, keys, NULL, NULL) == P521_ERR_INVALID_ARG);
    roster.n_signers = 0;
    CHECK(p521_frost_check_roster(&roster) == P521_ERR_INVALID_ARG);
    roster.n_signers = P521_FROST_MAX_PARTICIPANTS + 1U;
    CHECK(p521_frost_check_roster(&roster) == P521_ERR_INVALID_ARG);
    roster.n_signers = 1;
    CHECK(p521_frost_nonce_gen(ctx, sn, cm, keys, &roster, NULL) == P521_ERR_THRESHOLD);
    roster.n_signers = 2;
    CHECK(p521_frost_nonce_gen(ctx, sn, cm, &keys[2], &roster, NULL) == P521_ERR_ROSTER_MISMATCH);
    signers[0].id = 0;
    CHECK(p521_frost_check_roster(&roster) == P521_ERR_INVALID_ARG);
    signers[0].id = 2;
    CHECK(p521_frost_check_roster(&roster) == P521_ERR_DUPLICATE_ID);
    signers[0].id = 3;
    CHECK(p521_frost_check_roster(&roster) == P521_ERR_INVALID_ARG);
    signers[0].id = 1;

    /* The three rejected rounds each consume a fresh nonce. */
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        for (size_t i = 0; i < 2; ++i) {
            CHECK(p521_frost_nonce_gen(ctx, &sn[i], &cm[i], &keys[i], &roster, NULL) == P521_OK);
        }
        if (attempt == 3) break; /* Keep the last pair for the successful round. */
        if (attempt == 0) {
            cm[1].profile = 1;
            CHECK(p521_frost_sign_share(ctx, z, sn, keys, cm, 2, NULL, 0) == P521_ERR_PROFILE_MISMATCH);
        } else if (attempt == 1) {
            cm[1].id = 3;
            CHECK(p521_frost_sign_share_and_verify(ctx, z, sn, keys, cm, 2, NULL, 0) == P521_ERR_ROSTER_MISMATCH);
        } else {
            keys[0].group_pubkey[0] ^= 1U;
            CHECK(p521_frost_sign_share(ctx, z, sn, keys, cm, 2, NULL, 0) == P521_ERR_ROSTER_MISMATCH);
            keys[0].group_pubkey[0] ^= 1U;
        }
        CHECK(all_zero(sn, sizeof(sn[0])) && all_zero(z, sizeof(z[0])));
        p521_memzero(&sn[1], sizeof(sn[1]));
    }
    CHECK(cm[0].profile == 2 && cm[1].profile == 2);
    CHECK(p521_frost_sign_share(ctx, z, sn, keys, cm, 2, NULL, 0) == P521_OK);
    CHECK(p521_frost_sign_share_and_verify(ctx, &z[1], &sn[1], &keys[1], cm, 2, NULL, 0) == P521_OK);
    CHECK(z[0].profile == 2 && z[1].profile == 2);
    const uint8_t *group = keys[0].group_pubkey;
    uint8_t sig[P521_SIG_SIZE];
    CHECK(p521_frost_aggregate(ctx, sig, group, cm, 2, z, 2, ps, NULL, 0) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, sig, NULL, 0, group + 1) == P521_OK);
    z[1].profile = 0;
    CHECK(p521_frost_verify_share(ctx, &z[1], &ps[1], group, cm, 2, NULL, 0) == P521_ERR_PROFILE_MISMATCH);
    CHECK(p521_frost_aggregate(ctx, sig, group, cm, 2, z, 2, NULL, NULL, 0) == P521_ERR_PROFILE_MISMATCH);
    CHECK(all_zero(sig, sizeof(sig)));
    z[1].profile = P521_FROST_PROFILE_ID;
    cm[0].profile = UINT32_MAX;
    CHECK(p521_frost_verify_share(ctx, z, ps, group, cm, 2, NULL, 0) == P521_ERR_PROFILE_MISMATCH);
    CHECK(p521_frost_aggregate(ctx, sig, group, cm, 2, z, 2, ps, NULL, 0) == P521_ERR_PROFILE_MISMATCH);
    p521_memzero(keys, sizeof(keys));
}

static void test_frost(p521_ctx_t *ctx) {
    printf("[5/%d] Testing FROST (Python KATs, Dealer 3-of-5, Pedersen DKG 2-of-3)...\n", TOTAL_SUITES);
    test_frost_profiles(ctx);

    /* 5.0 Python KAT vectors covering BOTH (odd Y, even R) and (even Y, odd R) */
    {
        uint8_t a0[P521_SCALAR_SIZE];
        hex_to_bytes(a0, sizeof(a0),
            "00000000000000000000000000000000000000000000000000000000000000000000"
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
        p521_frost_key_share_t ks[2];
        p521_frost_pub_share_t ps[2];
        memset(ks, 0, sizeof(ks));
        memset(ps, 0, sizeof(ps));
        CHECK(p521_pubkey_create(ctx, ks[0].group_pubkey, a0) == P521_OK);
        CHECK(ks[0].group_pubkey[0] == 0x03); /* odd Y */
        memcpy(ks[1].group_pubkey, ks[0].group_pubkey, P521_PUBKEY_SIZE);

        ks[0].id = 1; ks[0].threshold = 2; ks[0].max_signers = 3;
        ks[1].id = 3; ks[1].threshold = 2; ks[1].max_signers = 3;
        hex_to_bytes(ks[0].secret_share, P521_SCALAR_SIZE,
            "00000000000000000000000000000000000000000000000000000000000000000001"
            "320fedcba9876544320fedcba9876544320fedcba9876544320fedcba9876543");
        hex_to_bytes(ks[1].secret_share, P521_SCALAR_SIZE,
            "00000000000000000000000000000000000000000000000000000000000000000001"
            "987654320fedcbaa987654320fedcbaa987654320fedcbaa987654320fedcba9");
        for (size_t i = 0; i < 2; ++i) {
            CHECK(p521_pubkey_create(ctx, ks[i].public_share, ks[i].secret_share) == P521_OK);
            ps[i].id = ks[i].id;
            memcpy(ps[i].public_share, ks[i].public_share, P521_PUBKEY_SIZE);
        }

        uint8_t fn1_seed[64], fn3_seed[64];
        for (size_t i = 0; i < 64; ++i) {
            fn1_seed[i] = (uint8_t)(0xA0U + i);
            fn3_seed[i] = (uint8_t)(0xC0U + i);
        }
        p521_frost_secnonce_t sn[2];
        p521_frost_commitment_t cm[2];
        const p521_frost_signer_t signers[2] = {
            {ks[0].id, P521_FROST_PROFILE_ID}, {ks[1].id, P521_FROST_PROFILE_ID}
        };
        const p521_frost_roster_t roster = { P521_FROST_PROFILE_ID, signers, 2 };
        p521_test_fail_nth_point_alloc(1);
        CHECK(p521_frost_nonce_gen(ctx, &sn[0], &cm[0], &ks[0], &roster, NULL) == P521_ERR_ALLOC);
        CHECK(all_zero(&sn[0], sizeof(sn[0])));
        CHECK(p521_frost_nonce_gen_internal_det(ctx, &sn[0], &cm[0], &ks[0], &roster, fn1_seed) == P521_OK);
        CHECK(p521_frost_nonce_gen_internal_det(ctx, &sn[1], &cm[1], &ks[1], &roster, fn3_seed) == P521_OK);

        uint8_t expected_roster[P521_HASH_SIZE];
        hex_to_bytes(expected_roster, sizeof(expected_roster),
            "f0245744d693096bf70bab459fcca0fc8598130904010a786fbd8d598d431308"
            "e061146fff023b331a690e6919b96fb17b015ef6a04facbfa10bcad88ca4d037");
        CHECK(memcmp(sn[0].roster_hash, expected_roster, sizeof(expected_roster)) == 0);
        CHECK(memcmp(sn[1].roster_hash, expected_roster, sizeof(expected_roster)) == 0);
        const uint8_t fmsg[] = "FROST 2-of-3 odd-Y KAT vector";
        const size_t fmsg_len = sizeof(fmsg) - 1;
        p521_frost_sig_share_t zs[2];
        CHECK(p521_frost_sign_share_and_verify(ctx, &zs[0], &sn[0], &ks[0], cm, 2, fmsg, fmsg_len) == P521_OK);
        CHECK(p521_frost_sign_share(ctx, &zs[1], &sn[1], &ks[1], cm, 2, fmsg, fmsg_len) == P521_OK);
        CHECK(all_zero(&sn[0], sizeof(sn[0])));
        CHECK(all_zero(&sn[1], sizeof(sn[1])));

        uint8_t exp_z1[P521_SCALAR_SIZE], exp_z3[P521_SCALAR_SIZE], exp_fsig[P521_SIG_SIZE];
        hex_to_bytes(exp_z1, sizeof(exp_z1),
            "00482b829df85bb733490309f8afd0eef07a864c1afc4649c13a82e8101834fedb68"
            "7e3639167841c7a42bee645b0542a1301a9ee118eff385bdf97fcee496a4b0fc");
        hex_to_bytes(exp_z3, sizeof(exp_z3),
            "00015077c4a89a1e3a80e100c88c75ca5cc1934382f64c24ab8e6c8e9280095feecc"
            "e5279fd3dbc8354a51151d06cd018cae7f6a0f98916e9caacd7d4358bb880b66");
        hex_to_bytes(exp_fsig, sizeof(exp_fsig),
            "015e78a02bdccb43f4d84893ee81ef47f0ba0f3bf35c26cc27ee02a95bbf63af1439"
            "17a5d014c5738003b3df6a4a9c2e001d4c63adff580d80ef38316fb198d3de0c0049"
            "7bfa62a0f5d56dc9e40ac13c46b94d3c198f9df2926e6cc8ef76a2983e5eca35635d"
            "d8ea5409fcee7d038161d2442dde9a08f0b181622268c6fd123d522cbc62");

        CHECK(memcmp(zs[0].share, exp_z1, P521_SCALAR_SIZE) == 0);
        CHECK(memcmp(zs[1].share, exp_z3, P521_SCALAR_SIZE) == 0);
        p521_test_fail_nth_point_alloc(1);
        CHECK(p521_frost_verify_share(ctx, &zs[0], &ps[0], ks[0].group_pubkey, cm, 2, fmsg, fmsg_len) == P521_ERR_ALLOC);
        CHECK(p521_frost_verify_share(ctx, &zs[0], &ps[0], ks[0].group_pubkey, cm, 2, fmsg, fmsg_len) == P521_OK);
        CHECK(p521_frost_verify_share(ctx, &zs[1], &ps[1], ks[0].group_pubkey, cm, 2, fmsg, fmsg_len) == P521_OK);

        uint8_t fsig[P521_SIG_SIZE];
        CHECK(p521_frost_aggregate(ctx, fsig, ks[0].group_pubkey, cm, 2, zs, 2, ps, fmsg, fmsg_len) == P521_OK);
        CHECK(memcmp(fsig, exp_fsig, P521_SIG_SIZE) == 0);
        CHECK(p521_schnorr_verify(ctx, fsig, fmsg, fmsg_len, ks[0].group_pubkey + 1) == P521_OK);

        /* Unchecked mode (pub_shares == NULL) must produce the identical signature */
        uint8_t fsig_un[P521_SIG_SIZE];
        CHECK(p521_frost_aggregate(ctx, fsig_un, ks[0].group_pubkey, cm, 2, zs, 2, NULL, fmsg, fmsg_len) == P521_OK);
        CHECK(memcmp(fsig_un, exp_fsig, P521_SIG_SIZE) == 0);

        /* Folded aggregate-equation check must reject valid shares paired with inconsistent pub_shares */
        p521_frost_pub_share_t fake_ps[2] = { ps[0], ps[1] };
        uint8_t fake_sk[P521_SCALAR_SIZE];
        CHECK(p521_seckey_generate(ctx, fake_sk) == P521_OK);
        CHECK(p521_pubkey_create(ctx, fake_ps[0].public_share, fake_sk) == P521_OK);
        CHECK(p521_frost_aggregate(ctx, fsig_un, ks[0].group_pubkey, cm, 2, zs, 2, fake_ps, fmsg, fmsg_len) == P521_ERR_VERIFY_FAILED);
        CHECK(all_zero(fsig_un, sizeof(fsig_un)));

        /* Even if individual share equations are forged to match fake_ps (valid per-share check,
         * wrong Lagrange sum != group_pubkey), the folded w_agg check MUST still reject! */
        {
            p521_frost_key_share_t rogue_ks[2] = { ks[0], ks[1] };
            p521_frost_pub_share_t rogue_ps[2] = { ps[0], ps[1] };
            p521_scalar_t d1, d2, one_s;
            CHECK(p521_scalar_from_bytes(ctx, &d1, rogue_ks[0].secret_share) == P521_OK);
            CHECK(p521_scalar_from_bytes(ctx, &d2, rogue_ks[1].secret_share) == P521_OK);
            CHECK(p521_scalar_from_u64(&one_s, 1) == P521_OK);
            CHECK(p521_scalar_add(ctx, &d1, &d1, &one_s) == P521_OK);
            CHECK(p521_scalar_to_bytes(ctx, rogue_ks[0].secret_share, &d1) == P521_OK);
            CHECK(p521_pubkey_create(ctx, rogue_ks[0].public_share, rogue_ks[0].secret_share) == P521_OK);
            memcpy(rogue_ps[0].public_share, rogue_ks[0].public_share, P521_PUBKEY_SIZE);

            p521_frost_secnonce_t rsn[2];
            p521_frost_commitment_t rcm[2];
            CHECK(p521_frost_nonce_gen_internal_det(ctx, &rsn[0], &rcm[0], &rogue_ks[0], &roster, fn1_seed) == P521_OK);
            CHECK(p521_frost_nonce_gen_internal_det(ctx, &rsn[1], &rcm[1], &rogue_ks[1], &roster, fn3_seed) == P521_OK);
            p521_frost_sig_share_t rzs[2];
            CHECK(p521_frost_sign_share(ctx, &rzs[0], &rsn[0], &rogue_ks[0], rcm, 2, fmsg, fmsg_len) == P521_OK);
            CHECK(p521_frost_sign_share(ctx, &rzs[1], &rsn[1], &rogue_ks[1], rcm, 2, fmsg, fmsg_len) == P521_OK);
            /* Both individual shares verify against rogue_ps, yet Lagrange(rogue_ps) != group_pubkey */
            CHECK(p521_frost_verify_share(ctx, &rzs[0], &rogue_ps[0], ks[0].group_pubkey, rcm, 2, fmsg, fmsg_len) == P521_OK);
            CHECK(p521_frost_verify_share(ctx, &rzs[1], &rogue_ps[1], ks[0].group_pubkey, rcm, 2, fmsg, fmsg_len) == P521_OK);
            CHECK(p521_frost_aggregate(ctx, fsig_un, ks[0].group_pubkey, rcm, 2, rzs, 2, rogue_ps, fmsg, fmsg_len) == P521_ERR_VERIFY_FAILED);
            CHECK(all_zero(fsig_un, sizeof(fsig_un)));
        }
    }
    {
        uint8_t b0[P521_SCALAR_SIZE];
        hex_to_bytes(b0, sizeof(b0),
            "00000000000000000000000000000000000000000000000000000000000000000000"
            "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0");
        p521_frost_key_share_t ks[2];
        p521_frost_pub_share_t ps[2];
        memset(ks, 0, sizeof(ks));
        memset(ps, 0, sizeof(ps));
        CHECK(p521_pubkey_create(ctx, ks[0].group_pubkey, b0) == P521_OK);
        CHECK(ks[0].group_pubkey[0] == 0x02); /* even Y */
        memcpy(ks[1].group_pubkey, ks[0].group_pubkey, P521_PUBKEY_SIZE);

        ks[0].id = 1; ks[0].threshold = 2; ks[0].max_signers = 3;
        ks[1].id = 2; ks[1].threshold = 2; ks[1].max_signers = 3;
        hex_to_bytes(ks[0].secret_share, P521_SCALAR_SIZE,
            "00000000000000000000000000000000000000000000000000000000000000000000"
            "456789abcdf01223456789abcdf01223456789abcdf01223456789abcdf01223");
        hex_to_bytes(ks[1].secret_share, P521_SCALAR_SIZE,
            "00000000000000000000000000000000000000000000000000000000000000000000"
            "789abcdf01234556789abcdf01234556789abcdf01234556789abcdf01234556");
        for (size_t i = 0; i < 2; ++i) {
            CHECK(p521_pubkey_create(ctx, ks[i].public_share, ks[i].secret_share) == P521_OK);
            ps[i].id = ks[i].id;
            memcpy(ps[i].public_share, ks[i].public_share, P521_PUBKEY_SIZE);
        }

        uint8_t s_three[64], s_four[64];
        memset(s_three, 3, sizeof(s_three));
        memset(s_four, 4, sizeof(s_four));
        p521_frost_secnonce_t sn[2];
        p521_frost_commitment_t cm[2];
        const p521_frost_signer_t signers[2] = {
            {ks[0].id, P521_FROST_PROFILE_ID}, {ks[1].id, P521_FROST_PROFILE_ID}
        };
        const p521_frost_roster_t roster = { P521_FROST_PROFILE_ID, signers, 2 };
        CHECK(p521_frost_nonce_gen_internal_det(ctx, &sn[0], &cm[0], &ks[0], &roster, s_three) == P521_OK);
        CHECK(p521_frost_nonce_gen_internal_det(ctx, &sn[1], &cm[1], &ks[1], &roster, s_four) == P521_OK);

        const uint8_t fmsg[] = "FROST even-Y odd-R KAT";
        const size_t fmsg_len = sizeof(fmsg) - 1;
        p521_frost_sig_share_t zs[2];
        CHECK(p521_frost_sign_share(ctx, &zs[0], &sn[0], &ks[0], cm, 2, fmsg, fmsg_len) == P521_OK);
        CHECK(p521_frost_sign_share(ctx, &zs[1], &sn[1], &ks[1], cm, 2, fmsg, fmsg_len) == P521_OK);

        uint8_t exp_z1[P521_SCALAR_SIZE], exp_z2[P521_SCALAR_SIZE], exp_fsig[P521_SIG_SIZE];
        hex_to_bytes(exp_z1, sizeof(exp_z1),
            "00284f56c879bebf3d73f3a77621a3ceec034990fb8fbf6b764cb5c867ef3b74d971"
            "6f7c161372e1e408c3e33748244c08a5aadf5350e22060035dcf0c9c956b903e");
        hex_to_bytes(exp_z2, sizeof(exp_z2),
            "019a54af116a52340cd2afd85a31e437f51e40d20a914d7499f3c0f42db386d1fc4e"
            "5dba0c8e66ea05cb8b33d5b9551320f05e410552a22babae7910641245ecc4f0");
        hex_to_bytes(exp_fsig, sizeof(exp_fsig),
            "00c2f197732aac8bb8f31616249c6b6408648b8c0ff4d45f0eae572dc797a9ae3578"
            "d6f05da44bae5bf2ab3ae07cbab8dca1edbbb68eba1fbaa846c8734433bd8aaa01c2"
            "a405d9e410f34a46a37fd0538806e1218a6306210ce0104076bc95a2c246d5bfcd36"
            "22a1d9cbe9d44f170d01795f2996092058a3844c0bb1d6df70aedb58552e");

        CHECK(memcmp(zs[0].share, exp_z1, P521_SCALAR_SIZE) == 0);
        CHECK(memcmp(zs[1].share, exp_z2, P521_SCALAR_SIZE) == 0);
        CHECK(p521_frost_verify_share(ctx, &zs[0], &ps[0], ks[0].group_pubkey, cm, 2, fmsg, fmsg_len) == P521_OK);
        CHECK(p521_frost_verify_share(ctx, &zs[1], &ps[1], ks[0].group_pubkey, cm, 2, fmsg, fmsg_len) == P521_OK);

        uint8_t fsig[P521_SIG_SIZE];
        CHECK(p521_frost_aggregate(ctx, fsig, ks[0].group_pubkey, cm, 2, zs, 2, ps, fmsg, fmsg_len) == P521_OK);
        CHECK(memcmp(fsig, exp_fsig, P521_SIG_SIZE) == 0);
        CHECK(p521_schnorr_verify(ctx, fsig, fmsg, fmsg_len, ks[0].group_pubkey + 1) == P521_OK);

        /* Unchecked mode (pub_shares == NULL) must produce the identical signature */
        uint8_t fsig_un[P521_SIG_SIZE];
        CHECK(p521_frost_aggregate(ctx, fsig_un, ks[0].group_pubkey, cm, 2, zs, 2, NULL, fmsg, fmsg_len) == P521_OK);
        CHECK(memcmp(fsig_un, exp_fsig, P521_SIG_SIZE) == 0);

        /* Folded aggregate-equation check must reject valid shares paired with inconsistent pub_shares */
        p521_frost_pub_share_t fake_ps[2] = { ps[0], ps[1] };
        uint8_t fake_sk[P521_SCALAR_SIZE];
        CHECK(p521_seckey_generate(ctx, fake_sk) == P521_OK);
        CHECK(p521_pubkey_create(ctx, fake_ps[0].public_share, fake_sk) == P521_OK);
        CHECK(p521_frost_aggregate(ctx, fsig_un, ks[0].group_pubkey, cm, 2, zs, 2, fake_ps, fmsg, fmsg_len) == P521_ERR_VERIFY_FAILED);
        CHECK(all_zero(fsig_un, sizeof(fsig_un)));

        /* Even if individual share equations are forged to match fake_ps (valid per-share check,
         * wrong Lagrange sum != group_pubkey), the folded w_agg check MUST still reject! */
        {
            p521_frost_key_share_t rogue_ks[2] = { ks[0], ks[1] };
            p521_frost_pub_share_t rogue_ps[2] = { ps[0], ps[1] };
            p521_scalar_t d1, d2, one_s;
            CHECK(p521_scalar_from_bytes(ctx, &d1, rogue_ks[0].secret_share) == P521_OK);
            CHECK(p521_scalar_from_bytes(ctx, &d2, rogue_ks[1].secret_share) == P521_OK);
            CHECK(p521_scalar_from_u64(&one_s, 1) == P521_OK);
            CHECK(p521_scalar_add(ctx, &d1, &d1, &one_s) == P521_OK);
            CHECK(p521_scalar_to_bytes(ctx, rogue_ks[0].secret_share, &d1) == P521_OK);
            CHECK(p521_pubkey_create(ctx, rogue_ks[0].public_share, rogue_ks[0].secret_share) == P521_OK);
            memcpy(rogue_ps[0].public_share, rogue_ks[0].public_share, P521_PUBKEY_SIZE);

            p521_frost_secnonce_t rsn[2];
            p521_frost_commitment_t rcm[2];
            CHECK(p521_frost_nonce_gen_internal_det(ctx, &rsn[0], &rcm[0], &rogue_ks[0], &roster, s_three) == P521_OK);
            CHECK(p521_frost_nonce_gen_internal_det(ctx, &rsn[1], &rcm[1], &rogue_ks[1], &roster, s_four) == P521_OK);
            p521_frost_sig_share_t rzs[2];
            CHECK(p521_frost_sign_share(ctx, &rzs[0], &rsn[0], &rogue_ks[0], rcm, 2, fmsg, fmsg_len) == P521_OK);
            CHECK(p521_frost_sign_share(ctx, &rzs[1], &rsn[1], &rogue_ks[1], rcm, 2, fmsg, fmsg_len) == P521_OK);
            /* Both individual shares verify against rogue_ps, yet Lagrange(rogue_ps) != group_pubkey */
            CHECK(p521_frost_verify_share(ctx, &rzs[0], &rogue_ps[0], ks[0].group_pubkey, rcm, 2, fmsg, fmsg_len) == P521_OK);
            CHECK(p521_frost_verify_share(ctx, &rzs[1], &rogue_ps[1], ks[0].group_pubkey, rcm, 2, fmsg, fmsg_len) == P521_OK);
            CHECK(p521_frost_aggregate(ctx, fsig_un, ks[0].group_pubkey, rcm, 2, rzs, 2, rogue_ps, fmsg, fmsg_len) == P521_ERR_VERIFY_FAILED);
            CHECK(all_zero(fsig_un, sizeof(fsig_un)));
        }
    }

    /* 5a. Trusted dealer 3-of-5 */
    enum { T = 3, N = 5 };
    p521_frost_key_share_t shares[N];
    p521_frost_pub_share_t pubs[N];
    uint8_t vss[T][P521_PUBKEY_SIZE];

    CHECK(p521_frost_keygen_dealer(ctx, T, N, NULL, shares, vss) == P521_OK);
    for (size_t i = 0; i < N; ++i) {
        pubs[i].id = shares[i].id;
        memcpy(pubs[i].public_share, shares[i].public_share, P521_PUBKEY_SIZE);
    }

    const size_t s1[3] = { 0, 2, 4 };
    const size_t s2[3] = { 1, 2, 3 };
    const size_t s3[4] = { 0, 1, 3, 4 };
    test_frost_sign_subset(ctx, shares, pubs, s1, 3, "FROST dealer subset {1,3,5}");
    test_frost_sign_subset(ctx, shares, pubs, s2, 3, "FROST dealer subset {2,3,4}");
    test_frost_sign_subset(ctx, shares, pubs, s3, 4, "FROST dealer 4-of-5 subset");

    /* 5b. Pedersen DKG 2-of-3 */
    enum { DKG_T = 2, DKG_N = 3 };
    p521_frost_dkg_secret_t dkg_sec[DKG_N];
    p521_frost_dkg_r1_pkg_t r1[DKG_N];
    p521_frost_dkg_r2_pkg_t r2_sent[DKG_N][DKG_N];
    p521_frost_dkg_r2_pkg_t r2_recv[DKG_N][DKG_N];
    p521_frost_key_share_t  dkg_shares[DKG_N];
    p521_frost_pub_share_t  dkg_pubs[DKG_N];

    const uint32_t ids[DKG_N] = {1, UINT32_MAX, 0x80000001U};
    for (uint32_t i = 0; i < DKG_N; ++i) {
        CHECK(p521_frost_dkg_round1(ctx, ids[i], DKG_T, DKG_N, &dkg_sec[i], &r1[i]) == P521_OK);
    }
    for (uint32_t i = 0; i < DKG_N; ++i) {
        CHECK(p521_frost_dkg_round2(ctx, &dkg_sec[i], r1, DKG_N, r2_sent[i]) == P521_OK);
    }
    /* Route Round 2 packages from sender i to receiver j */
    for (uint32_t i = 0; i < DKG_N; ++i) {
        for (uint32_t j = 0; j < DKG_N; ++j) {
            /* A receiver may see a different order than the Round 1 list. */
            r2_recv[j][(i + j) % DKG_N] = r2_sent[i][j];
        }
    }
    for (uint32_t j = 0; j < DKG_N; ++j) {
        CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[j], r1, DKG_N, r2_recv[j], DKG_N,
                                      &dkg_shares[j], j == 0 ? dkg_pubs : NULL) == P521_OK);
        CHECK(dkg_pubs[j].id == ids[j] && dkg_shares[j].id == ids[j]);
        CHECK(memcmp(dkg_pubs[j].public_share, dkg_shares[j].public_share, P521_PUBKEY_SIZE) == 0);
    }
    /* All participants must agree on the same group pubkey */
    for (uint32_t j = 1; j < DKG_N; ++j) {
        CHECK(memcmp(dkg_shares[0].group_pubkey, dkg_shares[j].group_pubkey, P521_PUBKEY_SIZE) == 0);
    }

    const size_t d1[2] = { 0, 1 };
    const size_t d2[2] = { 2, 1 }; /* ascending DKG identifiers */
    const size_t d3[2] = { 0, 2 };
    test_frost_sign_subset(ctx, dkg_shares, dkg_pubs, d1, 2, "FROST DKG first and second");
    test_frost_sign_subset(ctx, dkg_shares, dkg_pubs, d2, 2, "FROST DKG second and third");
    test_frost_sign_subset(ctx, dkg_shares, dkg_pubs, d3, 2, "FROST DKG first and third");

    /* 5c. FROST security regression checks */
    /* MitM replacing participant 1's own R1 package with a valid-PoK attacker package must fail */
    p521_frost_dkg_secret_t evil_sec;
    p521_frost_dkg_r1_pkg_t evil_r1_1;
    CHECK(p521_frost_dkg_round1(ctx, 1, DKG_T, DKG_N, &evil_sec, &evil_r1_1) == P521_OK);
    p521_frost_dkg_r1_pkg_t mitm_r1[DKG_N] = { evil_r1_1, r1[1], r1[2] };
    p521_frost_dkg_r2_pkg_t tmp_r2[DKG_N];
    p521_frost_key_share_t tmp_ks;
    CHECK(p521_frost_dkg_round2(ctx, &dkg_sec[0], mitm_r1, DKG_N, tmp_r2) == P521_ERR_VERIFY_FAILED);
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], mitm_r1, DKG_N, r2_recv[0], DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_VERIFY_FAILED);

    /* Tampered self R2 share and tampered peer R2 VSS share in finalize must both fail */
    p521_frost_dkg_r2_pkg_t bad_self_r2[DKG_N];
    memcpy(bad_self_r2, r2_recv[0], sizeof(bad_self_r2));
    bad_self_r2[0].share[P521_SCALAR_SIZE - 1] ^= 0x01;
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], r1, DKG_N, bad_self_r2, DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_VERIFY_FAILED);

    p521_frost_dkg_r2_pkg_t bad_peer_r2[DKG_N];
    memcpy(bad_peer_r2, r2_recv[0], sizeof(bad_peer_r2));
    bad_peer_r2[1].share[P521_SCALAR_SIZE - 1] ^= 0x01;
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], r1, DKG_N, bad_peer_r2, DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_VERIFY_FAILED);

    /* Corrupted peer Schnorr PoK in Round 1 must be rejected in both round2 and finalize */
    p521_frost_dkg_r1_pkg_t bad_pop_r1[DKG_N] = { r1[0], r1[1], r1[2] };
    bad_pop_r1[1].pop_z[P521_SCALAR_SIZE - 1] ^= 0x01;
    CHECK(p521_frost_dkg_round2(ctx, &dkg_sec[0], bad_pop_r1, DKG_N, tmp_r2) == P521_ERR_VERIFY_FAILED);
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], bad_pop_r1, DKG_N, r2_recv[0], DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_VERIFY_FAILED);

    /* NULL commitments / duplicate IDs in finalize must fail cleanly (no crash) */
    p521_frost_dkg_r1_pkg_t null_comm_r1[DKG_N] = { r1[0], r1[1], r1[2] };
    null_comm_r1[2].commitments = NULL;
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], null_comm_r1, DKG_N, r2_recv[0], DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_INVALID_ARG);
    p521_frost_dkg_r1_pkg_t dup_r1[DKG_N] = { r1[0], r1[1], r1[1] };
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], dup_r1, DKG_N, r2_recv[0], DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_DUPLICATE_ID);

    p521_frost_dkg_secret_free(&evil_sec);
    p521_frost_dkg_r1_pkg_free(&evil_r1_1);

    /* Repeated static aux_rand in frost_nonce_gen MUST produce distinct nonces (CSPRNG hedging) */
    uint8_t static_aux[P521_AUX_RAND_SIZE] = {0x42};
    p521_frost_secnonce_t sn_a, sn_b;
    p521_frost_commitment_t cm_a, cm_b;
    const p521_frost_signer_t signers[2] = {
        {ids[0], P521_FROST_PROFILE_ID}, {ids[1], P521_FROST_PROFILE_ID}
    };
    const p521_frost_roster_t roster = { P521_FROST_PROFILE_ID, signers, 2 };
    CHECK(p521_frost_nonce_gen(ctx, &sn_a, &cm_a, &dkg_shares[0], &roster, static_aux) == P521_OK);
    CHECK(p521_frost_nonce_gen(ctx, &sn_b, &cm_b, &dkg_shares[0], &roster, static_aux) == P521_OK);
    CHECK(memcmp(cm_a.hiding, cm_b.hiding, P521_PUBKEY_SIZE) != 0);

    /* RFC 9591 §5.2: tampering with signer's own (D_i, E_i) in commitments must fail & wipe secnonce */
    p521_memzero(&sn_b, sizeof(sn_b));
    p521_frost_commitment_t sign_comms[2] = { cm_a, cm_b };
    CHECK(p521_frost_nonce_gen(ctx, &sn_b, &sign_comms[1], &dkg_shares[1], &roster, NULL) == P521_OK);
    /* Replace signer 1's hiding commitment with signer 2's valid point */
    memcpy(sign_comms[0].hiding, sign_comms[1].hiding, P521_PUBKEY_SIZE);
    p521_frost_sig_share_t bad_sig_sh;
    CHECK(p521_frost_sign_share(ctx, &bad_sig_sh, &sn_a, &dkg_shares[0],
                                sign_comms, 2, (const uint8_t *)"tampered", 8) == P521_ERR_VERIFY_FAILED);
    CHECK(all_zero(&sn_a, sizeof(sn_a)));
    p521_memzero(&sn_b, sizeof(sn_b));

    /* Only the checked signer verifies its output against the stored public share. */
    {
        p521_frost_key_share_t bad_ks = dkg_shares[0];
        memcpy(bad_ks.public_share, dkg_shares[1].public_share, P521_PUBKEY_SIZE);
        p521_frost_secnonce_t sn0, sn1;
        p521_frost_commitment_t sc[2];
        CHECK(p521_frost_nonce_gen(ctx, &sn0, &sc[0], &bad_ks, &roster, NULL) == P521_OK);
        CHECK(p521_frost_nonce_gen(ctx, &sn1, &sc[1], &dkg_shares[1], &roster, NULL) == P521_OK);
        memset(&bad_sig_sh, 0xA5, sizeof(bad_sig_sh));
        CHECK(p521_frost_sign_share_and_verify(ctx, &bad_sig_sh, &sn0, &bad_ks,
                                               sc, 2, (const uint8_t *)"selfcheck", 9) == P521_ERR_VERIFY_FAILED);
        CHECK(all_zero(&sn0, sizeof(sn0)));
        CHECK(all_zero(&bad_sig_sh, sizeof(bad_sig_sh)));
        CHECK(p521_frost_nonce_gen(ctx, &sn0, &sc[0], &bad_ks, &roster, NULL) == P521_OK);
        CHECK(p521_frost_sign_share(ctx, &bad_sig_sh, &sn0, &bad_ks,
                                    sc, 2, (const uint8_t *)"selfcheck", 9) == P521_OK);
        CHECK(p521_frost_verify_share(ctx, &bad_sig_sh, &dkg_pubs[0], dkg_shares[0].group_pubkey,
                                     sc, 2, (const uint8_t *)"selfcheck", 9) == P521_OK);
        p521_memzero(&sn1, sizeof(sn1));
        p521_memzero(&bad_ks, sizeof(bad_ks));
    }

    /* Out-of-range max_signers (including UINT32_MAX) must reject without overflow */
    CHECK(p521_frost_keygen_dealer(ctx, 2, UINT32_MAX, NULL, shares, NULL) == P521_ERR_INVALID_ARG);

    for (uint32_t i = 0; i < DKG_N; ++i) {
        p521_frost_dkg_secret_free(&dkg_sec[i]);
        p521_frost_dkg_r1_pkg_free(&r1[i]);
    }
}

/* ============================================================================
 * 6. BIP32 HD Key Derivation
 * ============================================================================ */

static void test_bip32(p521_ctx_t *ctx) {
    printf("[6/%d] Testing BIP32 HD key derivation...\n", TOTAL_SUITES);

    uint8_t seed[32];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)i;

    uint8_t expected_master_sk[P521_SCALAR_SIZE];
    uint8_t expected_master_cc[P521_BIP32_CHAINCODE_SIZE];
    uint8_t expected_child_sk[P521_SCALAR_SIZE];
    uint8_t expected_child_cc[P521_BIP32_CHAINCODE_SIZE];

    hex_to_bytes(expected_master_sk, sizeof(expected_master_sk),
        "01c473ca140b5852724a4ae12125e29d8cd5b4252c30fcc7c140614ee6bf36384a95"
        "6fa357a5440412a4a3338de149420c21dd6dbe78d77c79f305b14fc416c1b992");
    hex_to_bytes(expected_master_cc, sizeof(expected_master_cc),
        "a3a22f3b098e6e919d8eb7fd62b514d3dd408716133b68dde17445d595044f4da805"
        "ff25d0aeebf1e8917abbb53177db0f7ebca2072a9ddc0ef1e5b8bb21a3ef");
    hex_to_bytes(expected_child_sk, sizeof(expected_child_sk),
        "000c0740638844e979e190e682849955239e6088d09e806f33aabcd6a64379487367"
        "b323fc5e56edf52c3e1ec43f748924a3e7ebea292baf20c1b9d434e656977c95");
    hex_to_bytes(expected_child_cc, sizeof(expected_child_cc),
        "4d7cc2abe588f70bc0689096a28ca75bd7722ed7a61ed44da448bd88080b1fadc4c3"
        "065b5a5d08a54c82b02ba9ed9cb816ce4d5148925ad92ab0b4732f118b19");

    p521_bip32_xprv_t master, child;
    CHECK(p521_bip32_master_from_seed(ctx, &master, seed, 15) == P521_ERR_INVALID_ARG);
    CHECK(p521_bip32_master_from_seed(ctx, &master, seed, 16) == P521_OK);
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m") == P521_OK);
    CHECK(child.depth == 0 && child.child_index == 0);
    CHECK(memcmp(master.seckey, child.seckey, P521_SCALAR_SIZE) == 0);
    CHECK(memcmp(master.chain_code, child.chain_code, P521_BIP32_CHAINCODE_SIZE) == 0);
    CHECK(p521_bip32_master_from_seed(ctx, &master, seed, sizeof(seed)) == P521_OK);
    CHECK(memcmp(master.seckey, expected_master_sk, P521_SCALAR_SIZE) == 0);
    CHECK(memcmp(master.chain_code, expected_master_cc, P521_BIP32_CHAINCODE_SIZE) == 0);

    uint8_t expected_child_fp[4];
    hex_to_bytes(expected_child_fp, sizeof(expected_child_fp), "262b5f59");

    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/44'/0'/0'/0/0") == P521_OK);
    CHECK(child.depth == 5);
    CHECK(memcmp(child.seckey, expected_child_sk, P521_SCALAR_SIZE) == 0);
    CHECK(memcmp(child.chain_code, expected_child_cc, P521_BIP32_CHAINCODE_SIZE) == 0);
    CHECK(memcmp(child.parent_fingerprint, expected_child_fp, 4) == 0);

    /* Non-hardened CKDpriv vs CKDpub commutativity */
    p521_bip32_xprv_t acct, priv_child;
    p521_bip32_xpub_t acct_xpub, pub_child1, pub_child2;
    CHECK(p521_bip32_derive_path(ctx, &acct, &master, "m/44'/0'/0'") == P521_OK);
    CHECK(p521_bip32_xpub_from_xprv(ctx, &acct_xpub, &acct) == P521_OK);
    CHECK(p521_bip32_derive_xprv(ctx, &priv_child, &acct, 7) == P521_OK);
    CHECK(p521_bip32_xpub_from_xprv(ctx, &pub_child1, &priv_child) == P521_OK);
    p521_test_fail_nth_point_alloc(1);
    CHECK(p521_bip32_derive_xpub(ctx, &pub_child2, &acct_xpub, 7) == P521_ERR_ALLOC);
    CHECK(p521_bip32_derive_xpub(ctx, &pub_child2, &acct_xpub, 7) == P521_OK);
    CHECK(memcmp(pub_child1.pubkey, pub_child2.pubkey, P521_PUBKEY_SIZE) == 0);
    CHECK(memcmp(pub_child1.chain_code, pub_child2.chain_code, P521_BIP32_CHAINCODE_SIZE) == 0);
    CHECK(memcmp(pub_child1.parent_fingerprint, pub_child2.parent_fingerprint, 4) == 0);

    /* Sign with derived child key and verify against xpub's x-only key */
    const uint8_t msg[] = "HD derived P-521 Schnorr";
    uint8_t sig[P521_SIG_SIZE];
    CHECK(p521_schnorr_sign(ctx, sig, msg, sizeof(msg) - 1, priv_child.seckey, NULL) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, sig, msg, sizeof(msg) - 1, pub_child2.pubkey + 1) == P521_OK);

    /* Hardened xpub derivation and depth==255 overflow must fail */
    CHECK(p521_bip32_derive_xpub(ctx, &pub_child2, &acct_xpub, P521_BIP32_HARDENED_BIT) == P521_ERR_INVALID_ARG);
    p521_bip32_xprv_t max_depth_xprv = acct;
    max_depth_xprv.depth = 255;
    CHECK(p521_bip32_derive_xprv(ctx, &priv_child, &max_depth_xprv, 0) == P521_ERR_INVALID_PATH);
    p521_bip32_xpub_t max_depth_xpub = acct_xpub;
    max_depth_xpub.depth = 255;
    CHECK(p521_bip32_derive_xpub(ctx, &pub_child2, &max_depth_xpub, 0) == P521_ERR_INVALID_PATH);

    /* Largest normal index, then the first value that must use explicit hardening. */
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/2147483647") == P521_OK);
    CHECK(child.child_index == 0x7FFFFFFFU);
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/2147483648") == P521_ERR_INVALID_PATH);
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/0h") == P521_OK);
    CHECK(child.child_index == P521_BIP32_HARDENED_BIT);

    /* Malformed paths and non-master/invalid keys on "m" must fail */
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "44'/0") == P521_ERR_INVALID_PATH);
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/44'/") == P521_ERR_INVALID_PATH);
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/-1") == P521_ERR_INVALID_PATH);
    CHECK(p521_bip32_derive_path(ctx, &child, &acct, "m/0") == P521_ERR_INVALID_PATH);
    p521_bip32_xprv_t zero_master = master;
    memset(zero_master.seckey, 0, sizeof(zero_master.seckey));
    CHECK(p521_bip32_derive_path(ctx, &child, &zero_master, "m") == P521_ERR_INVALID_KEY);
}

#if defined(P521_RUN_PTHREAD_TEST)
typedef struct {
    p521_ctx_t *ctx;
    uint32_t thread_id;
} thread_test_arg_t;

static void *concurrent_ctx_worker(void *arg) {
    const thread_test_arg_t *ta = (const thread_test_arg_t *)arg;
    uint8_t sk[P521_SCALAR_SIZE];
    uint8_t xpk[P521_XONLY_PUBKEY_SIZE];
    uint8_t sig[P521_SIG_SIZE];
    uint8_t msg[16];
    memset(msg, (int)(ta->thread_id + 1U), sizeof(msg));

    for (int iter = 0; iter < 8; ++iter) {
        CHECK(p521_seckey_generate(ta->ctx, sk) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ta->ctx, xpk, NULL, sk) == P521_OK);
        CHECK(p521_schnorr_sign(ta->ctx, sig, msg, sizeof(msg), sk, NULL) == P521_OK);
        CHECK(p521_schnorr_verify(ta->ctx, sig, msg, sizeof(msg), xpk) == P521_OK);
    }
    return NULL;
}

static void test_thread_safety(p521_ctx_t *ctx) {
    printf("[7/%d] Testing concurrent multi-threaded sign/verify on shared p521_ctx_t...\n", TOTAL_SUITES);
    enum { N_THREADS = 4 };
    pthread_t tids[N_THREADS];
    thread_test_arg_t args[N_THREADS];
    for (uint32_t i = 0; i < N_THREADS; ++i) {
        args[i].ctx = ctx;
        args[i].thread_id = i;
        CHECK(pthread_create(&tids[i], NULL, concurrent_ctx_worker, &args[i]) == 0);
    }
    for (uint32_t i = 0; i < N_THREADS; ++i) {
        CHECK(pthread_join(tids[i], NULL) == 0);
    }
}
#endif

int main(void) {
    p521_ctx_t *ctx = p521_ctx_create();
    CHECK(ctx != NULL);

    test_keys_and_points(ctx);
    test_schnorr(ctx);
    test_tweaking(ctx);
    test_musig2(ctx);
    test_frost(ctx);
    test_bip32(ctx);
#if defined(P521_RUN_PTHREAD_TEST)
    test_thread_safety(ctx);
#endif

    p521_ctx_destroy(ctx);
    printf("\nALL TESTS PASSED.\n");
    return 0;
}
