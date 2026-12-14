#include "backend.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

#define P521_UNCOMP_POINT_SIZE (1 + 2 * P521_XONLY_PUBKEY_SIZE) /* 133 bytes */
#define P521_GEN_BLIND_M       0x1DULL

/* Immutable once constructed: safe to share concurrently across threads. */
struct p521_ctx {
    EC_GROUP *group;
    /*
     * Precomputed uncompressed generator correction points for constant-time
     * 521-bit fixed-MSB scalar blinding (m = 0x1D):
     *   [0]: -((0x100 + m) * 2^512) * G
     *   [1]: -((0x080 + m) * 2^512) * G
     *   [2]: -((0x040 + m) * 2^512) * G
     *   [3]: +((0x020 + m) * 2^512) * G
     * Every coordinate x and y in all 4 entries has top byte 0x01 (no leading zero).
     */
    uint8_t g_corr_oct[4][P521_UNCOMP_POINT_SIZE];
};

struct p521_point {
    EC_POINT *pt;
};

struct p521_shake_ctx {
    EVP_MD_CTX *md_ctx;
};

/* ============================================================================
 * Context
 * ============================================================================ */

p521_ctx_t *p521_backend_ctx_create(void) {
    p521_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    BN_CTX *bn_ctx = NULL;
    EC_POINT *pt = NULL;
    BIGNUM *c_bn = NULL;
    int ok = 0;

    ERR_set_mark();
    ctx->group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    bn_ctx = BN_CTX_new();
    if (!ctx->group || !bn_ctx) goto cleanup;

    pt = EC_POINT_new(ctx->group);
    c_bn = BN_new();
    if (!pt || !c_bn) goto cleanup;

    static const uint64_t G_HI_OFFSETS[4] = {
        0x100ULL + P521_GEN_BLIND_M,
        0x080ULL + P521_GEN_BLIND_M,
        0x040ULL + P521_GEN_BLIND_M,
        0x020ULL + P521_GEN_BLIND_M
    };
    static const int G_NEGATE[4] = { 1, 1, 1, 0 };

    for (size_t j = 0; j < 4; ++j) {
        if (BN_set_word(c_bn, (BN_ULONG)G_HI_OFFSETS[j]) != 1 ||
            BN_lshift(c_bn, c_bn, 512) != 1 ||
            EC_POINT_mul(ctx->group, pt, c_bn, NULL, NULL, bn_ctx) != 1) {
            goto cleanup;
        }
        if (G_NEGATE[j] && EC_POINT_invert(ctx->group, pt, bn_ctx) != 1) {
            goto cleanup;
        }
        size_t n = EC_POINT_point2oct(ctx->group, pt, POINT_CONVERSION_UNCOMPRESSED,
                                      ctx->g_corr_oct[j], P521_UNCOMP_POINT_SIZE, bn_ctx);
        if (n != P521_UNCOMP_POINT_SIZE ||
            ctx->g_corr_oct[j][1] == 0U ||
            ctx->g_corr_oct[j][1 + P521_XONLY_PUBKEY_SIZE] == 0U) {
            goto cleanup;
        }
    }
    ok = 1;

cleanup:
    BN_free(c_bn);
    EC_POINT_free(pt);
    BN_CTX_free(bn_ctx);
    ERR_pop_to_mark();
    if (!ok) {
        p521_backend_ctx_destroy(ctx);
        return NULL;
    }
    return ctx;
}

void p521_backend_ctx_destroy(p521_ctx_t *ctx) {
    if (!ctx) return;
    EC_GROUP_free(ctx->group);
    free(ctx);
}

p521_ctx_t *p521_ctx_create(void) {
    return p521_backend_ctx_create();
}

void p521_ctx_destroy(p521_ctx_t *ctx) {
    p521_backend_ctx_destroy(ctx);
}

/* ============================================================================
 * Randomness, Cleansing, Constant-Time Compare
 * ============================================================================ */

p521_status_t p521_backend_rand_bytes(uint8_t *out, size_t len) {
    if (!out && len > 0) return P521_ERR_INVALID_ARG;
    if (len == 0) return P521_OK;
    if (len > (size_t)INT32_MAX) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    int ok = RAND_bytes(out, (int)len);
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

void p521_backend_memzero(void *ptr, size_t len) {
    if (ptr && len > 0) {
        OPENSSL_cleanse(ptr, len);
    }
}

void p521_memzero(void *ptr, size_t len) {
    p521_backend_memzero(ptr, len);
}

int p521_backend_ct_memcmp(const void *a, const void *b, size_t len) {
    return CRYPTO_memcmp(a, b, len);
}

/* ============================================================================
 * SHAKE256
 * ============================================================================ */

p521_shake_ctx_t *p521_backend_shake256_new(void) {
    p521_shake_ctx_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    ERR_set_mark();
    s->md_ctx = EVP_MD_CTX_new();
    if (!s->md_ctx || EVP_DigestInit_ex(s->md_ctx, EVP_shake256(), NULL) != 1) {
        ERR_pop_to_mark();
        EVP_MD_CTX_free(s->md_ctx);
        free(s);
        return NULL;
    }
    ERR_pop_to_mark();
    return s;
}

p521_shake_ctx_t *p521_backend_shake256_clone(const p521_shake_ctx_t *src) {
    if (!src || !src->md_ctx) return NULL;
    p521_shake_ctx_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    ERR_set_mark();
    s->md_ctx = EVP_MD_CTX_new();
    if (!s->md_ctx || EVP_MD_CTX_copy_ex(s->md_ctx, src->md_ctx) != 1) {
        ERR_pop_to_mark();
        EVP_MD_CTX_free(s->md_ctx);
        free(s);
        return NULL;
    }
    ERR_pop_to_mark();
    return s;
}

void p521_backend_shake256_free(p521_shake_ctx_t *s) {
    if (!s) return;
    EVP_MD_CTX_free(s->md_ctx);
    free(s);
}

p521_status_t p521_backend_shake256_update(p521_shake_ctx_t *s, const uint8_t *data, size_t len) {
    if (!s) return P521_ERR_INVALID_ARG;
    if (len == 0) return P521_OK;
    if (!data) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    int ok = EVP_DigestUpdate(s->md_ctx, data, len);
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_backend_shake256_final(p521_shake_ctx_t *s, uint8_t *out, size_t out_len) {
    if (!s || (!out && out_len > 0)) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    int ok = EVP_DigestFinalXOF(s->md_ctx, out, out_len);
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

/* ============================================================================
 * Point Operations (NIST P-521)
 * ============================================================================ */

static inline uint64_t ct_barrier_u64(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
#endif
    return v;
}

static inline uint64_t ct_eq_mask_u64(uint64_t a, uint64_t b) {
    uint64_t diff = a ^ b;
    uint64_t nz = (diff | (~diff + 1ULL)) >> 63;
    return ct_barrier_u64(~(0ULL - nz));
}

/*
 * Map any canonical scalar k in [0, n-1] in constant time to an equivalent
 * blinded scalar s in [2^520, n-1] (exact 521-bit length, big-endian byte 0 == 0x01,
 * always 9 BIGNUM limbs, zero leading zero bytes in BN_bin2bn, and < n so OpenSSL
 * never invokes variable-time BN_nnmod).
 */
static void blind_scalar_fixed_521(p521_scalar_t *s_out,
                                   uint64_t masks_out[4],
                                   const p521_scalar_t *k,
                                   uint64_t m_hi) {
    uint64_t top2 = (k->d[8] >> 7) & 3ULL;
    uint64_t m0 = ct_eq_mask_u64(top2, 0ULL);
    uint64_t m1 = ct_eq_mask_u64(top2, 1ULL);
    uint64_t m2 = ct_eq_mask_u64(top2, 2ULL);
    uint64_t m3 = ct_eq_mask_u64(top2, 3ULL);

    for (size_t i = 0; i < 8; ++i) {
        s_out->d[i] = k->d[i];
    }
    uint64_t hi = k->d[8];
    s_out->d[8] = (m0 & (hi + (0x100ULL + m_hi))) |
                  (m1 & (hi + (0x080ULL + m_hi))) |
                  (m2 & (hi + (0x040ULL + m_hi))) |
                  (m3 & (hi - (0x020ULL + m_hi)));

    masks_out[0] = m0;
    masks_out[1] = m1;
    masks_out[2] = m2;
    masks_out[3] = m3;
}

static void select_uncomp_point_ct(uint8_t out[P521_UNCOMP_POINT_SIZE],
                                   const uint8_t *table_flat,
                                   const uint64_t masks[4]) {
    uint8_t bm0 = (uint8_t)(masks[0] & 0xFFULL);
    uint8_t bm1 = (uint8_t)(masks[1] & 0xFFULL);
    uint8_t bm2 = (uint8_t)(masks[2] & 0xFFULL);
    uint8_t bm3 = (uint8_t)(masks[3] & 0xFFULL);
    const uint8_t *t0 = table_flat;
    const uint8_t *t1 = table_flat + P521_UNCOMP_POINT_SIZE;
    const uint8_t *t2 = table_flat + 2U * P521_UNCOMP_POINT_SIZE;
    const uint8_t *t3 = table_flat + 3U * P521_UNCOMP_POINT_SIZE;
    for (size_t i = 0; i < P521_UNCOMP_POINT_SIZE; ++i) {
        out[i] = (uint8_t)((t0[i] & bm0) |
                           (t1[i] & bm1) |
                           (t2[i] & bm2) |
                           (t3[i] & bm3));
    }
}

/* Caller must hold ERR_set_mark(). */
static BIGNUM *scalar_to_secure_bn_marked(p521_ctx_t *ctx, const p521_scalar_t *k) {
    uint8_t buf[P521_SCALAR_SIZE];
    if (p521_scalar_to_bytes(ctx, buf, k) != P521_OK) {
        return NULL;
    }
    BIGNUM *bn = BN_secure_new();
    if (!bn) {
        p521_backend_memzero(buf, sizeof(buf));
        return NULL;
    }
    BN_set_flags(bn, BN_FLG_CONSTTIME);
    if (!BN_bin2bn(buf, P521_SCALAR_SIZE, bn)) {
        p521_backend_memzero(buf, sizeof(buf));
        BN_clear_free(bn);
        return NULL;
    }
    BN_set_flags(bn, BN_FLG_CONSTTIME);
    p521_backend_memzero(buf, sizeof(buf));
    return bn;
}

p521_point_t *p521_point_new(p521_ctx_t *ctx) {
    if (!ctx) return NULL;
    p521_point_t *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    ERR_set_mark();
    p->pt = EC_POINT_new(ctx->group);
    ERR_pop_to_mark();
    if (!p->pt) {
        free(p);
        return NULL;
    }
    return p;
}

void p521_point_free(p521_point_t *p) {
    if (!p) return;
    EC_POINT_clear_free(p->pt);
    free(p);
}

p521_status_t p521_point_set_infinity(p521_ctx_t *ctx, p521_point_t *p) {
    if (!ctx || !p) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    int ok = EC_POINT_set_to_infinity(ctx->group, p->pt);
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_set_generator(p521_ctx_t *ctx, p521_point_t *p) {
    if (!ctx || !p) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    const EC_POINT *g = EC_GROUP_get0_generator(ctx->group);
    int ok = g ? EC_POINT_copy(p->pt, g) : 0;
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

int p521_point_is_infinity(p521_ctx_t *ctx, const p521_point_t *p) {
    if (!ctx || !p) return 1;
    ERR_set_mark();
    int inf = EC_POINT_is_at_infinity(ctx->group, p->pt);
    ERR_pop_to_mark();
    return inf == 1;
}

p521_status_t p521_point_copy(p521_point_t *dst, const p521_point_t *src) {
    if (!dst || !src) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    int ok = EC_POINT_copy(dst->pt, src->pt);
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

int p521_point_equal(p521_ctx_t *ctx, const p521_point_t *a, const p521_point_t *b) {
    if (!ctx || !a || !b) return 0;
    ERR_set_mark();
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    int cmp = bn_ctx ? EC_POINT_cmp(ctx->group, a->pt, b->pt, bn_ctx) : -1;
    BN_CTX_free(bn_ctx);
    ERR_pop_to_mark();
    return cmp == 0;
}

int p521_fe_is_canonical(p521_ctx_t *ctx, const uint8_t x[P521_XONLY_PUBKEY_SIZE]) {
    if (!ctx || !x) return 0;
    /*
     * P-521 prime p = 2^521 - 1 = 0x01FF...FF (66 bytes).
     * Canonical x < p iff top 7 bits of x[0] are 0 and x is not all-ones in the low 521 bits.
     */
    uint8_t top_bad = (uint8_t)(x[0] & 0xFEU);
    uint8_t all_ff  = (uint8_t)(x[0] | 0xFEU);
    for (size_t i = 1; i < P521_XONLY_PUBKEY_SIZE; ++i) {
        all_ff = (uint8_t)(all_ff & x[i]);
    }
    return (top_bad == 0U) && (all_ff != 0xFFU);
}

/* ============================================================================
 * Fast Mersenne Field Arithmetic mod p = 2^521 - 1 for Point Decompression
 * ============================================================================ */

typedef struct {
    uint64_t d[9];
} fe521_t;

static const fe521_t FE521_B = {{
    0xEF451FD46B503F00ULL,
    0x3573DF883D2C34F1ULL,
    0x1652C0BD3BB1BF07ULL,
    0x56193951EC7E937BULL,
    0xB8B489918EF109E1ULL,
    0xA2DA725B99B315F3ULL,
    0x929A21A0B68540EEULL,
    0x953EB9618E1C9A1FULL,
    0x0000000000000051ULL
}};

#if defined(__SIZEOF_INT128__) && !defined(P521_FORCE_PORTABLE_SCALAR)
__extension__ typedef unsigned __int128 fe_u128_t;

static inline void fe_mul_add(uint64_t a, uint64_t b, uint64_t add1, uint64_t add2,
                              uint64_t *lo, uint64_t *hi) {
    fe_u128_t p = (fe_u128_t)a * (fe_u128_t)b + (fe_u128_t)add1 + (fe_u128_t)add2;
    *lo = (uint64_t)p;
    *hi = (uint64_t)(p >> 64);
}

static inline uint64_t fe_add_carry(uint64_t a, uint64_t b, uint64_t cin, uint64_t *out) {
    fe_u128_t s = (fe_u128_t)a + (fe_u128_t)b + (fe_u128_t)cin;
    *out = (uint64_t)s;
    return (uint64_t)(s >> 64);
}
#else
static inline uint64_t fe_add_carry(uint64_t a, uint64_t b, uint64_t cin, uint64_t *out) {
    uint64_t s1 = a + b;
    uint64_t c1 = ((a & b) | ((a | b) & ~s1)) >> 63;
    uint64_t s2 = s1 + cin;
    uint64_t c2 = ((s1 & cin) | ((s1 | cin) & ~s2)) >> 63;
    *out = s2;
    return c1 + c2;
}

static inline void fe_mul_add(uint64_t a, uint64_t b, uint64_t add1, uint64_t add2,
                              uint64_t *lo, uint64_t *hi) {
    uint64_t a_lo = (uint32_t)a, a_hi = a >> 32;
    uint64_t b_lo = (uint32_t)b, b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
    uint64_t r_lo = (p0 & 0xFFFFFFFFULL) | (mid << 32);
    uint64_t r_hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    r_hi += fe_add_carry(r_lo, add1, 0, &r_lo);
    r_hi += fe_add_carry(r_lo, add2, 0, &r_lo);
    *lo = r_lo;
    *hi = r_hi;
}
#endif

static void fe521_normalize(fe521_t *a) {
    uint64_t c = a->d[8] >> 9;
    a->d[8] &= 0x1FFULL;
    for (size_t i = 0; i < 9; ++i) {
        c = fe_add_carry(a->d[i], 0, c, &a->d[i]);
    }
    c = a->d[8] >> 9;
    a->d[8] &= 0x1FFULL;
    a->d[0] += c;

    uint64_t all_ones = a->d[8] | ~0x1FFULL;
    for (size_t i = 0; i < 8; ++i) {
        all_ones &= a->d[i];
    }
    uint64_t not_p_mask = (all_ones == 0xFFFFFFFFFFFFFFFFULL) ? 0ULL : ~0ULL;
    for (size_t i = 0; i < 9; ++i) {
        a->d[i] &= not_p_mask;
    }
}

static void fe521_add(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    uint64_t c = 0;
    for (size_t i = 0; i < 9; ++i) {
        c = fe_add_carry(a->d[i], b->d[i], c, &r->d[i]);
    }
    fe521_normalize(r);
}

static void fe521_neg(fe521_t *r, const fe521_t *a) {
    for (size_t i = 0; i < 8; ++i) {
        r->d[i] = ~a->d[i];
    }
    r->d[8] = (~a->d[8]) & 0x1FFULL;
    fe521_normalize(r);
}

static void fe521_sub(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    fe521_t nb;
    fe521_neg(&nb, b);
    fe521_add(r, a, &nb);
}

static void fe521_mul(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    uint64_t prod[18];
    memset(prod, 0, sizeof(prod));
    for (size_t i = 0; i < 9; ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; j < 9; ++j) {
            fe_mul_add(a->d[i], b->d[j], prod[i + j], carry, &prod[i + j], &carry);
        }
        prod[i + 9] = carry;
    }

    uint64_t hi[9];
    for (size_t j = 0; j < 8; ++j) {
        hi[j] = (prod[j + 8] >> 9) | (prod[j + 9] << 55);
    }
    hi[8] = (prod[16] >> 9) | (prod[17] << 55);

    uint64_t c = 0;
    for (size_t i = 0; i < 8; ++i) {
        c = fe_add_carry(prod[i], hi[i], c, &r->d[i]);
    }
    fe_add_carry(prod[8] & 0x1FFULL, hi[8], c, &r->d[8]);
    fe521_normalize(r);
}

static void fe521_from_bytes(fe521_t *out, const uint8_t in[P521_XONLY_PUBKEY_SIZE]) {
    for (size_t i = 0; i < 8; ++i) {
        const uint8_t *b = in + (P521_XONLY_PUBKEY_SIZE - 8U * (i + 1U));
        out->d[i] = ((uint64_t)b[0] << 56) | ((uint64_t)b[1] << 48) |
                    ((uint64_t)b[2] << 40) | ((uint64_t)b[3] << 32) |
                    ((uint64_t)b[4] << 24) | ((uint64_t)b[5] << 16) |
                    ((uint64_t)b[6] << 8)  | ((uint64_t)b[7]);
    }
    out->d[8] = (((uint64_t)in[0] << 8) | (uint64_t)in[1]) & 0x1FFULL;
}

static void fe521_to_bytes(uint8_t out[P521_XONLY_PUBKEY_SIZE], const fe521_t *a) {
    out[0] = (uint8_t)(a->d[8] >> 8);
    out[1] = (uint8_t)(a->d[8]);
    for (size_t i = 0; i < 8; ++i) {
        uint8_t *b = out + (P521_XONLY_PUBKEY_SIZE - 8U * (i + 1U));
        uint64_t v = a->d[i];
        b[0] = (uint8_t)(v >> 56);
        b[1] = (uint8_t)(v >> 48);
        b[2] = (uint8_t)(v >> 40);
        b[3] = (uint8_t)(v >> 32);
        b[4] = (uint8_t)(v >> 24);
        b[5] = (uint8_t)(v >> 16);
        b[6] = (uint8_t)(v >> 8);
        b[7] = (uint8_t)(v);
    }
}

static int fe521_equal(const fe521_t *a, const fe521_t *b) {
    uint64_t diff = 0;
    for (size_t i = 0; i < 9; ++i) {
        diff |= a->d[i] ^ b->d[i];
    }
    return diff == 0ULL;
}

static int fe521_is_zero(const fe521_t *a) {
    uint64_t acc = 0;
    for (size_t i = 0; i < 9; ++i) {
        acc |= a->d[i];
    }
    return acc == 0ULL;
}

p521_status_t p521_point_from_compressed(p521_ctx_t *ctx, p521_point_t *out,
                                         const uint8_t in[P521_PUBKEY_SIZE]) {
    if (!ctx || !out || !in) return P521_ERR_INVALID_ARG;
    if (in[0] != 0x02U && in[0] != 0x03U) return P521_ERR_INVALID_POINT;
    if (!p521_fe_is_canonical(ctx, in + 1)) return P521_ERR_INVALID_POINT;

    /*
     * Fast Mersenne point decompression:
     *   rhs = x^3 - 3*x + B (mod 2^521 - 1)
     *   y   = rhs^((p + 1)/4) = rhs^(2^519) (mod 2^521 - 1) [519 squarings]
     */
    fe521_t x, x2, x3, three_x, rhs, y, y2;
    fe521_from_bytes(&x, in + 1);
    fe521_mul(&x2, &x, &x);
    fe521_mul(&x3, &x2, &x);
    fe521_add(&three_x, &x, &x);
    fe521_add(&three_x, &three_x, &x);
    fe521_sub(&rhs, &x3, &three_x);
    fe521_add(&rhs, &rhs, &FE521_B);

    y = rhs;
    for (int i = 0; i < 519; ++i) {
        fe521_mul(&y, &y, &y);
    }
    fe521_mul(&y2, &y, &y);
    if (!fe521_equal(&y2, &rhs)) {
        return P521_ERR_INVALID_POINT;
    }

    int want_odd = (in[0] == 0x03U) ? 1 : 0;
    if (fe521_is_zero(&y) && want_odd) {
        return P521_ERR_INVALID_POINT;
    }
    if ((int)(y.d[0] & 1ULL) != want_odd) {
        fe521_neg(&y, &y);
    }

    uint8_t uncomp[1 + 2 * P521_XONLY_PUBKEY_SIZE];
    uncomp[0] = 0x04U;
    memcpy(uncomp + 1, in + 1, P521_XONLY_PUBKEY_SIZE);
    fe521_to_bytes(uncomp + 1 + P521_XONLY_PUBKEY_SIZE, &y);

    ERR_set_mark();
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) {
        ERR_pop_to_mark();
        return P521_ERR_ALLOC;
    }

    int ok = EC_POINT_oct2point(ctx->group, out->pt, uncomp, sizeof(uncomp), bn_ctx);
    int inf = (ok == 1) ? EC_POINT_is_at_infinity(ctx->group, out->pt) : 1;
    BN_CTX_free(bn_ctx);
    ERR_pop_to_mark();

    if (ok != 1 || inf == 1) {
        return P521_ERR_INVALID_POINT;
    }
    return P521_OK;
}

p521_status_t p521_point_to_compressed(p521_ctx_t *ctx, uint8_t out[P521_PUBKEY_SIZE],
                                       const p521_point_t *p) {
    if (!ctx || !out || !p) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    if (EC_POINT_is_at_infinity(ctx->group, p->pt) == 1) {
        ERR_pop_to_mark();
        return P521_ERR_INVALID_POINT;
    }

    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) {
        ERR_pop_to_mark();
        return P521_ERR_ALLOC;
    }
    size_t n = EC_POINT_point2oct(ctx->group, p->pt, POINT_CONVERSION_COMPRESSED,
                                  out, P521_PUBKEY_SIZE, bn_ctx);
    BN_CTX_free(bn_ctx);
    ERR_pop_to_mark();
    return n == P521_PUBKEY_SIZE ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_from_xonly(p521_ctx_t *ctx, p521_point_t *out,
                                    const uint8_t x[P521_XONLY_PUBKEY_SIZE]) {
    if (!ctx || !out || !x) return P521_ERR_INVALID_ARG;
    uint8_t comp[P521_PUBKEY_SIZE];
    comp[0] = 0x02U; /* even y */
    memcpy(comp + 1, x, P521_XONLY_PUBKEY_SIZE);
    return p521_point_from_compressed(ctx, out, comp);
}

p521_status_t p521_point_to_xonly(p521_ctx_t *ctx, uint8_t x_out[P521_XONLY_PUBKEY_SIZE],
                                  int *y_parity, const p521_point_t *p) {
    if (!ctx || !x_out || !p) return P521_ERR_INVALID_ARG;
    uint8_t comp[P521_PUBKEY_SIZE];
    p521_status_t st = p521_point_to_compressed(ctx, comp, p);
    if (st != P521_OK) return st;
    memcpy(x_out, comp + 1, P521_XONLY_PUBKEY_SIZE);
    if (y_parity) {
        *y_parity = (comp[0] == 0x03U) ? 1 : 0;
    }
    return P521_OK;
}

int p521_point_has_odd_y(p521_ctx_t *ctx, const p521_point_t *p) {
    uint8_t comp[P521_PUBKEY_SIZE];
    if (p521_point_to_compressed(ctx, comp, p) != P521_OK) return -1;
    return (comp[0] == 0x03U) ? 1 : 0;
}

p521_status_t p521_point_add(p521_ctx_t *ctx, p521_point_t *r,
                             const p521_point_t *a, const p521_point_t *b) {
    if (!ctx || !r || !a || !b) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) {
        ERR_pop_to_mark();
        return P521_ERR_ALLOC;
    }
    int ok = EC_POINT_add(ctx->group, r->pt, a->pt, b->pt, bn_ctx);
    BN_CTX_free(bn_ctx);
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_neg(p521_ctx_t *ctx, p521_point_t *r, const p521_point_t *a) {
    if (!ctx || !r || !a) return P521_ERR_INVALID_ARG;
    ERR_set_mark();
    if (r != a && EC_POINT_copy(r->pt, a->pt) != 1) {
        ERR_pop_to_mark();
        return P521_ERR_BACKEND;
    }
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) {
        ERR_pop_to_mark();
        return P521_ERR_ALLOC;
    }
    int ok = EC_POINT_invert(ctx->group, r->pt, bn_ctx);
    BN_CTX_free(bn_ctx);
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul_gen(p521_ctx_t *ctx, p521_point_t *r, const p521_scalar_t *k) {
    if (!ctx || !r || !k) return P521_ERR_INVALID_ARG;

    p521_scalar_t s_blind;
    uint64_t masks[4];
    uint8_t sel_oct[P521_UNCOMP_POINT_SIZE];
    blind_scalar_fixed_521(&s_blind, masks, k, P521_GEN_BLIND_M);
    select_uncomp_point_ct(sel_oct, &ctx->g_corr_oct[0][0], masks);

    ERR_set_mark();
    BIGNUM *s_bn = scalar_to_secure_bn_marked(ctx, &s_blind);
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    EC_POINT *tmp = EC_POINT_new(ctx->group);
    EC_POINT *corr = EC_POINT_new(ctx->group);
    p521_status_t st = P521_ERR_ALLOC;

    if (!s_bn || !bn_ctx || !tmp || !corr) {
        goto cleanup;
    }
    if (EC_POINT_oct2point(ctx->group, corr, sel_oct, sizeof(sel_oct), bn_ctx) == 1 &&
        EC_POINT_mul(ctx->group, tmp, s_bn, NULL, NULL, bn_ctx) == 1 &&
        EC_POINT_add(ctx->group, r->pt, tmp, corr, bn_ctx) == 1) {
        st = P521_OK;
    } else {
        st = P521_ERR_BACKEND;
    }

cleanup:
    EC_POINT_clear_free(corr);
    EC_POINT_clear_free(tmp);
    BN_CTX_free(bn_ctx);
    BN_clear_free(s_bn);
    ERR_pop_to_mark();
    p521_scalar_clear(&s_blind);
    p521_backend_memzero(masks, sizeof(masks));
    p521_backend_memzero(sel_oct, sizeof(sel_oct));
    return st;
}

p521_status_t p521_point_mul(p521_ctx_t *ctx, p521_point_t *r,
                             const p521_scalar_t *k, const p521_point_t *p) {
    if (!ctx || !r || !k || !p) return P521_ERR_INVALID_ARG;

    ERR_set_mark();
    if (EC_POINT_is_at_infinity(ctx->group, p->pt) == 1) {
        int ok = EC_POINT_set_to_infinity(ctx->group, r->pt);
        ERR_pop_to_mark();
        return ok == 1 ? P521_OK : P521_ERR_BACKEND;
    }

    BN_CTX *bn_ctx = BN_CTX_secure_new();
    EC_POINT *p512 = EC_POINT_new(ctx->group);
    EC_POINT *neg_p512 = EC_POINT_new(ctx->group);
    EC_POINT *q[4] = { NULL, NULL, NULL, NULL };
    EC_POINT *tmp = EC_POINT_new(ctx->group);
    EC_POINT *corr = EC_POINT_new(ctx->group);
    BIGNUM *s_bn = NULL;
    p521_scalar_t s_blind;
    memset(&s_blind, 0, sizeof(s_blind));
    uint64_t masks[4] = { 0, 0, 0, 0 };
    uint8_t table_oct[4][P521_UNCOMP_POINT_SIZE];
    uint8_t sel_oct[P521_UNCOMP_POINT_SIZE];
    p521_status_t st = P521_ERR_ALLOC;

    if (!bn_ctx || !p512 || !neg_p512 || !tmp || !corr) goto cleanup;
    for (size_t j = 0; j < 4; ++j) {
        q[j] = EC_POINT_new(ctx->group);
        if (!q[j]) goto cleanup;
    }

    st = P521_ERR_BACKEND;
    /* Compute P_512 = 2^512 * P and base correction points depending ONLY on public P */
    if (EC_POINT_copy(p512, p->pt) != 1) goto cleanup;
    for (int bit = 0; bit < 512; ++bit) {
        if (EC_POINT_dbl(ctx->group, p512, p512, bn_ctx) != 1) goto cleanup;
    }
    if (EC_POINT_copy(neg_p512, p512) != 1 ||
        EC_POINT_invert(ctx->group, neg_p512, bn_ctx) != 1) {
        goto cleanup;
    }
    /* q[3] = 2^5 * P_512 = (0x020 * 2^512) * P */
    if (EC_POINT_copy(q[3], p512) != 1) goto cleanup;
    for (int bit = 0; bit < 5; ++bit) {
        if (EC_POINT_dbl(ctx->group, q[3], q[3], bn_ctx) != 1) goto cleanup;
    }
    /* q[2] = -(0x040 * 2^512)*P, q[1] = -(0x080 * 2^512)*P, q[0] = -(0x100 * 2^512)*P */
    if (EC_POINT_dbl(ctx->group, q[2], q[3], bn_ctx) != 1 ||
        EC_POINT_dbl(ctx->group, q[1], q[2], bn_ctx) != 1 ||
        EC_POINT_dbl(ctx->group, q[0], q[1], bn_ctx) != 1) {
        goto cleanup;
    }
    for (size_t j = 0; j < 3; ++j) {
        if (EC_POINT_invert(ctx->group, q[j], bn_ctx) != 1) goto cleanup;
    }

    uint64_t chosen_m = 0ULL;
    for (uint64_t m = 0ULL; m < 32ULL; ++m) {
        int all_msb_nonzero = 1;
        for (size_t j = 0; j < 4; ++j) {
            size_t n = EC_POINT_point2oct(ctx->group, q[j], POINT_CONVERSION_UNCOMPRESSED,
                                          table_oct[j], P521_UNCOMP_POINT_SIZE, bn_ctx);
            if (n != P521_UNCOMP_POINT_SIZE) goto cleanup;
            if (table_oct[j][1] == 0U || table_oct[j][1 + P521_XONLY_PUBKEY_SIZE] == 0U) {
                all_msb_nonzero = 0;
            }
        }
        chosen_m = m;
        if (all_msb_nonzero || m == 31ULL) {
            break;
        }
        for (size_t j = 0; j < 3; ++j) {
            if (EC_POINT_add(ctx->group, q[j], q[j], neg_p512, bn_ctx) != 1) goto cleanup;
        }
        if (EC_POINT_add(ctx->group, q[3], q[3], p512, bn_ctx) != 1) goto cleanup;
    }

    blind_scalar_fixed_521(&s_blind, masks, k, chosen_m);
    select_uncomp_point_ct(sel_oct, &table_oct[0][0], masks);

    s_bn = scalar_to_secure_bn_marked(ctx, &s_blind);
    if (!s_bn) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }
    if (EC_POINT_oct2point(ctx->group, corr, sel_oct, sizeof(sel_oct), bn_ctx) == 1 &&
        EC_POINT_mul(ctx->group, tmp, NULL, p->pt, s_bn, bn_ctx) == 1 &&
        EC_POINT_add(ctx->group, r->pt, tmp, corr, bn_ctx) == 1) {
        st = P521_OK;
    }

cleanup:
    BN_clear_free(s_bn);
    EC_POINT_clear_free(corr);
    EC_POINT_clear_free(tmp);
    for (size_t j = 0; j < 4; ++j) {
        EC_POINT_clear_free(q[j]);
    }
    EC_POINT_clear_free(neg_p512);
    EC_POINT_clear_free(p512);
    BN_CTX_free(bn_ctx);
    ERR_pop_to_mark();
    p521_scalar_clear(&s_blind);
    p521_backend_memzero(masks, sizeof(masks));
    p521_backend_memzero(sel_oct, sizeof(sel_oct));
    return st;
}

p521_status_t p521_point_mul_add(p521_ctx_t *ctx, p521_point_t *r,
                                 const p521_scalar_t *g_scalar,
                                 const p521_scalar_t *p_scalar,
                                 const p521_point_t *p) {
    if (!ctx || !r) return P521_ERR_INVALID_ARG;
    if (p_scalar && !p) return P521_ERR_INVALID_ARG;

    ERR_set_mark();
    BIGNUM *g_bn = NULL;
    BIGNUM *p_bn = NULL;
    if (g_scalar) {
        g_bn = scalar_to_secure_bn_marked(ctx, g_scalar);
        if (!g_bn) {
            ERR_pop_to_mark();
            return P521_ERR_ALLOC;
        }
    }
    if (p_scalar) {
        p_bn = scalar_to_secure_bn_marked(ctx, p_scalar);
        if (!p_bn) {
            BN_clear_free(g_bn);
            ERR_pop_to_mark();
            return P521_ERR_ALLOC;
        }
    }

    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) {
        BN_clear_free(g_bn);
        BN_clear_free(p_bn);
        ERR_pop_to_mark();
        return P521_ERR_ALLOC;
    }

    int ok = EC_POINT_mul(ctx->group, r->pt,
                          g_bn,
                          p ? p->pt : NULL,
                          p_bn,
                          bn_ctx);
    BN_CTX_free(bn_ctx);
    BN_clear_free(g_bn);
    BN_clear_free(p_bn);
    ERR_pop_to_mark();
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul_u32(p521_ctx_t *ctx, p521_point_t *r,
                                 uint32_t scalar_u32, const p521_point_t *p) {
    if (!ctx || !r || !p) return P521_ERR_INVALID_ARG;
    if (scalar_u32 == 0U || p521_point_is_infinity(ctx, p)) {
        return p521_point_set_infinity(ctx, r);
    }
    if (scalar_u32 == 1U) {
        return (r == p) ? P521_OK : p521_point_copy(r, p);
    }

    ERR_set_mark();
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    EC_POINT *acc = EC_POINT_new(ctx->group);
    if (!bn_ctx || !acc) {
        BN_CTX_free(bn_ctx);
        EC_POINT_free(acc);
        ERR_pop_to_mark();
        return P521_ERR_ALLOC;
    }

    p521_status_t st = P521_OK;
    if (EC_POINT_copy(acc, p->pt) != 1) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    int top_bit = 31;
    while (top_bit > 0 && ((scalar_u32 >> (unsigned int)top_bit) & 1U) == 0U) {
        --top_bit;
    }
    for (int bit = top_bit - 1; bit >= 0; --bit) {
        if (EC_POINT_dbl(ctx->group, acc, acc, bn_ctx) != 1) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }
        if (((scalar_u32 >> (unsigned int)bit) & 1U) != 0U) {
            if (EC_POINT_add(ctx->group, acc, acc, p->pt, bn_ctx) != 1) {
                st = P521_ERR_BACKEND;
                goto cleanup;
            }
        }
    }

    if (EC_POINT_copy(r->pt, acc) != 1) {
        st = P521_ERR_BACKEND;
    }

cleanup:
    ERR_pop_to_mark();
    EC_POINT_clear_free(acc);
    BN_CTX_free(bn_ctx);
    return st;
}

static size_t scalar_bit_length(const p521_scalar_t *s) {
    for (int limb = 8; limb >= 0; --limb) {
        uint64_t v = s->d[limb];
        if (v != 0ULL) {
            size_t bits = (size_t)limb * 64U;
            while (v != 0ULL) {
                ++bits;
                v >>= 1;
            }
            return bits;
        }
    }
    return 0;
}

static uint32_t scalar_extract_window(const p521_scalar_t *s, size_t bit_pos, unsigned int w) {
    size_t limb_idx = bit_pos / 64U;
    if (limb_idx >= 9U) return 0U;
    unsigned int shift = (unsigned int)(bit_pos % 64U);
    uint64_t val = s->d[limb_idx] >> shift;
    if (shift + w > 64U && limb_idx + 1U < 9U) {
        val |= s->d[limb_idx + 1U] << (64U - shift);
    }
    return (uint32_t)(val & ((1U << w) - 1U));
}

p521_status_t p521_point_msm(p521_ctx_t *ctx, p521_point_t *r,
                             const p521_scalar_t *g_scalar,
                             size_t n_terms,
                             const p521_scalar_t *scalars,
                             p521_point_t *const *points) {
    if (!ctx || !r) return P521_ERR_INVALID_ARG;
    if (n_terms > 0 && (!scalars || !points)) return P521_ERR_INVALID_ARG;

    if (n_terms == 0) {
        if (g_scalar && !p521_scalar_is_zero(g_scalar)) {
            return p521_point_mul_gen(ctx, r, g_scalar);
        }
        return p521_point_set_infinity(ctx, r);
    }
    if (n_terms == 1) {
        if (!points[0]) return P521_ERR_INVALID_ARG;
        return p521_point_mul_add(ctx, r, g_scalar, &scalars[0], points[0]);
    }

    size_t max_bits = 0;
    for (size_t i = 0; i < n_terms; ++i) {
        if (!points[i]) return P521_ERR_INVALID_ARG;
        size_t bl = scalar_bit_length(&scalars[i]);
        if (bl > max_bits) max_bits = bl;
    }

    if (max_bits == 0) {
        if (g_scalar && !p521_scalar_is_zero(g_scalar)) {
            return p521_point_mul_gen(ctx, r, g_scalar);
        }
        return p521_point_set_infinity(ctx, r);
    }

    unsigned int w = 4U;
    if (n_terms >= 512U) {
        w = 7U;
    } else if (n_terms >= 96U) {
        w = 6U;
    } else if (n_terms >= 24U) {
        w = 5U;
    }

    /* Signed-digit Pippenger: digits in [-2^(w-1), +2^(w-1)] => only 2^(w-1) buckets */
    uint32_t half = 1U << (w - 1U);
    size_t n_buckets = (size_t)half;
    size_t base_windows = (max_bits + w - 1U) / w;
    size_t n_windows = base_windows + 1U;
    if (n_terms > SIZE_MAX / n_windows) {
        return P521_ERR_INVALID_ARG;
    }

    ERR_set_mark();
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    EC_POINT **buckets = calloc(n_buckets, sizeof(*buckets));
    EC_POINT **neg_pts = calloc(n_terms, sizeof(*neg_pts));
    int8_t *digits = calloc(n_terms * n_windows, sizeof(*digits));
    EC_POINT *acc = EC_POINT_new(ctx->group);
    EC_POINT *running = EC_POINT_new(ctx->group);
    EC_POINT *win_sum = EC_POINT_new(ctx->group);
    EC_POINT *g_term = NULL;
    BIGNUM *g_bn = NULL;

    p521_status_t st = P521_ERR_ALLOC;
    if (!bn_ctx || !buckets || !neg_pts || !digits || !acc || !running || !win_sum) {
        goto cleanup;
    }
    for (size_t b = 0; b < n_buckets; ++b) {
        buckets[b] = EC_POINT_new(ctx->group);
        if (!buckets[b]) goto cleanup;
    }
    if (g_scalar && !p521_scalar_is_zero(g_scalar)) {
        g_term = EC_POINT_new(ctx->group);
        g_bn = scalar_to_secure_bn_marked(ctx, g_scalar);
        if (!g_term || !g_bn) goto cleanup;
    }

    st = P521_ERR_BACKEND;

    size_t top_active_win = 0;
    for (size_t i = 0; i < n_terms; ++i) {
        uint32_t carry = 0U;
        int need_neg = 0;
        int8_t *row = digits + i * n_windows;
        for (size_t win = 0; win < base_windows; ++win) {
            uint32_t raw = scalar_extract_window(&scalars[i], win * w, w) + carry;
            if (raw > half) {
                row[win] = (int8_t)((int32_t)raw - (int32_t)(1U << w));
                carry = 1U;
                if (row[win] < 0) need_neg = 1;
            } else {
                row[win] = (int8_t)raw;
                carry = 0U;
            }
            if (row[win] != 0 && win > top_active_win) top_active_win = win;
        }
        row[base_windows] = (int8_t)carry;
        if (carry != 0U && base_windows > top_active_win) top_active_win = base_windows;

        if (need_neg) {
            neg_pts[i] = EC_POINT_new(ctx->group);
            if (!neg_pts[i]) {
                st = P521_ERR_ALLOC;
                goto cleanup;
            }
            if (EC_POINT_copy(neg_pts[i], points[i]->pt) != 1 ||
                EC_POINT_invert(ctx->group, neg_pts[i], bn_ctx) != 1) {
                goto cleanup;
            }
        }
    }

    if (EC_POINT_set_to_infinity(ctx->group, acc) != 1) {
        goto cleanup;
    }

    size_t active_windows = top_active_win + 1U;
    for (size_t win_rev = 0; win_rev < active_windows; ++win_rev) {
        size_t win = active_windows - 1U - win_rev;
        if (win_rev > 0) {
            for (unsigned int d = 0; d < w; ++d) {
                if (EC_POINT_dbl(ctx->group, acc, acc, bn_ctx) != 1) {
                    goto cleanup;
                }
            }
        }

        for (size_t b = 0; b < n_buckets; ++b) {
            if (EC_POINT_set_to_infinity(ctx->group, buckets[b]) != 1) {
                goto cleanup;
            }
        }

        for (size_t i = 0; i < n_terms; ++i) {
            int8_t d = digits[i * n_windows + win];
            if (d > 0) {
                size_t idx = (size_t)d - 1U;
                if (EC_POINT_add(ctx->group, buckets[idx],
                                 buckets[idx], points[i]->pt, bn_ctx) != 1) {
                    goto cleanup;
                }
            } else if (d < 0) {
                size_t idx = (size_t)(-d) - 1U;
                if (EC_POINT_add(ctx->group, buckets[idx],
                                 buckets[idx], neg_pts[i], bn_ctx) != 1) {
                    goto cleanup;
                }
            }
        }

        if (EC_POINT_set_to_infinity(ctx->group, running) != 1 ||
            EC_POINT_set_to_infinity(ctx->group, win_sum) != 1) {
            goto cleanup;
        }
        int running_inf = 1;
        for (size_t b_rev = 0; b_rev < n_buckets; ++b_rev) {
            EC_POINT *bpt = buckets[n_buckets - 1U - b_rev];
            if (EC_POINT_is_at_infinity(ctx->group, bpt) != 1) {
                if (EC_POINT_add(ctx->group, running, running, bpt, bn_ctx) != 1) {
                    goto cleanup;
                }
                running_inf = 0;
            }
            if (!running_inf) {
                if (EC_POINT_add(ctx->group, win_sum, win_sum, running, bn_ctx) != 1) {
                    goto cleanup;
                }
            }
        }

        if (EC_POINT_add(ctx->group, acc, acc, win_sum, bn_ctx) != 1) {
            goto cleanup;
        }
    }

    if (g_bn) {
        if (EC_POINT_mul(ctx->group, g_term, g_bn, NULL, NULL, bn_ctx) != 1 ||
            EC_POINT_add(ctx->group, acc, acc, g_term, bn_ctx) != 1) {
            goto cleanup;
        }
    }

    if (EC_POINT_copy(r->pt, acc) == 1) {
        st = P521_OK;
    }

cleanup:
    free(digits);
    if (neg_pts) {
        for (size_t i = 0; i < n_terms; ++i) {
            EC_POINT_clear_free(neg_pts[i]);
        }
        free(neg_pts);
    }
    if (buckets) {
        for (size_t b = 0; b < n_buckets; ++b) {
            EC_POINT_clear_free(buckets[b]);
        }
        free(buckets);
    }
    EC_POINT_clear_free(acc);
    EC_POINT_clear_free(running);
    EC_POINT_clear_free(win_sum);
    EC_POINT_clear_free(g_term);
    BN_clear_free(g_bn);
    BN_CTX_free(bn_ctx);
    ERR_pop_to_mark();
    return st;
}
