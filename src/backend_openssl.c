#include "backend.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

/* ============================================================================
 * Constant-Time 9-Limb Field Arithmetic mod p = 2^521 - 1 (NIST P-521)
 *
 * All point and secret scalar multiplications execute purely in branchless,
 * constant-time 9-limb C11 arithmetic using complete Renes-Costello-Batina
 * projective formulas (ePrint 2015/1060). OpenSSL libcrypto is used ONLY for
 * CSPRNG (RAND_bytes), SHAKE256 (EVP_shake256), OPENSSL_cleanse, and
 * CRYPTO_memcmp -- zero OpenSSL BIGNUM or EC_POINT calls ever touch secrets.
 * ============================================================================ */

typedef struct {
    uint64_t d[9];
} fe521_t;

typedef struct {
    fe521_t X;
    fe521_t Y;
    fe521_t Z;
} pt521_proj_t;

/* Immutable once constructed: safe to share concurrently across threads. */
struct p521_ctx {
    /*
     * 4-comb radix-2^16 generator table:
     *   g_comb[j][d] = (d * 2^(16*j)) * G  for j in 0..32, d in 0..15.
     */
    pt521_proj_t g_comb[33][16];
};

struct p521_point {
    pt521_proj_t pt;
};

struct p521_shake_ctx {
    EVP_MD_CTX *md_ctx;
};

#define FE521_MASK58 ((1ULL << 58) - 1ULL)
#define FE521_MASK57 ((1ULL << 57) - 1ULL)

static const fe521_t FE521_ONE = {{
    1ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL
}};

/* 58-bit unsaturated radix constants (limbs 0..7: 58 bits, limb 8: 57 bits; 8*58 + 57 = 521) */
static const fe521_t FE521_B = {{
    0x3451FD46B503F00ULL,
    0x0F7E20F4B0D3C7BULL,
    0x00BD3BB1BF07357ULL,
    0x147B1FA4DEC594BULL,
    0x18EF109E1561939ULL,
    0x26CC57CEE2D2264ULL,
    0x0540EEA2DA725B9ULL,
    0x2687E4A688682DAULL,
    0x051953EB9618E1CULL
}};

static const fe521_t FE521_GX = {{
    0x17E7E31C2E5BD66ULL,
    0x22CF0615A90A6FEULL,
    0x0127A2FFA8DE334ULL,
    0x1DFBF9D64A3F877ULL,
    0x06B4D3DBAA14B5EULL,
    0x14FED487E0A2BD8ULL,
    0x15B4429C6481390ULL,
    0x3A73678FB2D988EULL,
    0x0C6858E06B70404ULL
}};

static const fe521_t FE521_GY = {{
    0x0BE94769FD16650ULL,
    0x31C21A89CB09022ULL,
    0x39013FAD0761353ULL,
    0x2657BD099031542ULL,
    0x3273E662C97EE72ULL,
    0x1E6D11A05EBEF45ULL,
    0x3D1BD998F544495ULL,
    0x3001172297ED0B1ULL,
    0x11839296A789A3BULL
}};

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

#if defined(__SIZEOF_INT128__) && !defined(P521_FORCE_PORTABLE_SCALAR)
__extension__ typedef unsigned __int128 fe_u128_t;

static inline fe_u128_t fe_u128_mul(uint64_t a, uint64_t b) {
    return (fe_u128_t)a * (fe_u128_t)b;
}
static inline fe_u128_t fe_u128_add(fe_u128_t a, fe_u128_t b) {
    return a + b;
}
static inline fe_u128_t fe_u128_add64(fe_u128_t a, uint64_t b) {
    return a + (fe_u128_t)b;
}
static inline uint64_t fe_u128_lo58(fe_u128_t a) {
    return (uint64_t)a & FE521_MASK58;
}
static inline uint64_t fe_u128_lo57(fe_u128_t a) {
    return (uint64_t)a & FE521_MASK57;
}
static inline uint64_t fe_u128_shr58(fe_u128_t a) {
    return (uint64_t)(a >> 58);
}
static inline uint64_t fe_u128_shr57(fe_u128_t a) {
    return (uint64_t)(a >> 57);
}
#else
typedef struct {
    uint64_t lo;
    uint64_t hi;
} fe_u128_t;

static inline fe_u128_t fe_u128_mul(uint64_t a, uint64_t b) {
    uint64_t a_lo = (uint32_t)a, a_hi = a >> 32;
    uint64_t b_lo = (uint32_t)b, b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
    fe_u128_t r;
    r.lo = (p0 & 0xFFFFFFFFULL) | (mid << 32);
    r.hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return r;
}
static inline fe_u128_t fe_u128_add(fe_u128_t a, fe_u128_t b) {
    fe_u128_t r;
    r.lo = a.lo + b.lo;
    uint64_t c = ((a.lo & b.lo) | ((a.lo | b.lo) & ~r.lo)) >> 63;
    r.hi = a.hi + b.hi + c;
    return r;
}
static inline fe_u128_t fe_u128_add64(fe_u128_t a, uint64_t b) {
    fe_u128_t r;
    r.lo = a.lo + b;
    uint64_t c = ((a.lo & b) | ((a.lo | b) & ~r.lo)) >> 63;
    r.hi = a.hi + c;
    return r;
}
static inline uint64_t fe_u128_lo58(fe_u128_t a) {
    return a.lo & FE521_MASK58;
}
static inline uint64_t fe_u128_lo57(fe_u128_t a) {
    return a.lo & FE521_MASK57;
}
static inline uint64_t fe_u128_shr58(fe_u128_t a) {
    return (a.lo >> 58) | (a.hi << 6);
}
static inline uint64_t fe_u128_shr57(fe_u128_t a) {
    return (a.lo >> 57) | (a.hi << 7);
}
#endif

static inline void fe521_weak_reduce(fe521_t *a) {
    uint64_t c = a->d[0] >> 58; a->d[0] &= FE521_MASK58;
    a->d[1] += c; c = a->d[1] >> 58; a->d[1] &= FE521_MASK58;
    a->d[2] += c; c = a->d[2] >> 58; a->d[2] &= FE521_MASK58;
    a->d[3] += c; c = a->d[3] >> 58; a->d[3] &= FE521_MASK58;
    a->d[4] += c; c = a->d[4] >> 58; a->d[4] &= FE521_MASK58;
    a->d[5] += c; c = a->d[5] >> 58; a->d[5] &= FE521_MASK58;
    a->d[6] += c; c = a->d[6] >> 58; a->d[6] &= FE521_MASK58;
    a->d[7] += c; c = a->d[7] >> 58; a->d[7] &= FE521_MASK58;
    a->d[8] += c; c = a->d[8] >> 57; a->d[8] &= FE521_MASK57;
    a->d[0] += c; c = a->d[0] >> 58; a->d[0] &= FE521_MASK58;
    a->d[1] += c;
}

static void fe521_freeze(fe521_t *a) {
    fe521_weak_reduce(a);
    fe521_weak_reduce(a);
    uint64_t all_ones = a->d[8] | ~FE521_MASK57;
    for (size_t i = 0; i < 8; ++i) {
        all_ones &= (a->d[i] | ~FE521_MASK58);
    }
    uint64_t not_p_mask = ~ct_eq_mask_u64(all_ones, 0xFFFFFFFFFFFFFFFFULL);
    for (size_t i = 0; i < 9; ++i) {
        a->d[i] &= not_p_mask;
    }
}

static inline void fe521_add(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    for (size_t i = 0; i < 9; ++i) {
        r->d[i] = a->d[i] + b->d[i];
    }
    fe521_weak_reduce(r);
}

static inline void fe521_neg(fe521_t *r, const fe521_t *a) {
    for (size_t i = 0; i < 8; ++i) {
        r->d[i] = (4ULL * FE521_MASK58) - a->d[i];
    }
    r->d[8] = (4ULL * FE521_MASK57) - a->d[8];
    fe521_weak_reduce(r);
}

static inline void fe521_sub(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    for (size_t i = 0; i < 8; ++i) {
        r->d[i] = (4ULL * FE521_MASK58) + a->d[i] - b->d[i];
    }
    r->d[8] = (4ULL * FE521_MASK57) + a->d[8] - b->d[8];
    fe521_weak_reduce(r);
}

static void fe521_mul(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    const uint64_t *ad = a->d;
    const uint64_t *bd = b->d;
    uint64_t b1_2 = bd[1] << 1, b2_2 = bd[2] << 1, b3_2 = bd[3] << 1, b4_2 = bd[4] << 1;
    uint64_t b5_2 = bd[5] << 1, b6_2 = bd[6] << 1, b7_2 = bd[7] << 1, b8_2 = bd[8] << 1;

    fe_u128_t t0 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[0]), fe_u128_mul(ad[1], b8_2)),
                                           fe_u128_add(fe_u128_mul(ad[2], b7_2), fe_u128_mul(ad[3], b6_2))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], b5_2), fe_u128_mul(ad[5], b4_2)),
                                           fe_u128_add(fe_u128_mul(ad[6], b3_2),
                                                       fe_u128_add(fe_u128_mul(ad[7], b2_2), fe_u128_mul(ad[8], b1_2)))));
    fe_u128_t t1 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[1]), fe_u128_mul(ad[1], bd[0])),
                                           fe_u128_add(fe_u128_mul(ad[2], b8_2), fe_u128_mul(ad[3], b7_2))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], b6_2), fe_u128_mul(ad[5], b5_2)),
                                           fe_u128_add(fe_u128_mul(ad[6], b4_2),
                                                       fe_u128_add(fe_u128_mul(ad[7], b3_2), fe_u128_mul(ad[8], b2_2)))));
    fe_u128_t t2 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[2]), fe_u128_mul(ad[1], bd[1])),
                                           fe_u128_add(fe_u128_mul(ad[2], bd[0]), fe_u128_mul(ad[3], b8_2))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], b7_2), fe_u128_mul(ad[5], b6_2)),
                                           fe_u128_add(fe_u128_mul(ad[6], b5_2),
                                                       fe_u128_add(fe_u128_mul(ad[7], b4_2), fe_u128_mul(ad[8], b3_2)))));
    fe_u128_t t3 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[3]), fe_u128_mul(ad[1], bd[2])),
                                           fe_u128_add(fe_u128_mul(ad[2], bd[1]), fe_u128_mul(ad[3], bd[0]))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], b8_2), fe_u128_mul(ad[5], b7_2)),
                                           fe_u128_add(fe_u128_mul(ad[6], b6_2),
                                                       fe_u128_add(fe_u128_mul(ad[7], b5_2), fe_u128_mul(ad[8], b4_2)))));
    fe_u128_t t4 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[4]), fe_u128_mul(ad[1], bd[3])),
                                           fe_u128_add(fe_u128_mul(ad[2], bd[2]), fe_u128_mul(ad[3], bd[1]))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], bd[0]), fe_u128_mul(ad[5], b8_2)),
                                           fe_u128_add(fe_u128_mul(ad[6], b7_2),
                                                       fe_u128_add(fe_u128_mul(ad[7], b6_2), fe_u128_mul(ad[8], b5_2)))));
    fe_u128_t t5 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[5]), fe_u128_mul(ad[1], bd[4])),
                                           fe_u128_add(fe_u128_mul(ad[2], bd[3]), fe_u128_mul(ad[3], bd[2]))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], bd[1]), fe_u128_mul(ad[5], bd[0])),
                                           fe_u128_add(fe_u128_mul(ad[6], b8_2),
                                                       fe_u128_add(fe_u128_mul(ad[7], b7_2), fe_u128_mul(ad[8], b6_2)))));
    fe_u128_t t6 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[6]), fe_u128_mul(ad[1], bd[5])),
                                           fe_u128_add(fe_u128_mul(ad[2], bd[4]), fe_u128_mul(ad[3], bd[3]))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], bd[2]), fe_u128_mul(ad[5], bd[1])),
                                           fe_u128_add(fe_u128_mul(ad[6], bd[0]),
                                                       fe_u128_add(fe_u128_mul(ad[7], b8_2), fe_u128_mul(ad[8], b7_2)))));
    fe_u128_t t7 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[7]), fe_u128_mul(ad[1], bd[6])),
                                           fe_u128_add(fe_u128_mul(ad[2], bd[5]), fe_u128_mul(ad[3], bd[4]))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], bd[3]), fe_u128_mul(ad[5], bd[2])),
                                           fe_u128_add(fe_u128_mul(ad[6], bd[1]),
                                                       fe_u128_add(fe_u128_mul(ad[7], bd[0]), fe_u128_mul(ad[8], b8_2)))));
    fe_u128_t t8 = fe_u128_add(fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], bd[8]), fe_u128_mul(ad[1], bd[7])),
                                           fe_u128_add(fe_u128_mul(ad[2], bd[6]), fe_u128_mul(ad[3], bd[5]))),
                               fe_u128_add(fe_u128_add(fe_u128_mul(ad[4], bd[4]), fe_u128_mul(ad[5], bd[3])),
                                           fe_u128_add(fe_u128_mul(ad[6], bd[2]),
                                                       fe_u128_add(fe_u128_mul(ad[7], bd[1]), fe_u128_mul(ad[8], bd[0])))));

    uint64_t c;
    c = fe_u128_shr58(t0); r->d[0] = fe_u128_lo58(t0);
    t1 = fe_u128_add64(t1, c); c = fe_u128_shr58(t1); r->d[1] = fe_u128_lo58(t1);
    t2 = fe_u128_add64(t2, c); c = fe_u128_shr58(t2); r->d[2] = fe_u128_lo58(t2);
    t3 = fe_u128_add64(t3, c); c = fe_u128_shr58(t3); r->d[3] = fe_u128_lo58(t3);
    t4 = fe_u128_add64(t4, c); c = fe_u128_shr58(t4); r->d[4] = fe_u128_lo58(t4);
    t5 = fe_u128_add64(t5, c); c = fe_u128_shr58(t5); r->d[5] = fe_u128_lo58(t5);
    t6 = fe_u128_add64(t6, c); c = fe_u128_shr58(t6); r->d[6] = fe_u128_lo58(t6);
    t7 = fe_u128_add64(t7, c); c = fe_u128_shr58(t7); r->d[7] = fe_u128_lo58(t7);
    t8 = fe_u128_add64(t8, c); c = fe_u128_shr57(t8); r->d[8] = fe_u128_lo57(t8);
    r->d[0] += c; c = r->d[0] >> 58; r->d[0] &= FE521_MASK58;
    r->d[1] += c;
}

static void fe521_sqr(fe521_t *r, const fe521_t *a) {
    const uint64_t *ad = a->d;
    uint64_t a0_2 = ad[0] << 1, a1_2 = ad[1] << 1, a2_2 = ad[2] << 1, a3_2 = ad[3] << 1;
    uint64_t a5_2 = ad[5] << 1, a6_2 = ad[6] << 1, a7_2 = ad[7] << 1, a8_2 = ad[8] << 1;
    uint64_t a5_4 = ad[5] << 2, a6_4 = ad[6] << 2, a7_4 = ad[7] << 2, a8_4 = ad[8] << 2;

    fe_u128_t t0 = fe_u128_add(fe_u128_add(fe_u128_mul(ad[0], ad[0]), fe_u128_mul(ad[1], a8_4)),
                               fe_u128_add(fe_u128_mul(ad[2], a7_4),
                                           fe_u128_add(fe_u128_mul(ad[3], a6_4), fe_u128_mul(ad[4], a5_4))));
    fe_u128_t t1 = fe_u128_add(fe_u128_add(fe_u128_mul(a0_2, ad[1]), fe_u128_mul(ad[2], a8_4)),
                               fe_u128_add(fe_u128_mul(ad[3], a7_4),
                                           fe_u128_add(fe_u128_mul(ad[4], a6_4), fe_u128_mul(a5_2, ad[5]))));
    fe_u128_t t2 = fe_u128_add(fe_u128_add(fe_u128_mul(a0_2, ad[2]), fe_u128_mul(ad[1], ad[1])),
                               fe_u128_add(fe_u128_mul(ad[3], a8_4),
                                           fe_u128_add(fe_u128_mul(ad[4], a7_4), fe_u128_mul(ad[5], a6_4))));
    fe_u128_t t3 = fe_u128_add(fe_u128_add(fe_u128_mul(a0_2, ad[3]), fe_u128_mul(a1_2, ad[2])),
                               fe_u128_add(fe_u128_mul(ad[4], a8_4),
                                           fe_u128_add(fe_u128_mul(ad[5], a7_4), fe_u128_mul(a6_2, ad[6]))));
    fe_u128_t t4 = fe_u128_add(fe_u128_add(fe_u128_mul(a0_2, ad[4]), fe_u128_mul(a1_2, ad[3])),
                               fe_u128_add(fe_u128_mul(ad[2], ad[2]),
                                           fe_u128_add(fe_u128_mul(ad[5], a8_4), fe_u128_mul(ad[6], a7_4))));
    fe_u128_t t5 = fe_u128_add(fe_u128_add(fe_u128_mul(a0_2, ad[5]), fe_u128_mul(a1_2, ad[4])),
                               fe_u128_add(fe_u128_mul(a2_2, ad[3]),
                                           fe_u128_add(fe_u128_mul(ad[6], a8_4), fe_u128_mul(a7_2, ad[7]))));
    fe_u128_t t6 = fe_u128_add(fe_u128_add(fe_u128_mul(a0_2, ad[6]), fe_u128_mul(a1_2, ad[5])),
                               fe_u128_add(fe_u128_mul(a2_2, ad[4]),
                                           fe_u128_add(fe_u128_mul(ad[3], ad[3]), fe_u128_mul(ad[7], a8_4))));
    fe_u128_t t7 = fe_u128_add(fe_u128_add(fe_u128_mul(a0_2, ad[7]), fe_u128_mul(a1_2, ad[6])),
                               fe_u128_add(fe_u128_mul(a2_2, ad[5]),
                                           fe_u128_add(fe_u128_mul(a3_2, ad[4]), fe_u128_mul(a8_2, ad[8]))));
    fe_u128_t t8 = fe_u128_add(fe_u128_add(fe_u128_mul(a0_2, ad[8]), fe_u128_mul(a1_2, ad[7])),
                               fe_u128_add(fe_u128_mul(a2_2, ad[6]),
                                           fe_u128_add(fe_u128_mul(a3_2, ad[5]), fe_u128_mul(ad[4], ad[4]))));

    uint64_t c;
    c = fe_u128_shr58(t0); r->d[0] = fe_u128_lo58(t0);
    t1 = fe_u128_add64(t1, c); c = fe_u128_shr58(t1); r->d[1] = fe_u128_lo58(t1);
    t2 = fe_u128_add64(t2, c); c = fe_u128_shr58(t2); r->d[2] = fe_u128_lo58(t2);
    t3 = fe_u128_add64(t3, c); c = fe_u128_shr58(t3); r->d[3] = fe_u128_lo58(t3);
    t4 = fe_u128_add64(t4, c); c = fe_u128_shr58(t4); r->d[4] = fe_u128_lo58(t4);
    t5 = fe_u128_add64(t5, c); c = fe_u128_shr58(t5); r->d[5] = fe_u128_lo58(t5);
    t6 = fe_u128_add64(t6, c); c = fe_u128_shr58(t6); r->d[6] = fe_u128_lo58(t6);
    t7 = fe_u128_add64(t7, c); c = fe_u128_shr58(t7); r->d[7] = fe_u128_lo58(t7);
    t8 = fe_u128_add64(t8, c); c = fe_u128_shr57(t8); r->d[8] = fe_u128_lo57(t8);
    r->d[0] += c; c = r->d[0] >> 58; r->d[0] &= FE521_MASK58;
    r->d[1] += c;
}

static void fe521_sqr_n(fe521_t *r, const fe521_t *a, size_t n) {
    *r = *a;
    for (size_t i = 0; i < n; ++i) {
        fe521_sqr(r, r);
    }
}

/* Constant-time inversion z^(p - 2) = z^(2^521 - 3) mod (2^521 - 1) */
static void fe521_inv_ct(fe521_t *r, const fe521_t *z) {
    fe521_t z2, z4, z8, z16, z32, z64, z128, z256, z512, t;
    fe521_sqr_n(&t, z, 1);       fe521_mul(&z2, &t, z);
    fe521_sqr_n(&t, &z2, 2);     fe521_mul(&z4, &t, &z2);
    fe521_sqr_n(&t, &z4, 4);     fe521_mul(&z8, &t, &z4);
    fe521_sqr_n(&t, &z8, 8);     fe521_mul(&z16, &t, &z8);
    fe521_sqr_n(&t, &z16, 16);   fe521_mul(&z32, &t, &z16);
    fe521_sqr_n(&t, &z32, 32);   fe521_mul(&z64, &t, &z32);
    fe521_sqr_n(&t, &z64, 64);   fe521_mul(&z128, &t, &z64);
    fe521_sqr_n(&t, &z128, 128); fe521_mul(&z256, &t, &z128);
    fe521_sqr_n(&t, &z256, 256); fe521_mul(&z512, &t, &z256);
    fe521_sqr_n(&t, &z512, 4);   fe521_mul(&t, &t, &z4);
    fe521_sqr_n(&t, &t, 2);      fe521_mul(&t, &t, &z2);
    fe521_sqr_n(&t, &t, 1);      fe521_mul(&t, &t, z);
    fe521_sqr_n(&t, &t, 2);      fe521_mul(r, &t, z);
}

static void fe521_from_bytes(fe521_t *out, const uint8_t in[P521_XONLY_PUBKEY_SIZE]) {
    uint64_t w[9];
    for (size_t i = 0; i < 8; ++i) {
        const uint8_t *b = in + (P521_XONLY_PUBKEY_SIZE - 8U * (i + 1U));
        w[i] = ((uint64_t)b[0] << 56) | ((uint64_t)b[1] << 48) |
               ((uint64_t)b[2] << 40) | ((uint64_t)b[3] << 32) |
               ((uint64_t)b[4] << 24) | ((uint64_t)b[5] << 16) |
               ((uint64_t)b[6] << 8)  | ((uint64_t)b[7]);
    }
    w[8] = (((uint64_t)in[0] << 8) | (uint64_t)in[1]) & 0x1FFULL;

    out->d[0] =  w[0]                       & FE521_MASK58;
    out->d[1] = ((w[0] >> 58) | (w[1] <<  6)) & FE521_MASK58;
    out->d[2] = ((w[1] >> 52) | (w[2] << 12)) & FE521_MASK58;
    out->d[3] = ((w[2] >> 46) | (w[3] << 18)) & FE521_MASK58;
    out->d[4] = ((w[3] >> 40) | (w[4] << 24)) & FE521_MASK58;
    out->d[5] = ((w[4] >> 34) | (w[5] << 30)) & FE521_MASK58;
    out->d[6] = ((w[5] >> 28) | (w[6] << 36)) & FE521_MASK58;
    out->d[7] = ((w[6] >> 22) | (w[7] << 42)) & FE521_MASK58;
    out->d[8] = ((w[7] >> 16) | (w[8] << 48)) & FE521_MASK57;
    p521_backend_memzero(w, sizeof(w));
}

static void fe521_to_bytes(uint8_t out[P521_XONLY_PUBKEY_SIZE], const fe521_t *a) {
    fe521_t f = *a;
    fe521_freeze(&f);

    uint64_t w[9];
    w[0] =  f.d[0]        | (f.d[1] << 58);
    w[1] = (f.d[1] >>  6) | (f.d[2] << 52);
    w[2] = (f.d[2] >> 12) | (f.d[3] << 46);
    w[3] = (f.d[3] >> 18) | (f.d[4] << 40);
    w[4] = (f.d[4] >> 24) | (f.d[5] << 34);
    w[5] = (f.d[5] >> 30) | (f.d[6] << 28);
    w[6] = (f.d[6] >> 36) | (f.d[7] << 22);
    w[7] = (f.d[7] >> 42) | (f.d[8] << 16);
    w[8] = (f.d[8] >> 48);

    out[0] = (uint8_t)(w[8] >> 8);
    out[1] = (uint8_t)(w[8]);
    for (size_t i = 0; i < 8; ++i) {
        uint8_t *b = out + (P521_XONLY_PUBKEY_SIZE - 8U * (i + 1U));
        uint64_t v = w[i];
        b[0] = (uint8_t)(v >> 56);
        b[1] = (uint8_t)(v >> 48);
        b[2] = (uint8_t)(v >> 40);
        b[3] = (uint8_t)(v >> 32);
        b[4] = (uint8_t)(v >> 24);
        b[5] = (uint8_t)(v >> 16);
        b[6] = (uint8_t)(v >> 8);
        b[7] = (uint8_t)(v);
    }
    p521_backend_memzero(&f, sizeof(f));
    p521_backend_memzero(w, sizeof(w));
}

static uint64_t fe521_equal_mask(const fe521_t *a, const fe521_t *b) {
    fe521_t fa = *a, fb = *b;
    fe521_freeze(&fa);
    fe521_freeze(&fb);
    uint64_t diff = 0;
    for (size_t i = 0; i < 9; ++i) {
        diff |= fa.d[i] ^ fb.d[i];
    }
    p521_backend_memzero(&fa, sizeof(fa));
    p521_backend_memzero(&fb, sizeof(fb));
    return ct_eq_mask_u64(diff, 0ULL);
}

static uint64_t fe521_is_zero_mask(const fe521_t *a) {
    fe521_t fa = *a;
    fe521_freeze(&fa);
    uint64_t acc = 0;
    for (size_t i = 0; i < 9; ++i) {
        acc |= fa.d[i];
    }
    p521_backend_memzero(&fa, sizeof(fa));
    return ct_eq_mask_u64(acc, 0ULL);
}

/* ============================================================================
 * Complete Constant-Time Projective Formulas (Renes-Costello-Batina 2015/1060)
 * ============================================================================ */

static void pt521_set_inf(pt521_proj_t *p) {
    memset(p, 0, sizeof(*p));
    p->Y.d[0] = 1ULL;
}

/* RCB Algorithm 4: complete homogeneous addition for y^2 = x^3 - 3*x + B */
static void pt521_rcb_add(pt521_proj_t *r, const pt521_proj_t *p1, const pt521_proj_t *p2) {
    fe521_t t0, t1, t2, t3, t4, X3, Y3, Z3;

    fe521_mul(&t0, &p1->X, &p2->X);
    fe521_mul(&t1, &p1->Y, &p2->Y);
    fe521_mul(&t2, &p1->Z, &p2->Z);

    fe521_add(&t3, &p1->X, &p1->Y);
    fe521_add(&t4, &p2->X, &p2->Y);
    fe521_mul(&t3, &t3, &t4);
    fe521_add(&t4, &t0, &t1);
    fe521_sub(&t3, &t3, &t4);

    fe521_add(&t4, &p1->Y, &p1->Z);
    fe521_add(&X3, &p2->Y, &p2->Z);
    fe521_mul(&t4, &t4, &X3);
    fe521_add(&X3, &t1, &t2);
    fe521_sub(&t4, &t4, &X3);

    fe521_add(&X3, &p1->X, &p1->Z);
    fe521_add(&Y3, &p2->X, &p2->Z);
    fe521_mul(&X3, &X3, &Y3);
    fe521_add(&Y3, &t0, &t2);
    fe521_sub(&Y3, &X3, &Y3);

    fe521_mul(&Z3, &FE521_B, &t2);
    fe521_sub(&X3, &Y3, &Z3);
    fe521_add(&Z3, &X3, &X3);
    fe521_add(&X3, &X3, &Z3);
    fe521_sub(&Z3, &t1, &X3);
    fe521_add(&X3, &t1, &X3);

    fe521_mul(&Y3, &FE521_B, &Y3);
    fe521_add(&t1, &t2, &t2);
    fe521_add(&t2, &t1, &t2);
    fe521_sub(&Y3, &Y3, &t2);
    fe521_sub(&Y3, &Y3, &t0);
    fe521_add(&t1, &Y3, &Y3);
    fe521_add(&Y3, &t1, &Y3);

    fe521_add(&t1, &t0, &t0);
    fe521_add(&t0, &t1, &t0);
    fe521_sub(&t0, &t0, &t2);

    fe521_mul(&t1, &t4, &Y3);
    fe521_mul(&t2, &t0, &Y3);
    fe521_mul(&Y3, &X3, &Z3);
    fe521_add(&Y3, &Y3, &t2);
    fe521_mul(&X3, &t3, &X3);
    fe521_sub(&X3, &X3, &t1);
    fe521_mul(&Z3, &t4, &Z3);
    fe521_mul(&t1, &t3, &t0);
    fe521_add(&Z3, &Z3, &t1);

    r->X = X3;
    r->Y = Y3;
    r->Z = Z3;
}

/* RCB Algorithm 6: complete homogeneous doubling for y^2 = x^3 - 3*x + B */
static void pt521_rcb_dbl(pt521_proj_t *r, const pt521_proj_t *p1) {
    fe521_t t0, t1, t2, t3, X3, Y3, Z3;

    fe521_sqr(&t0, &p1->X);
    fe521_sqr(&t1, &p1->Y);
    fe521_sqr(&t2, &p1->Z);
    fe521_mul(&t3, &p1->X, &p1->Y);
    fe521_add(&t3, &t3, &t3);
    fe521_mul(&Z3, &p1->X, &p1->Z);
    fe521_add(&Z3, &Z3, &Z3);

    fe521_mul(&Y3, &FE521_B, &t2);
    fe521_sub(&Y3, &Y3, &Z3);
    fe521_add(&X3, &Y3, &Y3);
    fe521_add(&Y3, &X3, &Y3);
    fe521_sub(&X3, &t1, &Y3);
    fe521_add(&Y3, &t1, &Y3);
    fe521_mul(&Y3, &X3, &Y3);
    fe521_mul(&X3, &X3, &t3);

    fe521_add(&t3, &t2, &t2);
    fe521_add(&t2, &t2, &t3);
    fe521_mul(&Z3, &FE521_B, &Z3);
    fe521_sub(&Z3, &Z3, &t2);
    fe521_sub(&Z3, &Z3, &t0);
    fe521_add(&t3, &Z3, &Z3);
    fe521_add(&Z3, &Z3, &t3);

    fe521_add(&t3, &t0, &t0);
    fe521_add(&t0, &t3, &t0);
    fe521_sub(&t0, &t0, &t2);
    fe521_mul(&t0, &t0, &Z3);
    fe521_add(&Y3, &Y3, &t0);

    fe521_mul(&t0, &p1->Y, &p1->Z);
    fe521_add(&t0, &t0, &t0);
    fe521_mul(&Z3, &t0, &Z3);
    fe521_sub(&X3, &X3, &Z3);
    fe521_mul(&Z3, &t0, &t1);
    fe521_add(&Z3, &Z3, &Z3);
    fe521_add(&Z3, &Z3, &Z3);

    r->X = X3;
    r->Y = Y3;
    r->Z = Z3;
}

/* Constant-time 16-entry projective point table lookup (touches all 16 entries) */
static void pt521_select_16_ct(pt521_proj_t *out,
                               const pt521_proj_t table[16],
                               uint64_t idx) {
    pt521_proj_t acc;
    memset(&acc, 0, sizeof(acc));
    for (uint64_t k = 0; k < 16ULL; ++k) {
        uint64_t mask = ct_eq_mask_u64(k, idx);
        for (size_t i = 0; i < 9; ++i) {
            acc.X.d[i] |= table[k].X.d[i] & mask;
            acc.Y.d[i] |= table[k].Y.d[i] & mask;
            acc.Z.d[i] |= table[k].Z.d[i] & mask;
        }
    }
    *out = acc;
}

/* ============================================================================
 * Context
 * ============================================================================ */

p521_ctx_t *p521_backend_ctx_create(void) {
    p521_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;

    pt521_proj_t base;
    base.X = FE521_GX;
    base.Y = FE521_GY;
    base.Z = FE521_ONE;

    for (size_t j = 0; j < 33U; ++j) {
        pt521_set_inf(&ctx->g_comb[j][0]);
        ctx->g_comb[j][1] = base;
        pt521_rcb_dbl(&ctx->g_comb[j][2], &base);
        for (size_t d = 3; d < 16U; ++d) {
            pt521_rcb_add(&ctx->g_comb[j][d], &ctx->g_comb[j][d - 1U], &base);
        }
        for (int b = 0; b < 16; ++b) {
            pt521_rcb_dbl(&base, &base);
        }
    }
    return ctx;
}

void p521_backend_ctx_destroy(p521_ctx_t *ctx) {
    if (!ctx) return;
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
        EVP_MD_CTX_free(s->md_ctx);
        ERR_pop_to_mark();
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
        EVP_MD_CTX_free(s->md_ctx);
        ERR_pop_to_mark();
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

#if defined(P521_INTERNAL_TESTING)
static _Thread_local size_t point_alloc_countdown;

void p521_test_fail_nth_point_alloc(size_t n) {
    point_alloc_countdown = n;
}
#endif

p521_point_t *p521_point_new(p521_ctx_t *ctx) {
    if (!ctx) return NULL;
#if defined(P521_INTERNAL_TESTING)
    if (point_alloc_countdown && --point_alloc_countdown == 0) return NULL;
#endif
    p521_point_t *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    pt521_set_inf(&p->pt);
    return p;
}

void p521_point_free(p521_point_t *p) {
    if (!p) return;
    p521_backend_memzero(p, sizeof(*p));
    free(p);
}

p521_status_t p521_point_set_infinity(p521_ctx_t *ctx, p521_point_t *p) {
    if (!ctx || !p) return P521_ERR_INVALID_ARG;
    pt521_set_inf(&p->pt);
    return P521_OK;
}

p521_status_t p521_point_set_generator(p521_ctx_t *ctx, p521_point_t *p) {
    if (!ctx || !p) return P521_ERR_INVALID_ARG;
    p->pt.X = FE521_GX;
    p->pt.Y = FE521_GY;
    p->pt.Z = FE521_ONE;
    return P521_OK;
}

int p521_point_is_infinity(p521_ctx_t *ctx, const p521_point_t *p) {
    if (!ctx || !p) return 1;
    return (int)(fe521_is_zero_mask(&p->pt.Z) & 1ULL);
}

p521_status_t p521_point_copy(p521_point_t *dst, const p521_point_t *src) {
    if (!dst || !src) return P521_ERR_INVALID_ARG;
    dst->pt = src->pt;
    return P521_OK;
}

int p521_point_equal(p521_ctx_t *ctx, const p521_point_t *a, const p521_point_t *b) {
    if (!ctx || !a || !b) return 0;
    uint64_t az = fe521_is_zero_mask(&a->pt.Z);
    uint64_t bz = fe521_is_zero_mask(&b->pt.Z);
    fe521_t x1z2, x2z1, y1z2, y2z1;
    fe521_mul(&x1z2, &a->pt.X, &b->pt.Z);
    fe521_mul(&x2z1, &b->pt.X, &a->pt.Z);
    fe521_mul(&y1z2, &a->pt.Y, &b->pt.Z);
    fe521_mul(&y2z1, &b->pt.Y, &a->pt.Z);
    uint64_t xy_eq = fe521_equal_mask(&x1z2, &x2z1) & fe521_equal_mask(&y1z2, &y2z1);
    uint64_t eq = (az & bz) | (~(az | bz) & xy_eq);
    p521_backend_memzero(&x1z2, sizeof(x1z2));
    p521_backend_memzero(&x2z1, sizeof(x2z1));
    p521_backend_memzero(&y1z2, sizeof(y1z2));
    p521_backend_memzero(&y2z1, sizeof(y2z1));
    return (int)(eq & 1ULL);
}

int p521_fe_is_canonical(p521_ctx_t *ctx, const uint8_t x[P521_XONLY_PUBKEY_SIZE]) {
    if (!ctx || !x) return 0;
    uint8_t top_bad = (uint8_t)(x[0] & 0xFEU);
    uint8_t all_ff  = (uint8_t)(x[0] | 0xFEU);
    for (size_t i = 1; i < P521_XONLY_PUBKEY_SIZE; ++i) {
        all_ff = (uint8_t)(all_ff & x[i]);
    }
    return (top_bad == 0U) && (all_ff != 0xFFU);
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
    fe521_sqr(&x2, &x);
    fe521_mul(&x3, &x2, &x);
    fe521_add(&three_x, &x, &x);
    fe521_add(&three_x, &three_x, &x);
    fe521_sub(&rhs, &x3, &three_x);
    fe521_add(&rhs, &rhs, &FE521_B);

    fe521_sqr_n(&y, &rhs, 519U);
    fe521_sqr(&y2, &y);
    if (!fe521_equal_mask(&y2, &rhs)) {
        return P521_ERR_INVALID_POINT;
    }

    fe521_freeze(&y);
    int want_odd = (in[0] == 0x03U) ? 1 : 0;
    if (fe521_is_zero_mask(&y) && want_odd) {
        return P521_ERR_INVALID_POINT;
    }
    if ((int)(y.d[0] & 1ULL) != want_odd) {
        fe521_neg(&y, &y);
        fe521_freeze(&y);
    }

    out->pt.X = x;
    out->pt.Y = y;
    out->pt.Z = FE521_ONE;
    return P521_OK;
}

p521_status_t p521_point_to_compressed(p521_ctx_t *ctx, uint8_t out[P521_PUBKEY_SIZE],
                                       const p521_point_t *p) {
    if (!ctx || !out || !p) return P521_ERR_INVALID_ARG;
    if (fe521_is_zero_mask(&p->pt.Z)) return P521_ERR_INVALID_POINT;

    fe521_t zi, x, y;
    fe521_inv_ct(&zi, &p->pt.Z);
    fe521_mul(&x, &p->pt.X, &zi);
    fe521_mul(&y, &p->pt.Y, &zi);
    fe521_freeze(&y);

    out[0] = (uint8_t)(0x02U | (uint8_t)(y.d[0] & 1ULL));
    fe521_to_bytes(out + 1, &x);

    p521_backend_memzero(&zi, sizeof(zi));
    p521_backend_memzero(&x, sizeof(x));
    p521_backend_memzero(&y, sizeof(y));
    return P521_OK;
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
        *y_parity = (int)(comp[0] & 1U);
    }
    p521_backend_memzero(comp, sizeof(comp));
    return P521_OK;
}

int p521_point_has_odd_y(p521_ctx_t *ctx, const p521_point_t *p) {
    if (!ctx || !p) return -1;
    if (fe521_is_zero_mask(&p->pt.Z)) return -1;
    fe521_t zi, y;
    fe521_inv_ct(&zi, &p->pt.Z);
    fe521_mul(&y, &p->pt.Y, &zi);
    fe521_freeze(&y);
    int odd = (int)(y.d[0] & 1ULL);
    p521_backend_memzero(&zi, sizeof(zi));
    p521_backend_memzero(&y, sizeof(y));
    return odd;
}

p521_status_t p521_point_add(p521_ctx_t *ctx, p521_point_t *r,
                             const p521_point_t *a, const p521_point_t *b) {
    if (!ctx || !r || !a || !b) return P521_ERR_INVALID_ARG;
    pt521_rcb_add(&r->pt, &a->pt, &b->pt);
    return P521_OK;
}

p521_status_t p521_point_neg(p521_ctx_t *ctx, p521_point_t *r, const p521_point_t *a) {
    if (!ctx || !r || !a) return P521_ERR_INVALID_ARG;
    pt521_proj_t tmp = a->pt;
    fe521_neg(&tmp.Y, &tmp.Y);
    r->pt = tmp;
    p521_backend_memzero(&tmp, sizeof(tmp));
    return P521_OK;
}

p521_status_t p521_point_mul_gen(p521_ctx_t *ctx, p521_point_t *r, const p521_scalar_t *k) {
    if (!ctx || !r || !k) return P521_ERR_INVALID_ARG;

    pt521_proj_t acc, sel;
    pt521_set_inf(&acc);
    for (int s = 3; s >= 0; --s) {
        if (s < 3) {
            pt521_rcb_dbl(&acc, &acc);
            pt521_rcb_dbl(&acc, &acc);
            pt521_rcb_dbl(&acc, &acc);
            pt521_rcb_dbl(&acc, &acc);
        }
        unsigned int s_shift = (unsigned int)s * 4U;
        for (size_t j = 0; j < 33U; ++j) {
            size_t limb_idx = j >> 2;
            unsigned int shift = (unsigned int)((j & 3U) * 16U) + s_shift;
            uint64_t nib = (k->d[limb_idx] >> shift) & 0xFULL;
            pt521_select_16_ct(&sel, ctx->g_comb[j], nib);
            pt521_rcb_add(&acc, &acc, &sel);
        }
    }

    r->pt = acc;
    p521_backend_memzero(&acc, sizeof(acc));
    p521_backend_memzero(&sel, sizeof(sel));
    return P521_OK;
}

p521_status_t p521_point_mul(p521_ctx_t *ctx, p521_point_t *r,
                             const p521_scalar_t *k, const p521_point_t *p) {
    if (!ctx || !r || !k || !p) return P521_ERR_INVALID_ARG;

    pt521_proj_t table[16];
    pt521_set_inf(&table[0]);
    table[1] = p->pt;
    pt521_rcb_dbl(&table[2], &table[1]);
    for (size_t d = 3; d < 16U; ++d) {
        pt521_rcb_add(&table[d], &table[d - 1U], &table[1]);
    }

    pt521_proj_t acc, sel;
    pt521_set_inf(&acc);
    for (size_t w_rev = 0; w_rev < 131U; ++w_rev) {
        size_t win = 130U - w_rev;
        if (w_rev > 0) {
            pt521_rcb_dbl(&acc, &acc);
            pt521_rcb_dbl(&acc, &acc);
            pt521_rcb_dbl(&acc, &acc);
            pt521_rcb_dbl(&acc, &acc);
        }
        uint64_t nib = (k->d[win >> 4] >> ((win & 15U) * 4U)) & 0xFULL;
        pt521_select_16_ct(&sel, table, nib);
        pt521_rcb_add(&acc, &acc, &sel);
    }

    r->pt = acc;
    p521_backend_memzero(table, sizeof(table));
    p521_backend_memzero(&acc, sizeof(acc));
    p521_backend_memzero(&sel, sizeof(sel));
    return P521_OK;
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

/* Variable-time signed-digit w=5 scalar mul for public verification points */
static void mul_public_w5(pt521_proj_t *out, const p521_scalar_t *s, const pt521_proj_t *p) {
    size_t bits = scalar_bit_length(s);
    if (bits == 0 || fe521_is_zero_mask(&p->Z)) {
        pt521_set_inf(out);
        return;
    }

    /* pos_tbl[d - 1] = d * P for d in 1..16 */
    pt521_proj_t pos_tbl[16];
    pos_tbl[0] = *p;
    pt521_rcb_dbl(&pos_tbl[1], &pos_tbl[0]);
    for (size_t d = 2; d < 16U; ++d) {
        pt521_rcb_add(&pos_tbl[d], &pos_tbl[d - 1U], &pos_tbl[0]);
    }

    enum { W = 5U, HALF = 16U, BASE_WINS = 105U };
    int8_t digits[BASE_WINS + 1U];
    uint32_t carry = 0U;
    size_t top_win = 0;
    for (size_t win = 0; win < BASE_WINS; ++win) {
        uint32_t raw = scalar_extract_window(s, win * W, W) + carry;
        if (raw > HALF) {
            digits[win] = (int8_t)((int32_t)raw - 32);
            carry = 1U;
        } else {
            digits[win] = (int8_t)raw;
            carry = 0U;
        }
        if (digits[win] != 0) top_win = win;
    }
    digits[BASE_WINS] = (int8_t)carry;
    if (carry != 0U) top_win = BASE_WINS;

    pt521_proj_t acc;
    pt521_set_inf(&acc);
    for (size_t w_rev = 0; w_rev <= top_win; ++w_rev) {
        size_t win = top_win - w_rev;
        if (w_rev > 0) {
            for (unsigned int b = 0; b < W; ++b) {
                pt521_rcb_dbl(&acc, &acc);
            }
        }
        int8_t d = digits[win];
        if (d > 0) {
            pt521_rcb_add(&acc, &acc, &pos_tbl[(size_t)d - 1U]);
        } else if (d < 0) {
            pt521_proj_t neg_entry = pos_tbl[(size_t)(-d) - 1U];
            fe521_neg(&neg_entry.Y, &neg_entry.Y);
            pt521_rcb_add(&acc, &acc, &neg_entry);
        }
    }
    *out = acc;
}

p521_status_t p521_point_mul_add(p521_ctx_t *ctx, p521_point_t *r,
                                 const p521_scalar_t *g_scalar,
                                 const p521_scalar_t *p_scalar,
                                 const p521_point_t *p) {
    if (!ctx || !r) return P521_ERR_INVALID_ARG;
    if (p_scalar && !p) return P521_ERR_INVALID_ARG;

    p521_point_t g_pt;
    pt521_set_inf(&g_pt.pt);
    if (g_scalar && !p521_scalar_is_zero(g_scalar)) {
        p521_status_t st = p521_point_mul_gen(ctx, &g_pt, g_scalar);
        if (st != P521_OK) return st;
    }

    pt521_proj_t p_pt;
    pt521_set_inf(&p_pt);
    if (p_scalar && !p521_scalar_is_zero(p_scalar)) {
        mul_public_w5(&p_pt, p_scalar, &p->pt);
    }

    pt521_rcb_add(&r->pt, &g_pt.pt, &p_pt);
    return P521_OK;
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

    pt521_proj_t base = p->pt;
    pt521_proj_t acc = base;
    int top_bit = 31;
    while (top_bit > 0 && ((scalar_u32 >> (unsigned int)top_bit) & 1U) == 0U) {
        --top_bit;
    }
    for (int bit = top_bit - 1; bit >= 0; --bit) {
        pt521_rcb_dbl(&acc, &acc);
        if (((scalar_u32 >> (unsigned int)bit) & 1U) != 0U) {
            pt521_rcb_add(&acc, &acc, &base);
        }
    }
    r->pt = acc;
    return P521_OK;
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

    pt521_proj_t *buckets = calloc(n_buckets, sizeof(*buckets));
    pt521_proj_t *neg_pts = calloc(n_terms, sizeof(*neg_pts));
    int8_t *digits = calloc(n_terms * n_windows, sizeof(*digits));
    if (!buckets || !neg_pts || !digits) {
        free(buckets);
        free(neg_pts);
        free(digits);
        return P521_ERR_ALLOC;
    }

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
            neg_pts[i] = points[i]->pt;
            fe521_neg(&neg_pts[i].Y, &neg_pts[i].Y);
        }
    }

    pt521_proj_t acc, running, win_sum;
    pt521_set_inf(&acc);

    size_t active_windows = top_active_win + 1U;
    for (size_t win_rev = 0; win_rev < active_windows; ++win_rev) {
        size_t win = active_windows - 1U - win_rev;
        if (win_rev > 0) {
            for (unsigned int d = 0; d < w; ++d) {
                pt521_rcb_dbl(&acc, &acc);
            }
        }

        for (size_t b = 0; b < n_buckets; ++b) {
            pt521_set_inf(&buckets[b]);
        }

        for (size_t i = 0; i < n_terms; ++i) {
            int8_t d = digits[i * n_windows + win];
            if (d > 0) {
                size_t idx = (size_t)d - 1U;
                pt521_rcb_add(&buckets[idx], &buckets[idx], &points[i]->pt);
            } else if (d < 0) {
                size_t idx = (size_t)(-d) - 1U;
                pt521_rcb_add(&buckets[idx], &buckets[idx], &neg_pts[i]);
            }
        }

        pt521_set_inf(&running);
        pt521_set_inf(&win_sum);
        int running_inf = 1;
        for (size_t b_rev = 0; b_rev < n_buckets; ++b_rev) {
            const pt521_proj_t *bpt = &buckets[n_buckets - 1U - b_rev];
            if (!fe521_is_zero_mask(&bpt->Z)) {
                pt521_rcb_add(&running, &running, bpt);
                running_inf = 0;
            }
            if (!running_inf) {
                pt521_rcb_add(&win_sum, &win_sum, &running);
            }
        }

        pt521_rcb_add(&acc, &acc, &win_sum);
    }

    if (g_scalar && !p521_scalar_is_zero(g_scalar)) {
        p521_point_t g_term;
        p521_status_t gst = p521_point_mul_gen(ctx, &g_term, g_scalar);
        if (gst != P521_OK) {
            free(digits);
            free(neg_pts);
            free(buckets);
            return gst;
        }
        pt521_rcb_add(&acc, &acc, &g_term.pt);
    }

    r->pt = acc;
    free(digits);
    free(neg_pts);
    free(buckets);
    return P521_OK;
}
