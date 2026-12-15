/* Feature-test macros for OS CSPRNG and explicit zeroization under strict -std=c11 */
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#elif defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#ifndef __STDC_WANT_LIB_EXT1__
#define __STDC_WANT_LIB_EXT1__ 1
#endif
#elif defined(__linux__) || defined(__FreeBSD__) || defined(__OpenBSD__) || \
      defined(__NetBSD__) || defined(__DragonFly__)
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#endif

#include "backend.h"
#define P521_SAFEGCD_NEED_P
#include "safegcd_internal.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
#if !defined(P521_CUSTOM_RNG)
#include <bcrypt.h>
#endif
#elif !defined(P521_CUSTOM_RNG) && defined(__linux__) && !defined(__ANDROID__)
#include <errno.h>
#include <sys/random.h>
#endif

#if defined(P521_CUSTOM_RNG)
extern p521_status_t p521_custom_rand_bytes(uint8_t *out, size_t len);
#endif

/* ============================================================================
 * Constant-Time 9-Limb Field Arithmetic mod p = 2^521 - 1 (NIST P-521)
 *
 * Zero-dependency pure C11 backend. All secret point and scalar multiplications
 * execute purely in branchless, constant-time 9-limb C11 arithmetic (Jacobian
 * a = -3 with unconditional offset 33*2^500*G for k*G, complete constant-time
 * Jacobian mixed addition for k*P, and Bernstein-Yang safegcd for constant-time
 * modular inversion). Public verification and MSM entry points (mul_add,
 * verify_schnorr_eq, msm, mul_u32, eval_poly_u32, check_compressed) use
 * variable-time Jacobian/XYZZ and Lehmer Half-GCD / Jacobi arithmetic.
 * ============================================================================ */

typedef struct {
    uint64_t d[9];
} fe521_t;

typedef struct {
    fe521_t X;
    fe521_t Y;
} pt521_aff_t;

typedef struct {
    fe521_t X;
    fe521_t Y;
    fe521_t Z;
} pt521_proj_t;

typedef struct {
    fe521_t X;
    fe521_t Y;
    fe521_t Z;
} pt521_jac_t;

typedef struct {
    fe521_t X;
    fe521_t Y;
    fe521_t ZZ;
    fe521_t ZZZ;
} pt521_xyzz_t;

#include "p521_tables.h"

/* Immutable once constructed: safe to share concurrently across threads.
 * Precomputed curve tables live in read-only .rodata (p521_tables.h). */
struct p521_ctx {
    uint8_t initialized;
};

struct p521_point {
    pt521_proj_t pt;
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

static inline uint64_t ct_nonzero_mask_u64(uint64_t v) {
    uint64_t nz = (v | (0ULL - v)) >> 63;
    return ct_barrier_u64(0ULL - nz);
}

#if defined(__SIZEOF_INT128__) && !defined(P521_FORCE_PORTABLE_SCALAR)
__extension__ typedef unsigned __int128 fe_u128_t;

static inline fe_u128_t fe_u128_mul(uint64_t a, uint64_t b) {
    return (fe_u128_t)a * (fe_u128_t)b;
}
static inline fe_u128_t fe_u128_add(fe_u128_t a, fe_u128_t b) {
    return a + b;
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
static inline fe_u128_t fe_u128_shr58_u128(fe_u128_t a) {
    return a >> 58;
}
static inline fe_u128_t fe_u128_shr57_u128(fe_u128_t a) {
    return a >> 57;
}
static inline fe_u128_t fe_u128_shl1(fe_u128_t a) {
    return a << 1;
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
static inline uint64_t fe_u128_lo58(fe_u128_t a) {
    return a.lo & FE521_MASK58;
}
static inline uint64_t fe_u128_lo57(fe_u128_t a) {
    return a.lo & FE521_MASK57;
}
static inline uint64_t fe_u128_shr58(fe_u128_t a) {
    return (a.lo >> 58) | (a.hi << 6);
}
static inline fe_u128_t fe_u128_shr58_u128(fe_u128_t a) {
    fe_u128_t r;
    r.lo = (a.lo >> 58) | (a.hi << 6);
    r.hi = a.hi >> 58;
    return r;
}
static inline fe_u128_t fe_u128_shr57_u128(fe_u128_t a) {
    fe_u128_t r;
    r.lo = (a.lo >> 57) | (a.hi << 7);
    r.hi = a.hi >> 57;
    return r;
}
static inline fe_u128_t fe_u128_shl1(fe_u128_t a) {
    fe_u128_t r;
    r.hi = (a.hi << 1) | (a.lo >> 63);
    r.lo = a.lo << 1;
    return r;
}
#endif

static inline fe_u128_t fe_u128_madd(fe_u128_t acc, uint64_t a, uint64_t b) {
    return fe_u128_add(acc, fe_u128_mul(a, b));
}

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

static inline void fe521_add_nr(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    for (size_t i = 0; i < 9; ++i) {
        r->d[i] = a->d[i] + b->d[i];
    }
}

static inline void fe521_sub_nr2(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    for (size_t i = 0; i < 8; ++i) {
        r->d[i] = (2ULL * FE521_MASK58) + a->d[i] - b->d[i];
    }
    r->d[8] = (2ULL * FE521_MASK57) + a->d[8] - b->d[8];
}

static inline void fe521_sub_nr4(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    for (size_t i = 0; i < 8; ++i) {
        r->d[i] = (4ULL * FE521_MASK58) + a->d[i] - b->d[i];
    }
    r->d[8] = (4ULL * FE521_MASK57) + a->d[8] - b->d[8];
}

static inline void fe521_sub2(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    fe521_sub_nr2(r, a, b);
    fe521_weak_reduce(r);
}

static inline void fe521_sub4(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    fe521_sub_nr4(r, a, b);
    fe521_weak_reduce(r);
}

static inline void fe521_sub8(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    for (size_t i = 0; i < 8; ++i) {
        r->d[i] = (8ULL * FE521_MASK58) + a->d[i] - b->d[i];
    }
    r->d[8] = (8ULL * FE521_MASK57) + a->d[8] - b->d[8];
    fe521_weak_reduce(r);
}

static inline void fe521_sub16(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    for (size_t i = 0; i < 8; ++i) {
        r->d[i] = (16ULL * FE521_MASK58) + a->d[i] - b->d[i];
    }
    r->d[8] = (16ULL * FE521_MASK57) + a->d[8] - b->d[8];
    fe521_weak_reduce(r);
}

static inline void fe521_mul2_nr(fe521_t *r, const fe521_t *a) {
    for (size_t i = 0; i < 9; ++i) {
        r->d[i] = a->d[i] << 1;
    }
}

static inline void fe521_mul3_nr(fe521_t *r, const fe521_t *a) {
    for (size_t i = 0; i < 9; ++i) {
        r->d[i] = a->d[i] * 3ULL;
    }
}

static inline void fe521_mul4_nr(fe521_t *r, const fe521_t *a) {
    for (size_t i = 0; i < 9; ++i) {
        r->d[i] = a->d[i] << 2;
    }
}

static inline void fe521_mul8_nr(fe521_t *r, const fe521_t *a) {
    for (size_t i = 0; i < 9; ++i) {
        r->d[i] = a->d[i] << 3;
    }
}

static inline void fe521_add(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    fe521_add_nr(r, a, b);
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
    fe521_sub_nr4(r, a, b);
    fe521_weak_reduce(r);
}

/* Accepts weakly-reduced or unreduced operands with limb magnitudes <= 8*p. */
static void fe521_mul(fe521_t *r, const fe521_t *a, const fe521_t *b) {
    uint64_t a0 = a->d[0], a1 = a->d[1], a2 = a->d[2], a3 = a->d[3], a4 = a->d[4];
    uint64_t a5 = a->d[5], a6 = a->d[6], a7 = a->d[7], a8 = a->d[8];
    uint64_t b0 = b->d[0], b1 = b->d[1], b2 = b->d[2], b3 = b->d[3], b4 = b->d[4];
    uint64_t b5 = b->d[5], b6 = b->d[6], b7 = b->d[7], b8 = b->d[8];
    uint64_t r0, r1;
    fe_u128_t t, w;

    w = fe_u128_mul(a1, b8);
    w = fe_u128_madd(w, a2, b7);
    w = fe_u128_madd(w, a3, b6);
    w = fe_u128_madd(w, a4, b5);
    w = fe_u128_madd(w, a5, b4);
    w = fe_u128_madd(w, a6, b3);
    w = fe_u128_madd(w, a7, b2);
    w = fe_u128_madd(w, a8, b1);
    t = fe_u128_add(fe_u128_mul(a0, b0), fe_u128_shl1(w));
    r0 = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    w = fe_u128_mul(a2, b8);
    w = fe_u128_madd(w, a3, b7);
    w = fe_u128_madd(w, a4, b6);
    w = fe_u128_madd(w, a5, b5);
    w = fe_u128_madd(w, a6, b4);
    w = fe_u128_madd(w, a7, b3);
    w = fe_u128_madd(w, a8, b2);
    t = fe_u128_madd(t, a0, b1);
    t = fe_u128_madd(t, a1, b0);
    t = fe_u128_add(t, fe_u128_shl1(w));
    r1 = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    w = fe_u128_mul(a3, b8);
    w = fe_u128_madd(w, a4, b7);
    w = fe_u128_madd(w, a5, b6);
    w = fe_u128_madd(w, a6, b5);
    w = fe_u128_madd(w, a7, b4);
    w = fe_u128_madd(w, a8, b3);
    t = fe_u128_madd(t, a0, b2);
    t = fe_u128_madd(t, a1, b1);
    t = fe_u128_madd(t, a2, b0);
    t = fe_u128_add(t, fe_u128_shl1(w));
    r->d[2] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    w = fe_u128_mul(a4, b8);
    w = fe_u128_madd(w, a5, b7);
    w = fe_u128_madd(w, a6, b6);
    w = fe_u128_madd(w, a7, b5);
    w = fe_u128_madd(w, a8, b4);
    t = fe_u128_madd(t, a0, b3);
    t = fe_u128_madd(t, a1, b2);
    t = fe_u128_madd(t, a2, b1);
    t = fe_u128_madd(t, a3, b0);
    t = fe_u128_add(t, fe_u128_shl1(w));
    r->d[3] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    w = fe_u128_mul(a5, b8);
    w = fe_u128_madd(w, a6, b7);
    w = fe_u128_madd(w, a7, b6);
    w = fe_u128_madd(w, a8, b5);
    t = fe_u128_madd(t, a0, b4);
    t = fe_u128_madd(t, a1, b3);
    t = fe_u128_madd(t, a2, b2);
    t = fe_u128_madd(t, a3, b1);
    t = fe_u128_madd(t, a4, b0);
    t = fe_u128_add(t, fe_u128_shl1(w));
    r->d[4] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    w = fe_u128_mul(a6, b8);
    w = fe_u128_madd(w, a7, b7);
    w = fe_u128_madd(w, a8, b6);
    t = fe_u128_madd(t, a0, b5);
    t = fe_u128_madd(t, a1, b4);
    t = fe_u128_madd(t, a2, b3);
    t = fe_u128_madd(t, a3, b2);
    t = fe_u128_madd(t, a4, b1);
    t = fe_u128_madd(t, a5, b0);
    t = fe_u128_add(t, fe_u128_shl1(w));
    r->d[5] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    w = fe_u128_mul(a7, b8);
    w = fe_u128_madd(w, a8, b7);
    t = fe_u128_madd(t, a0, b6);
    t = fe_u128_madd(t, a1, b5);
    t = fe_u128_madd(t, a2, b4);
    t = fe_u128_madd(t, a3, b3);
    t = fe_u128_madd(t, a4, b2);
    t = fe_u128_madd(t, a5, b1);
    t = fe_u128_madd(t, a6, b0);
    t = fe_u128_add(t, fe_u128_shl1(w));
    r->d[6] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    w = fe_u128_mul(a8, b8);
    t = fe_u128_madd(t, a0, b7);
    t = fe_u128_madd(t, a1, b6);
    t = fe_u128_madd(t, a2, b5);
    t = fe_u128_madd(t, a3, b4);
    t = fe_u128_madd(t, a4, b3);
    t = fe_u128_madd(t, a5, b2);
    t = fe_u128_madd(t, a6, b1);
    t = fe_u128_madd(t, a7, b0);
    t = fe_u128_add(t, fe_u128_shl1(w));
    r->d[7] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0, b8);
    t = fe_u128_madd(t, a1, b7);
    t = fe_u128_madd(t, a2, b6);
    t = fe_u128_madd(t, a3, b5);
    t = fe_u128_madd(t, a4, b4);
    t = fe_u128_madd(t, a5, b3);
    t = fe_u128_madd(t, a6, b2);
    t = fe_u128_madd(t, a7, b1);
    t = fe_u128_madd(t, a8, b0);
    r->d[8] = fe_u128_lo57(t);
    t = fe_u128_shr57_u128(t);

    r0 += fe_u128_lo58(t);
    r->d[0] = r0 & FE521_MASK58;
    r->d[1] = r1 + fe_u128_shr58(t) + (r0 >> 58);
}

/* Accepts weakly-reduced or unreduced operand with limb magnitudes <= 8*p. */
static void fe521_sqr(fe521_t *r, const fe521_t *a) {
    uint64_t a0 = a->d[0], a1 = a->d[1], a2 = a->d[2], a3 = a->d[3], a4 = a->d[4];
    uint64_t a5 = a->d[5], a6 = a->d[6], a7 = a->d[7], a8 = a->d[8];
    uint64_t a0_2 = a0 << 1, a1_2 = a1 << 1, a2_2 = a2 << 1, a3_2 = a3 << 1;
    uint64_t a5_2 = a5 << 1, a6_2 = a6 << 1, a7_2 = a7 << 1, a8_2 = a8 << 1;
    uint64_t a5_4 = a5 << 2, a6_4 = a6 << 2, a7_4 = a7 << 2, a8_4 = a8 << 2;
    uint64_t r0, r1;
    fe_u128_t t;

    t = fe_u128_mul(a0, a0);
    t = fe_u128_madd(t, a1, a8_4);
    t = fe_u128_madd(t, a2, a7_4);
    t = fe_u128_madd(t, a3, a6_4);
    t = fe_u128_madd(t, a4, a5_4);
    r0 = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0_2, a1);
    t = fe_u128_madd(t, a2, a8_4);
    t = fe_u128_madd(t, a3, a7_4);
    t = fe_u128_madd(t, a4, a6_4);
    t = fe_u128_madd(t, a5_2, a5);
    r1 = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0_2, a2);
    t = fe_u128_madd(t, a1, a1);
    t = fe_u128_madd(t, a3, a8_4);
    t = fe_u128_madd(t, a4, a7_4);
    t = fe_u128_madd(t, a5, a6_4);
    r->d[2] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0_2, a3);
    t = fe_u128_madd(t, a1_2, a2);
    t = fe_u128_madd(t, a4, a8_4);
    t = fe_u128_madd(t, a5, a7_4);
    t = fe_u128_madd(t, a6_2, a6);
    r->d[3] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0_2, a4);
    t = fe_u128_madd(t, a1_2, a3);
    t = fe_u128_madd(t, a2, a2);
    t = fe_u128_madd(t, a5, a8_4);
    t = fe_u128_madd(t, a6, a7_4);
    r->d[4] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0_2, a5);
    t = fe_u128_madd(t, a1_2, a4);
    t = fe_u128_madd(t, a2_2, a3);
    t = fe_u128_madd(t, a6, a8_4);
    t = fe_u128_madd(t, a7_2, a7);
    r->d[5] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0_2, a6);
    t = fe_u128_madd(t, a1_2, a5);
    t = fe_u128_madd(t, a2_2, a4);
    t = fe_u128_madd(t, a3, a3);
    t = fe_u128_madd(t, a7, a8_4);
    r->d[6] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0_2, a7);
    t = fe_u128_madd(t, a1_2, a6);
    t = fe_u128_madd(t, a2_2, a5);
    t = fe_u128_madd(t, a3_2, a4);
    t = fe_u128_madd(t, a8_2, a8);
    r->d[7] = fe_u128_lo58(t);
    t = fe_u128_shr58_u128(t);

    t = fe_u128_madd(t, a0_2, a8);
    t = fe_u128_madd(t, a1_2, a7);
    t = fe_u128_madd(t, a2_2, a6);
    t = fe_u128_madd(t, a3_2, a5);
    t = fe_u128_madd(t, a4, a4);
    r->d[8] = fe_u128_lo57(t);
    t = fe_u128_shr57_u128(t);

    r0 += fe_u128_lo58(t);
    r->d[0] = r0 & FE521_MASK58;
    r->d[1] = r1 + fe_u128_shr58(t) + (r0 >> 58);
}

static void fe521_sqr_n(fe521_t *r, const fe521_t *a, size_t n) {
    *r = *a;
    for (size_t i = 0; i < n; ++i) {
        fe521_sqr(r, r);
    }
}

static inline void fe521_to_s62(sg_s62_t *out, const fe521_t *a) {
    out->v[0] = (int64_t)((a->d[0]        | (a->d[1] << 58)) & SG_M62);
    out->v[1] = (int64_t)(((a->d[1] >>  4) | (a->d[2] << 54)) & SG_M62);
    out->v[2] = (int64_t)(((a->d[2] >>  8) | (a->d[3] << 50)) & SG_M62);
    out->v[3] = (int64_t)(((a->d[3] >> 12) | (a->d[4] << 46)) & SG_M62);
    out->v[4] = (int64_t)(((a->d[4] >> 16) | (a->d[5] << 42)) & SG_M62);
    out->v[5] = (int64_t)(((a->d[5] >> 20) | (a->d[6] << 38)) & SG_M62);
    out->v[6] = (int64_t)(((a->d[6] >> 24) | (a->d[7] << 34)) & SG_M62);
    out->v[7] = (int64_t)(((a->d[7] >> 28) | (a->d[8] << 30)) & SG_M62);
    out->v[8] = (int64_t)(a->d[8] >> 32);
}

static inline void s62_to_fe521(fe521_t *out, const sg_s62_t *in) {
    uint64_t v0 = (uint64_t)in->v[0], v1 = (uint64_t)in->v[1], v2 = (uint64_t)in->v[2];
    uint64_t v3 = (uint64_t)in->v[3], v4 = (uint64_t)in->v[4], v5 = (uint64_t)in->v[5];
    uint64_t v6 = (uint64_t)in->v[6], v7 = (uint64_t)in->v[7], v8 = (uint64_t)in->v[8];
    out->d[0] =  v0                       & FE521_MASK58;
    out->d[1] = ((v0 >> 58) | (v1 <<  4)) & FE521_MASK58;
    out->d[2] = ((v1 >> 54) | (v2 <<  8)) & FE521_MASK58;
    out->d[3] = ((v2 >> 50) | (v3 << 12)) & FE521_MASK58;
    out->d[4] = ((v3 >> 46) | (v4 << 16)) & FE521_MASK58;
    out->d[5] = ((v4 >> 42) | (v5 << 20)) & FE521_MASK58;
    out->d[6] = ((v5 >> 38) | (v6 << 24)) & FE521_MASK58;
    out->d[7] = ((v6 >> 34) | (v7 << 28)) & FE521_MASK58;
    out->d[8] = ((v7 >> 30) | (v8 << 32)) & FE521_MASK57;
}

/* Constant-time inversion z^(-1) mod (2^521 - 1) via Bernstein-Yang safegcd (0 -> 0) */
static void fe521_inv_ct(fe521_t *r, const fe521_t *z) {
    fe521_t f = *z;
    fe521_freeze(&f);
    sg_s62_t x;
    fe521_to_s62(&x, &f);
    sg_inv_p_ct(&x);
    s62_to_fe521(r, &x);
    p521_backend_memzero(&f, sizeof(f));
    p521_backend_memzero(&x, sizeof(x));
}

/* Variable-time inversion z^(-1) mod (2^521 - 1) for public inputs ONLY */
static void fe521_inv_vartime(fe521_t *r, const fe521_t *z) {
    fe521_t f = *z;
    fe521_freeze(&f);
    sg_s62_t x;
    fe521_to_s62(&x, &f);
    sg_inv_p_var(&x);
    s62_to_fe521(r, &x);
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

/*
 * Fast variable-time zero check for weakly-reduced public field elements
 * (d[0], d[2..7] <= MASK58, d[8] <= MASK57, d[1] <= 2^58 + 2048).
 */
static inline int fe521_is_zero_vartime_wr(const fe521_t *a) {
    if (a->d[1] <= FE521_MASK58 && a->d[2] != 0ULL && a->d[2] != FE521_MASK58) {
        return 0;
    }
    fe521_t fa = *a;
    fe521_freeze(&fa);
    uint64_t acc = 0;
    for (size_t i = 0; i < 9; ++i) {
        acc |= fa.d[i];
    }
    return acc == 0ULL;
}

static inline int fe521_is_literal_one(const fe521_t *a) {
    return a->d[0] == 1ULL &&
           (a->d[1] | a->d[2] | a->d[3] | a->d[4] |
            a->d[5] | a->d[6] | a->d[7] | a->d[8]) == 0ULL;
}

/* ============================================================================
 * Complete Constant-Time Projective Formulas (Renes-Costello-Batina 2015/1060)
 * ============================================================================ */

static void pt521_set_inf(pt521_proj_t *p) {
    memset(p, 0, sizeof(*p));
    p->Y.d[0] = 1ULL;
}

static inline void pt521_jac_set_inf(pt521_jac_t *p) {
    memset(p, 0, sizeof(*p));
    p->X.d[0] = 1ULL;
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

/* RCB Algorithm 5: complete mixed addition for y^2 = x^3 - 3*x + B (p2 affine, Z2 = 1) */
static void pt521_rcb_madd(pt521_proj_t *r, const pt521_proj_t *p1, const pt521_aff_t *p2) {
    fe521_t t0, t1, t2, t3, t4, X3, Y3, Z3;

    fe521_mul(&t0, &p1->X, &p2->X);
    fe521_mul(&t1, &p1->Y, &p2->Y);

    fe521_add_nr(&t3, &p1->X, &p1->Y);
    fe521_add_nr(&t4, &p2->X, &p2->Y);
    fe521_mul(&t3, &t3, &t4);
    fe521_add_nr(&t4, &t0, &t1);
    fe521_sub4(&t3, &t3, &t4);

    fe521_mul(&t4, &p2->Y, &p1->Z);
    fe521_add_nr(&t4, &t4, &p1->Y);

    fe521_mul(&Y3, &p2->X, &p1->Z);
    fe521_add_nr(&Y3, &Y3, &p1->X);

    fe521_mul(&Z3, &FE521_B, &p1->Z);
    fe521_sub2(&X3, &Y3, &Z3);
    fe521_mul3_nr(&X3, &X3);
    fe521_sub_nr4(&Z3, &t1, &X3);
    fe521_add_nr(&X3, &t1, &X3);

    fe521_mul(&Y3, &FE521_B, &Y3);
    fe521_mul3_nr(&t2, &p1->Z);
    fe521_sub_nr4(&Y3, &Y3, &t2);
    fe521_sub2(&Y3, &Y3, &t0);
    fe521_mul3_nr(&Y3, &Y3);

    fe521_mul3_nr(&t0, &t0);
    fe521_sub_nr4(&t0, &t0, &t2);

    fe521_mul(&t1, &t4, &Y3);
    fe521_mul(&t2, &t0, &Y3);
    fe521_mul(&Y3, &X3, &Z3);
    fe521_add(&Y3, &Y3, &t2);
    fe521_mul(&X3, &t3, &X3);
    fe521_sub2(&X3, &X3, &t1);
    fe521_mul(&Z3, &t4, &Z3);
    fe521_mul(&t1, &t3, &t0);
    fe521_add(&Z3, &Z3, &t1);

    r->X = X3;
    r->Y = Y3;
    r->Z = Z3;
}

/* ============================================================================
 * Jacobian Coordinates (a = -3) for Public Variable-Time Verification & MSM
 *   Affine (x, y) <-> Jacobian (X, Y, Z) with x = X / Z^2, y = Y / Z^3
 * ============================================================================ */

/* Jacobian doubling dbl-2001-b (a = -3): 3M + 5S */
static void pt521_jac_dbl(pt521_jac_t *r, const pt521_jac_t *p1) {
    fe521_t delta, gamma, beta, alpha, t1, t2, X3, Y3, Z3;

    fe521_sqr(&delta, &p1->Z);
    fe521_sqr(&gamma, &p1->Y);
    fe521_mul(&beta, &p1->X, &gamma);
    fe521_sub_nr2(&t1, &p1->X, &delta);
    fe521_add_nr(&t2, &p1->X, &delta);
    fe521_mul(&alpha, &t1, &t2);
    fe521_mul3_nr(&alpha, &alpha);
    fe521_sqr(&X3, &alpha);
    fe521_mul8_nr(&t2, &beta);
    fe521_sub16(&X3, &X3, &t2);
    fe521_add_nr(&Z3, &p1->Y, &p1->Z);
    fe521_sqr(&Z3, &Z3);
    fe521_sub_nr2(&Z3, &Z3, &gamma);
    fe521_sub2(&Z3, &Z3, &delta);
    fe521_mul4_nr(&t1, &beta);
    fe521_sub_nr2(&t1, &t1, &X3);
    fe521_mul(&Y3, &alpha, &t1);
    fe521_sqr(&t2, &gamma);
    fe521_mul8_nr(&t2, &t2);
    fe521_sub16(&Y3, &Y3, &t2);

    r->X = X3;
    r->Y = Y3;
    r->Z = Z3;
}

/* Straight-line branchless Jacobian mixed addition madd-2007-bl (Z2 = 1): 7M + 4S.
 * Precondition: p1 != O and p1 != +/- p2 (guaranteed when acc carries offset B). */
static void pt521_jac_madd_incomplete(pt521_jac_t *r, const pt521_jac_t *p1, const pt521_aff_t *p2) {
    fe521_t Z1Z1, U2, S2, H, HH, I, J, rr, V, t1, t2, X3, Y3, Z3;

    fe521_sqr(&Z1Z1, &p1->Z);
    fe521_mul(&U2, &p2->X, &Z1Z1);
    fe521_mul(&S2, &p1->Z, &Z1Z1);
    fe521_mul(&S2, &p2->Y, &S2);
    fe521_sub2(&H, &U2, &p1->X);
    fe521_sqr(&HH, &H);
    fe521_mul4_nr(&I, &HH);
    fe521_mul(&J, &H, &I);
    fe521_sub_nr2(&rr, &S2, &p1->Y);
    fe521_mul2_nr(&rr, &rr);
    fe521_mul(&V, &p1->X, &I);
    fe521_sqr(&X3, &rr);
    fe521_mul2_nr(&t1, &V);
    fe521_add_nr(&t1, &t1, &J);
    fe521_sub8(&X3, &X3, &t1);
    fe521_sub_nr2(&t1, &V, &X3);
    fe521_mul(&Y3, &rr, &t1);
    fe521_mul(&t2, &p1->Y, &J);
    fe521_mul2_nr(&t2, &t2);
    fe521_sub4(&Y3, &Y3, &t2);
    fe521_add_nr(&t1, &p1->Z, &H);
    fe521_sqr(&Z3, &t1);
    fe521_sub_nr2(&Z3, &Z3, &Z1Z1);
    fe521_sub2(&Z3, &Z3, &HH);

    r->X = X3;
    r->Y = Y3;
    r->Z = Z3;
}

/* Jacobian mixed addition madd-2007-bl (p2 affine, Z2 = 1): 7M + 4S */
static void pt521_jac_madd(pt521_jac_t *r, const pt521_jac_t *p1, const pt521_aff_t *p2) {
    if (fe521_is_zero_vartime_wr(&p1->Z)) {
        r->X = p2->X;
        r->Y = p2->Y;
        r->Z = FE521_ONE;
        return;
    }

    fe521_t Z1Z1, U2, S2, H, HH, I, J, rr, V, t1, t2, X3, Y3, Z3;
    fe521_sqr(&Z1Z1, &p1->Z);
    fe521_mul(&U2, &p2->X, &Z1Z1);
    fe521_mul(&S2, &p1->Z, &Z1Z1);
    fe521_mul(&S2, &p2->Y, &S2);
    fe521_sub2(&H, &U2, &p1->X);
    if (fe521_is_zero_vartime_wr(&H)) {
        fe521_sub2(&rr, &S2, &p1->Y);
        if (fe521_is_zero_vartime_wr(&rr)) {
            pt521_jac_dbl(r, p1);
        } else {
            pt521_jac_set_inf(r);
        }
        return;
    }

    fe521_sqr(&HH, &H);
    fe521_mul4_nr(&I, &HH);
    fe521_mul(&J, &H, &I);
    fe521_sub_nr2(&rr, &S2, &p1->Y);
    fe521_mul2_nr(&rr, &rr);
    fe521_mul(&V, &p1->X, &I);
    fe521_sqr(&X3, &rr);
    fe521_mul2_nr(&t1, &V);
    fe521_add_nr(&t1, &t1, &J);
    fe521_sub8(&X3, &X3, &t1);
    fe521_sub_nr2(&t1, &V, &X3);
    fe521_mul(&Y3, &rr, &t1);
    fe521_mul(&t2, &p1->Y, &J);
    fe521_mul2_nr(&t2, &t2);
    fe521_sub4(&Y3, &Y3, &t2);
    fe521_add_nr(&t1, &p1->Z, &H);
    fe521_sqr(&Z3, &t1);
    fe521_sub_nr2(&Z3, &Z3, &Z1Z1);
    fe521_sub2(&Z3, &Z3, &HH);

    r->X = X3;
    r->Y = Y3;
    r->Z = Z3;
}

static inline void pt521_cmov_jac_ct(pt521_jac_t *dst, const pt521_jac_t *src, uint64_t mask) {
    for (size_t i = 0; i < 9; ++i) {
        dst->X.d[i] = (dst->X.d[i] & ~mask) | (src->X.d[i] & mask);
        dst->Y.d[i] = (dst->Y.d[i] & ~mask) | (src->Y.d[i] & mask);
        dst->Z.d[i] = (dst->Z.d[i] & ~mask) | (src->Z.d[i] & mask);
    }
}

/* Complete branchless constant-time Jacobian mixed addition (p2 affine non-infinity). */
static void pt521_jac_madd_ct(pt521_jac_t *r, const pt521_jac_t *p1, const pt521_aff_t *p2) {
    fe521_t Z1Z1, U2, S2, H, HH, I, J, rr, r_raw, V, t1, t2;
    pt521_jac_t add_res, dbl_res, p2_jac, inf_jac;

    fe521_sqr(&Z1Z1, &p1->Z);
    fe521_mul(&U2, &p2->X, &Z1Z1);
    fe521_mul(&S2, &p1->Z, &Z1Z1);
    fe521_mul(&S2, &p2->Y, &S2);
    fe521_sub2(&H, &U2, &p1->X);
    fe521_sub2(&r_raw, &S2, &p1->Y);

    uint64_t z1_zero = fe521_is_zero_mask(&p1->Z);
    uint64_t h_zero  = fe521_is_zero_mask(&H);
    uint64_t r_zero  = fe521_is_zero_mask(&r_raw);

    fe521_sqr(&HH, &H);
    fe521_mul4_nr(&I, &HH);
    fe521_mul(&J, &H, &I);
    fe521_mul2_nr(&rr, &r_raw);
    fe521_mul(&V, &p1->X, &I);
    fe521_sqr(&add_res.X, &rr);
    fe521_mul2_nr(&t1, &V);
    fe521_add_nr(&t1, &t1, &J);
    fe521_sub8(&add_res.X, &add_res.X, &t1);
    fe521_sub_nr2(&t1, &V, &add_res.X);
    fe521_mul(&add_res.Y, &rr, &t1);
    fe521_mul(&t2, &p1->Y, &J);
    fe521_mul2_nr(&t2, &t2);
    fe521_sub4(&add_res.Y, &add_res.Y, &t2);
    fe521_add_nr(&t1, &p1->Z, &H);
    fe521_sqr(&add_res.Z, &t1);
    fe521_sub_nr2(&add_res.Z, &add_res.Z, &Z1Z1);
    fe521_sub2(&add_res.Z, &add_res.Z, &HH);

    pt521_jac_dbl(&dbl_res, p1);
    pt521_jac_set_inf(&inf_jac);
    p2_jac.X = p2->X;
    p2_jac.Y = p2->Y;
    p2_jac.Z = FE521_ONE;

    uint64_t is_dbl = ~z1_zero & h_zero & r_zero;
    uint64_t is_inf = ~z1_zero & h_zero & ~r_zero;
    pt521_cmov_jac_ct(&add_res, &dbl_res, is_dbl);
    pt521_cmov_jac_ct(&add_res, &inf_jac, is_inf);
    pt521_cmov_jac_ct(&add_res, &p2_jac, z1_zero);
    *r = add_res;

    p521_backend_memzero(&Z1Z1, sizeof(Z1Z1));
    p521_backend_memzero(&U2, sizeof(U2));
    p521_backend_memzero(&S2, sizeof(S2));
    p521_backend_memzero(&H, sizeof(H));
    p521_backend_memzero(&HH, sizeof(HH));
    p521_backend_memzero(&I, sizeof(I));
    p521_backend_memzero(&J, sizeof(J));
    p521_backend_memzero(&rr, sizeof(rr));
    p521_backend_memzero(&r_raw, sizeof(r_raw));
    p521_backend_memzero(&V, sizeof(V));
    p521_backend_memzero(&t1, sizeof(t1));
    p521_backend_memzero(&t2, sizeof(t2));
    p521_backend_memzero(&add_res, sizeof(add_res));
    p521_backend_memzero(&dbl_res, sizeof(dbl_res));
    p521_backend_memzero(&p2_jac, sizeof(p2_jac));
    p521_backend_memzero(&z1_zero, sizeof(z1_zero));
    p521_backend_memzero(&h_zero, sizeof(h_zero));
    p521_backend_memzero(&r_zero, sizeof(r_zero));
    p521_backend_memzero(&is_dbl, sizeof(is_dbl));
    p521_backend_memzero(&is_inf, sizeof(is_inf));
}

/* Jacobian general addition add-2007-bl: 11M + 5S */
static void pt521_jac_add(pt521_jac_t *r, const pt521_jac_t *p1, const pt521_jac_t *p2) {
    if (fe521_is_zero_vartime_wr(&p1->Z)) {
        *r = *p2;
        return;
    }
    if (fe521_is_zero_vartime_wr(&p2->Z)) {
        *r = *p1;
        return;
    }

    fe521_t Z1Z1, Z2Z2, U1, U2, S1, S2, H, I, J, rr, V, t1, t2, X3, Y3, Z3;
    fe521_sqr(&Z1Z1, &p1->Z);
    fe521_sqr(&Z2Z2, &p2->Z);
    fe521_mul(&U1, &p1->X, &Z2Z2);
    fe521_mul(&U2, &p2->X, &Z1Z1);
    fe521_mul(&t1, &p2->Z, &Z2Z2);
    fe521_mul(&S1, &p1->Y, &t1);
    fe521_mul(&t2, &p1->Z, &Z1Z1);
    fe521_mul(&S2, &p2->Y, &t2);
    fe521_sub2(&H, &U2, &U1);
    if (fe521_is_zero_vartime_wr(&H)) {
        fe521_sub2(&rr, &S2, &S1);
        if (fe521_is_zero_vartime_wr(&rr)) {
            pt521_jac_dbl(r, p1);
        } else {
            pt521_jac_set_inf(r);
        }
        return;
    }

    fe521_mul2_nr(&t1, &H);
    fe521_sqr(&I, &t1);
    fe521_mul(&J, &H, &I);
    fe521_sub_nr2(&rr, &S2, &S1);
    fe521_mul2_nr(&rr, &rr);
    fe521_mul(&V, &U1, &I);
    fe521_sqr(&X3, &rr);
    fe521_mul2_nr(&t1, &V);
    fe521_add_nr(&t1, &t1, &J);
    fe521_sub8(&X3, &X3, &t1);
    fe521_sub_nr2(&t1, &V, &X3);
    fe521_mul(&Y3, &rr, &t1);
    fe521_mul(&t2, &S1, &J);
    fe521_mul2_nr(&t2, &t2);
    fe521_sub4(&Y3, &Y3, &t2);
    fe521_add_nr(&t1, &p1->Z, &p2->Z);
    fe521_sqr(&Z3, &t1);
    fe521_sub_nr2(&Z3, &Z3, &Z1Z1);
    fe521_sub_nr2(&Z3, &Z3, &Z2Z2);
    fe521_mul(&Z3, &Z3, &H);

    r->X = X3;
    r->Y = Y3;
    r->Z = Z3;
}

static void pt521_proj_to_jac(pt521_jac_t *out, const pt521_proj_t *in) {
    if (fe521_is_zero_vartime_wr(&in->Z)) {
        pt521_jac_set_inf(out);
        return;
    }
    if (fe521_is_literal_one(&in->Z)) {
        out->X = in->X;
        out->Y = in->Y;
        out->Z = FE521_ONE;
        return;
    }
    fe521_t z2;
    fe521_sqr(&z2, &in->Z);
    fe521_mul(&out->X, &in->X, &in->Z);
    fe521_mul(&out->Y, &in->Y, &z2);
    out->Z = in->Z;
}

static void pt521_jac_to_proj(pt521_proj_t *out, const pt521_jac_t *in) {
    if (fe521_is_zero_vartime_wr(&in->Z)) {
        pt521_set_inf(out);
        return;
    }
    if (fe521_is_literal_one(&in->Z)) {
        out->X = in->X;
        out->Y = in->Y;
        out->Z = FE521_ONE;
        return;
    }
    fe521_t z2;
    fe521_sqr(&z2, &in->Z);
    fe521_mul(&out->X, &in->X, &in->Z);
    out->Y = in->Y;
    fe521_mul(&out->Z, &z2, &in->Z);
}

/* ============================================================================
 * Extended Jacobian (XYZZ) for Pippenger Buckets & Co-Z Odd-Multiples Helpers
 *   Affine (x, y) <-> XYZZ (X, Y, ZZ, ZZZ) with x = X / ZZ, y = Y / ZZZ, ZZ^3 = ZZZ^2
 * ============================================================================ */

static inline void pt521_xyzz_set_inf(pt521_xyzz_t *p) {
    memset(p, 0, sizeof(*p));
    p->X.d[0] = 1ULL;
    p->Y.d[0] = 1ULL;
}

/* XYZZ doubling dbl-2008-s-1 (a = -3): 7M + 2S */
static void pt521_xyzz_dbl(pt521_xyzz_t *r, const pt521_xyzz_t *p1) {
    fe521_t U, V, W, S, M, t1, t2, X3, Y3, ZZ3, ZZZ3;

    fe521_mul2_nr(&U, &p1->Y);
    fe521_sqr(&V, &U);
    fe521_mul(&W, &U, &V);
    fe521_mul(&S, &p1->X, &V);
    fe521_sub_nr2(&t1, &p1->X, &p1->ZZ);
    fe521_add_nr(&t2, &p1->X, &p1->ZZ);
    fe521_mul(&M, &t1, &t2);
    fe521_mul3_nr(&M, &M);
    fe521_sqr(&X3, &M);
    fe521_mul2_nr(&t1, &S);
    fe521_sub4(&X3, &X3, &t1);
    fe521_sub_nr2(&t1, &S, &X3);
    fe521_mul(&Y3, &M, &t1);
    fe521_mul(&t2, &W, &p1->Y);
    fe521_sub2(&Y3, &Y3, &t2);
    fe521_mul(&ZZ3, &V, &p1->ZZ);
    fe521_mul(&ZZZ3, &W, &p1->ZZZ);

    r->X = X3;
    r->Y = Y3;
    r->ZZ = ZZ3;
    r->ZZZ = ZZZ3;
}

/* XYZZ mixed addition madd-2008-s (p2 affine): 7M + 2S */
static void pt521_xyzz_madd(pt521_xyzz_t *r, const pt521_xyzz_t *p1, const pt521_aff_t *p2) {
    if (fe521_is_zero_vartime_wr(&p1->ZZ)) {
        r->X = p2->X;
        r->Y = p2->Y;
        r->ZZ = FE521_ONE;
        r->ZZZ = FE521_ONE;
        return;
    }

    fe521_t U2, S2, P, R, PP, PPP, Q, t1, t2, X3, Y3, ZZ3, ZZZ3;
    fe521_mul(&U2, &p2->X, &p1->ZZ);
    fe521_mul(&S2, &p2->Y, &p1->ZZZ);
    fe521_sub2(&P, &U2, &p1->X);
    fe521_sub2(&R, &S2, &p1->Y);
    if (fe521_is_zero_vartime_wr(&P)) {
        if (fe521_is_zero_vartime_wr(&R)) {
            pt521_xyzz_dbl(r, p1);
        } else {
            pt521_xyzz_set_inf(r);
        }
        return;
    }

    fe521_sqr(&PP, &P);
    fe521_mul(&PPP, &P, &PP);
    fe521_mul(&Q, &p1->X, &PP);
    fe521_sqr(&X3, &R);
    fe521_mul2_nr(&t1, &Q);
    fe521_add_nr(&t1, &t1, &PPP);
    fe521_sub4(&X3, &X3, &t1);
    fe521_sub_nr2(&t1, &Q, &X3);
    fe521_mul(&Y3, &R, &t1);
    fe521_mul(&t2, &p1->Y, &PPP);
    fe521_sub2(&Y3, &Y3, &t2);
    fe521_mul(&ZZ3, &p1->ZZ, &PP);
    fe521_mul(&ZZZ3, &p1->ZZZ, &PPP);

    r->X = X3;
    r->Y = Y3;
    r->ZZ = ZZ3;
    r->ZZZ = ZZZ3;
}

/* XYZZ general addition add-2008-s: 12M + 2S */
static void pt521_xyzz_add(pt521_xyzz_t *r, const pt521_xyzz_t *p1, const pt521_xyzz_t *p2) {
    if (fe521_is_zero_vartime_wr(&p1->ZZ)) {
        *r = *p2;
        return;
    }
    if (fe521_is_zero_vartime_wr(&p2->ZZ)) {
        *r = *p1;
        return;
    }

    fe521_t U1, U2, S1, S2, P, R, PP, PPP, Q, t1, t2, X3, Y3, ZZ3, ZZZ3;
    fe521_mul(&U1, &p1->X, &p2->ZZ);
    fe521_mul(&U2, &p2->X, &p1->ZZ);
    fe521_mul(&S1, &p1->Y, &p2->ZZZ);
    fe521_mul(&S2, &p2->Y, &p1->ZZZ);
    fe521_sub2(&P, &U2, &U1);
    fe521_sub2(&R, &S2, &S1);
    if (fe521_is_zero_vartime_wr(&P)) {
        if (fe521_is_zero_vartime_wr(&R)) {
            pt521_xyzz_dbl(r, p1);
        } else {
            pt521_xyzz_set_inf(r);
        }
        return;
    }

    fe521_sqr(&PP, &P);
    fe521_mul(&PPP, &P, &PP);
    fe521_mul(&Q, &U1, &PP);
    fe521_sqr(&X3, &R);
    fe521_mul2_nr(&t1, &Q);
    fe521_add_nr(&t1, &t1, &PPP);
    fe521_sub4(&X3, &X3, &t1);
    fe521_sub_nr2(&t1, &Q, &X3);
    fe521_mul(&Y3, &R, &t1);
    fe521_mul(&t2, &S1, &PPP);
    fe521_sub2(&Y3, &Y3, &t2);
    fe521_mul(&t1, &p1->ZZ, &p2->ZZ);
    fe521_mul(&ZZ3, &t1, &PP);
    fe521_mul(&t2, &p1->ZZZ, &p2->ZZZ);
    fe521_mul(&ZZZ3, &t2, &PPP);

    r->X = X3;
    r->Y = Y3;
    r->ZZ = ZZ3;
    r->ZZZ = ZZZ3;
}

static inline int pt521_xyzz_is_affine(const pt521_xyzz_t *p) {
    /* ZZ == 1 alone also allows ZZZ == -1 (since ZZ^3 == ZZZ^2); require both == 1. */
    return fe521_is_literal_one(&p->ZZ) && fe521_is_literal_one(&p->ZZZ);
}

static void pt521_xyzz_to_jac(pt521_jac_t *out, const pt521_xyzz_t *in) {
    if (fe521_is_zero_vartime_wr(&in->ZZ)) {
        pt521_jac_set_inf(out);
        return;
    }
    if (pt521_xyzz_is_affine(in)) {
        out->X = in->X;
        out->Y = in->Y;
        out->Z = FE521_ONE;
        return;
    }
    fe521_mul(&out->X, &in->X, &in->ZZ);
    fe521_mul(&out->Y, &in->Y, &in->ZZZ);
    out->Z = in->ZZ;
}

/*
 * Co-Z doubling-with-update (DBLU, a = -3, 3M + 5S):
 * Outputs dbl_xy = 2*p1 and p1_xy = p1 scaled to share the same Z = z2_out.
 */
static void pt521_coz_dblu(pt521_aff_t *dbl_xy, pt521_aff_t *p1_xy,
                           fe521_t *z2_out, const pt521_jac_t *p1) {
    fe521_t delta, gamma, beta, alpha, t1, t2, X3, Y3, Z3, X1p, Y1p;

    fe521_sqr(&delta, &p1->Z);
    fe521_sqr(&gamma, &p1->Y);
    fe521_mul(&beta, &p1->X, &gamma);
    fe521_sub_nr2(&t1, &p1->X, &delta);
    fe521_add_nr(&t2, &p1->X, &delta);
    fe521_mul(&alpha, &t1, &t2);
    fe521_mul3_nr(&alpha, &alpha);
    fe521_sqr(&X3, &alpha);
    fe521_mul8_nr(&t2, &beta);
    fe521_sub16(&X3, &X3, &t2);
    fe521_add_nr(&Z3, &p1->Y, &p1->Z);
    fe521_sqr(&Z3, &Z3);
    fe521_sub_nr2(&Z3, &Z3, &gamma);
    fe521_sub2(&Z3, &Z3, &delta);
    fe521_mul4_nr(&t1, &beta);
    X1p = t1;
    fe521_weak_reduce(&X1p);
    fe521_sub_nr2(&t1, &t1, &X3);
    fe521_mul(&Y3, &alpha, &t1);
    fe521_sqr(&t2, &gamma);
    fe521_mul8_nr(&t2, &t2);
    Y1p = t2;
    fe521_weak_reduce(&Y1p);
    fe521_sub16(&Y3, &Y3, &t2);

    dbl_xy->X = X3;
    dbl_xy->Y = Y3;
    p1_xy->X = X1p;
    p1_xy->Y = Y1p;
    *z2_out = Z3;
}

/*
 * Meloni Co-Z addition-with-update (ZADDU, 4M + 2S):
 * Given p1, p2 sharing Z with p1.X != p2.X, computes sum_xy = p1 + p2 and
 * p1_upd = p1 scaled to the new common Z' = Z * h_out. Returns 0 if H == 0.
 */
static int pt521_coz_zaddu(pt521_aff_t *sum_xy, pt521_aff_t *p1_upd, fe521_t *h_out,
                           const pt521_aff_t *p1, const pt521_aff_t *p2) {
    fe521_t H, A, B, C, D, t1, t2, X3, Y3, Y1p;

    fe521_sub2(&H, &p2->X, &p1->X);
    if (fe521_is_zero_vartime_wr(&H)) {
        return 0;
    }
    fe521_sqr(&A, &H);
    fe521_mul(&B, &p1->X, &A);
    fe521_mul(&C, &p2->X, &A);
    fe521_sub_nr2(&t1, &p2->Y, &p1->Y);
    fe521_sqr(&D, &t1);
    fe521_add_nr(&t2, &B, &C);
    fe521_sub4(&X3, &D, &t2);
    fe521_sub_nr2(&t2, &C, &B);
    fe521_mul(&Y1p, &p1->Y, &t2);
    fe521_sub_nr2(&t2, &B, &X3);
    fe521_mul(&Y3, &t1, &t2);
    fe521_sub2(&Y3, &Y3, &Y1p);

    sum_xy->X = X3;
    sum_xy->Y = Y3;
    p1_upd->X = B;
    p1_upd->Y = Y1p;
    *h_out = H;
    return 1;
}

/*
 * Build table_sz odd multiples (1P, 3P, ..., (2*table_sz - 1)P) in Co-Z form
 * with a single final Z-coordinate z_final = z_0 * prod(h_chain[1..table_sz-1]).
 * Returns 1 on success, 0 if a degenerate H == 0 collision occurred.
 */
static int pt521_coz_odd_multiples_build(pt521_aff_t *xy_out, fe521_t *h_chain,
                                         fe521_t *z_final, const pt521_proj_t *p,
                                         size_t table_sz) {
    pt521_jac_t p_jac;
    pt521_proj_to_jac(&p_jac, p);

    pt521_aff_t d_xy;
    fe521_t z_acc;
    pt521_coz_dblu(&d_xy, &xy_out[0], &z_acc, &p_jac);
    if (fe521_is_zero_vartime_wr(&z_acc)) {
        return 0;
    }

    for (size_t j = 1; j < table_sz; ++j) {
        if (!pt521_coz_zaddu(&xy_out[j], &d_xy, &h_chain[j], &d_xy, &xy_out[j - 1U])) {
            return 0;
        }
        fe521_mul(&z_acc, &z_acc, &h_chain[j]);
    }
    *z_final = z_acc;
    return 1;
}

/* Unwind z_final_inv through h_chain to convert all table_sz Co-Z points to affine. */
static void pt521_coz_odd_multiples_finish(pt521_aff_t *aff_out,
                                           const pt521_aff_t *xy_in,
                                           const fe521_t *h_chain,
                                           size_t table_sz,
                                           const fe521_t *z_final_inv,
                                           const pt521_proj_t *orig_p) {
    int orig_is_aff = fe521_is_literal_one(&orig_p->Z);
    fe521_t zi = *z_final_inv;
    for (size_t rev = 0; rev < table_sz; ++rev) {
        size_t j = table_sz - 1U - rev;
        if (j == 0 && orig_is_aff) {
            aff_out[0].X = orig_p->X;
            aff_out[0].Y = orig_p->Y;
            break;
        }
        fe521_t zi2, zi3;
        fe521_sqr(&zi2, &zi);
        fe521_mul(&zi3, &zi2, &zi);
        fe521_mul(&aff_out[j].X, &xy_in[j].X, &zi2);
        fe521_mul(&aff_out[j].Y, &xy_in[j].Y, &zi3);
        if (j > 0) {
            fe521_mul(&zi, &zi, &h_chain[j]);
        }
    }
}

/* Batch-convert n non-infinity Jacobian points to affine with one variable-time inversion. */
static void pt521_jac_batch_to_aff(pt521_aff_t *aff_out,
                                   const pt521_jac_t *pts,
                                   fe521_t *pref,
                                   size_t n) {
    if (n == 0) return;

    fe521_t prod = FE521_ONE;
    for (size_t i = 0; i < n; ++i) {
        pref[i] = prod;
        if (!fe521_is_zero_vartime_wr(&pts[i].Z) && !fe521_is_literal_one(&pts[i].Z)) {
            fe521_mul(&prod, &prod, &pts[i].Z);
        }
    }

    fe521_t inv_acc;
    if (fe521_is_literal_one(&prod)) {
        inv_acc = FE521_ONE;
    } else {
        fe521_inv_vartime(&inv_acc, &prod);
    }

    for (size_t rev = 0; rev < n; ++rev) {
        size_t i = n - 1U - rev;
        if (fe521_is_zero_vartime_wr(&pts[i].Z)) {
            memset(&aff_out[i], 0, sizeof(aff_out[i]));
        } else if (fe521_is_literal_one(&pts[i].Z)) {
            aff_out[i].X = pts[i].X;
            aff_out[i].Y = pts[i].Y;
        } else {
            fe521_t zi, zi2, zi3;
            fe521_mul(&zi, &inv_acc, &pref[i]);
            fe521_mul(&inv_acc, &inv_acc, &pts[i].Z);
            fe521_sqr(&zi2, &zi);
            fe521_mul(&zi3, &zi2, &zi);
            fe521_mul(&aff_out[i].X, &pts[i].X, &zi2);
            fe521_mul(&aff_out[i].Y, &pts[i].Y, &zi3);
        }
    }
}

/* Constant-time 16-entry affine point table lookup (touches all 16 entries) */
static void pt521_select_16_aff_ct(pt521_aff_t *out,
                                   const pt521_aff_t table[16],
                                   uint64_t idx) {
    pt521_aff_t acc;
    memset(&acc, 0, sizeof(acc));
    for (uint64_t k = 0; k < 16ULL; ++k) {
        uint64_t mask = ct_eq_mask_u64(k, idx);
        for (size_t i = 0; i < 9; ++i) {
            acc.X.d[i] |= table[k].X.d[i] & mask;
            acc.Y.d[i] |= table[k].Y.d[i] & mask;
        }
    }
    *out = acc;
    p521_backend_memzero(&acc, sizeof(acc));
}

/* ============================================================================
 * Context
 * ============================================================================ */

p521_ctx_t *p521_backend_ctx_create(void) {
    p521_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return NULL;
    ctx->initialized = 1U;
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
 * Randomness, Cleansing, Constant-Time Compare (Zero External Dependencies)
 * ============================================================================ */

#if (defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))) || \
    defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
#define P521_HAVE_EXPLICIT_BZERO 1
#endif

#if !defined(_WIN32) && !defined(P521_HAVE_EXPLICIT_BZERO)
typedef void *(*p521_memset_fn_t)(void *, int, size_t);
static volatile p521_memset_fn_t p521_volatile_memset = memset;
#endif

void p521_backend_memzero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#elif defined(__APPLE__) || defined(__STDC_LIB_EXT1__)
    if (len <= (size_t)RSIZE_MAX) {
        (void)memset_s(ptr, (rsize_t)len, 0, (rsize_t)len);
    } else {
        (void)p521_volatile_memset(ptr, 0, len);
    }
#elif defined(P521_HAVE_EXPLICIT_BZERO)
    explicit_bzero(ptr, len);
#else
    (void)p521_volatile_memset(ptr, 0, len);
#endif
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
}

void p521_memzero(void *ptr, size_t len) {
    p521_backend_memzero(ptr, len);
}

p521_status_t p521_backend_rand_bytes(uint8_t *out, size_t len) {
    if (!out && len > 0) return P521_ERR_INVALID_ARG;
    if (len == 0) return P521_OK;
    if (len > (size_t)INT32_MAX) return P521_ERR_INVALID_ARG;
#if defined(P521_CUSTOM_RNG)
    p521_status_t st = p521_custom_rand_bytes(out, len);
    if (st != P521_OK) {
        p521_backend_memzero(out, len);
    }
    return st;
#elif defined(_WIN32)
    NTSTATUS status = BCryptGenRandom(NULL, out, (ULONG)len,
                                      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status < 0) {
        p521_backend_memzero(out, len);
        return P521_ERR_BACKEND;
    }
    return P521_OK;
#elif defined(__APPLE__) || defined(__ANDROID__) || defined(__FreeBSD__) || \
      defined(__OpenBSD__) || defined(__NetBSD__) || defined(__DragonFly__)
    arc4random_buf(out, len);
    return P521_OK;
#elif defined(__linux__)
    size_t done = 0;
    while (done < len) {
        ssize_t got = getrandom(out + done, len - done, 0U);
        if (got < 0) {
            if (errno == EINTR) continue;
            p521_backend_memzero(out, len);
            return P521_ERR_BACKEND;
        }
        if (got == 0) {
            p521_backend_memzero(out, len);
            return P521_ERR_BACKEND;
        }
        done += (size_t)got;
    }
    return P521_OK;
#else
#error "Unsupported platform: define P521_CUSTOM_RNG and provide p521_custom_rand_bytes"
#endif
}

int p521_backend_ct_memcmp(const void *a, const void *b, size_t len) {
    if (len == 0) return 0;
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint64_t diff = 0ULL;
    for (size_t i = 0; i < len; ++i) {
        diff = ct_barrier_u64(diff | (uint64_t)(pa[i] ^ pb[i]));
    }
    return (int)(ct_nonzero_mask_u64(diff) & 1ULL);
}

/* ============================================================================
 * Point Operations (NIST P-521)
 * ============================================================================ */

#if defined(P521_INTERNAL_TESTING)
#if defined(_MSC_VER)
static __declspec(thread) size_t point_alloc_countdown;
#else
static _Thread_local size_t point_alloc_countdown;
#endif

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
    int is_inf = (int)(fe521_is_zero_mask(&p->pt.Z) & 1ULL);
    P521_DECLASSIFY(&is_inf, sizeof(is_inf));
    return is_inf;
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
    int res = (int)(eq & 1ULL);
    P521_DECLASSIFY(&res, sizeof(res));
    return res;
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

static void fe521_to_u64x9(uint64_t w[9], const fe521_t *a) {
    fe521_t f = *a;
    fe521_freeze(&f);
    w[0] =  f.d[0]        | (f.d[1] << 58);
    w[1] = (f.d[1] >>  6) | (f.d[2] << 52);
    w[2] = (f.d[2] >> 12) | (f.d[3] << 46);
    w[3] = (f.d[3] >> 18) | (f.d[4] << 40);
    w[4] = (f.d[4] >> 24) | (f.d[5] << 34);
    w[5] = (f.d[5] >> 30) | (f.d[6] << 28);
    w[6] = (f.d[6] >> 36) | (f.d[7] << 22);
    w[7] = (f.d[7] >> 42) | (f.d[8] << 16);
    w[8] = (f.d[8] >> 48);
}

p521_status_t p521_point_check_compressed(p521_ctx_t *ctx,
                                          const uint8_t in[P521_PUBKEY_SIZE]) {
    if (!ctx || !in) return P521_ERR_INVALID_ARG;
    if (in[0] != 0x02U && in[0] != 0x03U) return P521_ERR_INVALID_POINT;
    if (!p521_fe_is_canonical(ctx, in + 1)) return P521_ERR_INVALID_POINT;

    fe521_t x, x2, x3, three_x, rhs;
    fe521_from_bytes(&x, in + 1);
    fe521_sqr(&x2, &x);
    fe521_mul(&x3, &x2, &x);
    fe521_mul3_nr(&three_x, &x);
    fe521_sub4(&rhs, &x3, &three_x);
    fe521_add(&rhs, &rhs, &FE521_B);

    uint64_t w[9];
    fe521_to_u64x9(w, &rhs);
    int jac = sg_jacobi_p_var(w);
    if (jac == 1) return P521_OK;
    if (jac == 0 && in[0] == 0x02U) return P521_OK;
    return P521_ERR_INVALID_POINT;
}

p521_status_t p521_point_check_xonly(p521_ctx_t *ctx,
                                     const uint8_t x[P521_XONLY_PUBKEY_SIZE]) {
    if (!ctx || !x) return P521_ERR_INVALID_ARG;
    uint8_t comp[P521_PUBKEY_SIZE];
    comp[0] = 0x02U;
    memcpy(comp + 1, x, P521_XONLY_PUBKEY_SIZE);
    return p521_point_check_compressed(ctx, comp);
}

p521_status_t p521_point_to_compressed(p521_ctx_t *ctx, uint8_t out[P521_PUBKEY_SIZE],
                                       const p521_point_t *p) {
    if (!ctx || !out || !p) return P521_ERR_INVALID_ARG;
    uint64_t is_inf = fe521_is_zero_mask(&p->pt.Z);
    P521_DECLASSIFY(&is_inf, sizeof(is_inf));
    if (is_inf) return P521_ERR_INVALID_POINT;

    fe521_t zi, x, y;
    fe521_inv_ct(&zi, &p->pt.Z);
    fe521_mul(&x, &p->pt.X, &zi);
    fe521_mul(&y, &p->pt.Y, &zi);
    fe521_freeze(&y);

    out[0] = (uint8_t)(0x02U | (uint8_t)(y.d[0] & 1ULL));
    fe521_to_bytes(out + 1, &x);
    P521_DECLASSIFY(out, P521_PUBKEY_SIZE);

    p521_backend_memzero(&zi, sizeof(zi));
    p521_backend_memzero(&x, sizeof(x));
    p521_backend_memzero(&y, sizeof(y));
    return P521_OK;
}

p521_status_t p521_points_to_compressed_batch(p521_ctx_t *ctx,
                                              uint8_t *const *outs,
                                              p521_point_t *const *pts,
                                              size_t n) {
    if (!ctx) return P521_ERR_INVALID_ARG;
    if (n == 0) return P521_OK;
    if (!outs || !pts) return P521_ERR_INVALID_ARG;
    if (n == 1) {
        return p521_point_to_compressed(ctx, outs[0], pts[0]);
    }

    uint64_t any_inf = 0ULL;
    for (size_t i = 0; i < n; ++i) {
        if (!outs[i] || !pts[i]) return P521_ERR_INVALID_ARG;
        any_inf |= fe521_is_zero_mask(&pts[i]->pt.Z);
    }
    P521_DECLASSIFY(&any_inf, sizeof(any_inf));
    if (any_inf != 0ULL) return P521_ERR_INVALID_POINT;

    fe521_t pref_stack[16];
    fe521_t *pref = pref_stack;
    if (n > 16U) {
        pref = calloc(n, sizeof(*pref));
        if (!pref) return P521_ERR_ALLOC;
    }

    fe521_t prod = FE521_ONE;
    for (size_t i = 0; i < n; ++i) {
        pref[i] = prod;
        fe521_mul(&prod, &prod, &pts[i]->pt.Z);
    }

    fe521_t inv_acc, zi, x, y;
    fe521_inv_ct(&inv_acc, &prod);

    for (size_t rev = 0; rev < n; ++rev) {
        size_t i = n - 1U - rev;
        fe521_mul(&zi, &inv_acc, &pref[i]);
        fe521_mul(&inv_acc, &inv_acc, &pts[i]->pt.Z);
        fe521_mul(&x, &pts[i]->pt.X, &zi);
        fe521_mul(&y, &pts[i]->pt.Y, &zi);
        fe521_freeze(&y);
        outs[i][0] = (uint8_t)(0x02U | (uint8_t)(y.d[0] & 1ULL));
        fe521_to_bytes(outs[i] + 1, &x);
        P521_DECLASSIFY(outs[i], P521_PUBKEY_SIZE);
    }

    p521_backend_memzero(&prod, sizeof(prod));
    p521_backend_memzero(&inv_acc, sizeof(inv_acc));
    p521_backend_memzero(&zi, sizeof(zi));
    p521_backend_memzero(&x, sizeof(x));
    p521_backend_memzero(&y, sizeof(y));
    p521_backend_memzero(pref, n * sizeof(*pref));
    if (pref != pref_stack) {
        free(pref);
    }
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
    uint64_t is_inf = fe521_is_zero_mask(&p->pt.Z);
    P521_DECLASSIFY(&is_inf, sizeof(is_inf));
    if (is_inf) return -1;
    fe521_t zi, y;
    fe521_inv_ct(&zi, &p->pt.Z);
    fe521_mul(&y, &p->pt.Y, &zi);
    fe521_freeze(&y);
    int odd = (int)(y.d[0] & 1ULL);
    P521_DECLASSIFY(&odd, sizeof(odd));
    p521_backend_memzero(&zi, sizeof(zi));
    p521_backend_memzero(&y, sizeof(y));
    return odd;
}

int p521_point_verify_xonly_even(p521_ctx_t *ctx, const p521_point_t *p,
                                 const uint8_t expected_x[P521_XONLY_PUBKEY_SIZE]) {
    if (!ctx || !p || !expected_x) return 0;
    if (!p521_fe_is_canonical(ctx, expected_x)) return 0;
    if (fe521_is_zero_vartime_wr(&p->pt.Z)) return 0;

    /* Fast projective x-check: X == expected_x * Z (mod p) before inverting Z */
    fe521_t rx, rhs, diff;
    fe521_from_bytes(&rx, expected_x);
    if (fe521_is_literal_one(&p->pt.Z)) {
        fe521_sub2(&diff, &p->pt.X, &rx);
        if (!fe521_is_zero_vartime_wr(&diff)) return 0;
        fe521_t y = p->pt.Y;
        fe521_freeze(&y);
        return (y.d[0] & 1ULL) == 0ULL;
    }

    fe521_mul(&rhs, &rx, &p->pt.Z);
    fe521_sub2(&diff, &p->pt.X, &rhs);
    if (!fe521_is_zero_vartime_wr(&diff)) return 0;

    fe521_t zi, y;
    fe521_inv_vartime(&zi, &p->pt.Z);
    fe521_mul(&y, &p->pt.Y, &zi);
    fe521_freeze(&y);
    return (y.d[0] & 1ULL) == 0ULL;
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

static inline void pt521_cmov_proj_ct(pt521_proj_t *dst, const pt521_proj_t *src, uint64_t mask) {
    for (size_t i = 0; i < 9; ++i) {
        dst->X.d[i] = (dst->X.d[i] & ~mask) | (src->X.d[i] & mask);
        dst->Y.d[i] = (dst->Y.d[i] & ~mask) | (src->Y.d[i] & mask);
        dst->Z.d[i] = (dst->Z.d[i] & ~mask) | (src->Z.d[i] & mask);
    }
}

/*
 * Constant-time signed 5-bit Booth recoding of canonical scalar k (< n < 2^521)
 * into 104 signed digits in [-15, 16] plus top digit in {0, 1, 2} at bit 520.
 * Precondition: k->d[8] < 2^9 (always satisfied by canonical p521_scalar_t).
 */
static void scalar_recode_s5_ct(uint64_t mag[104], uint64_t neg_mask[104],
                                uint64_t *top_out, const p521_scalar_t *k) {
    uint64_t carry = 0ULL;
    for (size_t m = 0; m < 104U; ++m) {
        size_t bit_pos = m * 5U;
        size_t limb_idx = bit_pos / 64U;
        unsigned int shift = (unsigned int)(bit_pos % 64U);
        uint64_t val = k->d[limb_idx] >> shift;
        if (shift > 59U) {
            val |= k->d[limb_idx + 1U] << (64U - shift);
        }
        uint64_t raw = (val & 0x1FULL) + carry; /* 0..32 */
        carry = (raw + 15ULL) >> 5;             /* 1 iff raw >= 17 */
        uint64_t nm = ct_barrier_u64(0ULL - carry);
        mag[m] = (raw & ~nm) | ((32ULL - raw) & nm); /* 0..16 */
        neg_mask[m] = nm;
    }
    *top_out = ((k->d[8] >> 8) & 1ULL) + carry; /* 0..2 */
}

p521_status_t p521_point_mul_gen(p521_ctx_t *ctx, p521_point_t *r, const p521_scalar_t *k) {
    if (!ctx || !r || !k) return P521_ERR_INVALID_ARG;

    uint64_t mag[104];
    uint64_t neg_mask[104];
    uint64_t top_d = 0ULL;
    scalar_recode_s5_ct(mag, neg_mask, &top_d, k);

    /*
     * Initialize Jacobian accumulator to C * G where C = 33 * 2^500.
     * Across all 4 passes and 26 teeth (d in [-15, 16], tooth <= 16 * 2^(20*j)),
     * every intermediate accumulator scalar A satisfies unconditionally:
     *   16.9999 * 2^500 <= A - |T| <= A + |T| <= n - 474607 * 2^500 < n
     * so acc is never O and never equals +/- T[j][d] (even for dummy d == 0 steps).
     * Finally, select P521_COMB_FINAL[top_d] = (top_d * 2^520 - 2^15 * C) * G
     * in constant time and finish with one complete pt521_rcb_madd (handles k = 0).
     */
    pt521_jac_t acc, tmp;
    pt521_aff_t sel;
    fe521_t neg_y, z2;
    pt521_proj_t proj_acc;
    acc.X = P521_COMB_OFFSET.X;
    acc.Y = P521_COMB_OFFSET.Y;
    acc.Z = FE521_ONE;

    for (int s = 3; s >= 0; --s) {
        if (s < 3) {
            pt521_jac_dbl(&acc, &acc);
            pt521_jac_dbl(&acc, &acc);
            pt521_jac_dbl(&acc, &acc);
            pt521_jac_dbl(&acc, &acc);
            pt521_jac_dbl(&acc, &acc);
        }
        for (size_t j = 0; j < 26U; ++j) {
            size_t m = j * 4U + (size_t)s;
            uint64_t d = mag[m];
            uint64_t nm = neg_mask[m];
            uint64_t nz = ct_nonzero_mask_u64(d);
            uint64_t idx = (d - 1ULL) & nz;

            pt521_select_16_aff_ct(&sel, P521_G_COMB[j], idx);
            fe521_neg(&neg_y, &sel.Y);
            for (size_t i = 0; i < 9; ++i) {
                sel.Y.d[i] = (sel.Y.d[i] & ~nm) | (neg_y.d[i] & nm);
            }
            pt521_jac_madd_incomplete(&tmp, &acc, &sel);
            pt521_cmov_jac_ct(&acc, &tmp, nz);
        }
    }

    /* Constant-time select P521_COMB_FINAL[top_d] for top_d in {0, 1, 2} */
    uint64_t top_one = ct_eq_mask_u64(top_d, 1ULL);
    uint64_t top_two = ct_eq_mask_u64(top_d, 2ULL);
    for (size_t i = 0; i < 9; ++i) {
        uint64_t x01 = (P521_COMB_FINAL[0].X.d[i] & ~top_one) | (P521_COMB_FINAL[1].X.d[i] & top_one);
        uint64_t y01 = (P521_COMB_FINAL[0].Y.d[i] & ~top_one) | (P521_COMB_FINAL[1].Y.d[i] & top_one);
        sel.X.d[i] = (x01 & ~top_two) | (P521_COMB_FINAL[2].X.d[i] & top_two);
        sel.Y.d[i] = (y01 & ~top_two) | (P521_COMB_FINAL[2].Y.d[i] & top_two);
    }

    /* Branchless Jacobian -> projective (acc.Z != 0 unconditionally), then complete add */
    fe521_sqr(&z2, &acc.Z);
    fe521_mul(&proj_acc.X, &acc.X, &acc.Z);
    proj_acc.Y = acc.Y;
    fe521_mul(&proj_acc.Z, &z2, &acc.Z);
    pt521_rcb_madd(&r->pt, &proj_acc, &sel);

    p521_backend_memzero(mag, sizeof(mag));
    p521_backend_memzero(neg_mask, sizeof(neg_mask));
    p521_backend_memzero(&top_d, sizeof(top_d));
    p521_backend_memzero(&top_one, sizeof(top_one));
    p521_backend_memzero(&top_two, sizeof(top_two));
    p521_backend_memzero(&acc, sizeof(acc));
    p521_backend_memzero(&tmp, sizeof(tmp));
    p521_backend_memzero(&sel, sizeof(sel));
    p521_backend_memzero(&neg_y, sizeof(neg_y));
    p521_backend_memzero(&z2, sizeof(z2));
    p521_backend_memzero(&proj_acc, sizeof(proj_acc));
    return P521_OK;
}

p521_status_t p521_point_mul(p521_ctx_t *ctx, p521_point_t *r,
                             const p521_scalar_t *k, const p521_point_t *p) {
    if (!ctx || !r || !k || !p) return P521_ERR_INVALID_ARG;

    /* Replace infinity input with G branchlessly so all 16 table entries have Z != 0 */
    uint64_t p_is_inf = fe521_is_zero_mask(&p->pt.Z);
    pt521_proj_t g_proj = { FE521_GX, FE521_GY, FE521_ONE };
    pt521_proj_t p_safe = p->pt;
    pt521_cmov_proj_ct(&p_safe, &g_proj, p_is_inf);

    /* Build 1*P .. 16*P in complete RCB projective, then CT batch-convert to affine */
    pt521_proj_t proj_tbl[16];
    proj_tbl[0] = p_safe;
    pt521_rcb_dbl(&proj_tbl[1], &proj_tbl[0]);
    for (size_t d = 2; d < 16U; ++d) {
        pt521_rcb_add(&proj_tbl[d], &proj_tbl[d - 1U], &proj_tbl[0]);
    }

    fe521_t pref[16];
    fe521_t prod = FE521_ONE;
    for (size_t i = 0; i < 16U; ++i) {
        pref[i] = prod;
        fe521_mul(&prod, &prod, &proj_tbl[i].Z);
    }
    fe521_t inv_acc, zi;
    fe521_inv_ct(&inv_acc, &prod);
    pt521_aff_t aff_tbl[16];
    for (size_t rev = 0; rev < 16U; ++rev) {
        size_t i = 15U - rev;
        fe521_mul(&zi, &inv_acc, &pref[i]);
        fe521_mul(&inv_acc, &inv_acc, &proj_tbl[i].Z);
        fe521_mul(&aff_tbl[i].X, &proj_tbl[i].X, &zi);
        fe521_mul(&aff_tbl[i].Y, &proj_tbl[i].Y, &zi);
    }

    uint64_t mag[104];
    uint64_t neg_mask[104];
    uint64_t top_d = 0ULL;
    scalar_recode_s5_ct(mag, neg_mask, &top_d, k);

    pt521_jac_t acc, tmp;
    pt521_aff_t sel;
    fe521_t neg_y, z2;
    pt521_jac_set_inf(&acc);

    /* Initialize acc from top_d * P (top_d in {0, 1, 2}) */
    uint64_t top_nz = ct_nonzero_mask_u64(top_d);
    uint64_t top_two = ct_eq_mask_u64(top_d, 2ULL);
    for (size_t i = 0; i < 9; ++i) {
        sel.X.d[i] = (aff_tbl[0].X.d[i] & ~top_two) | (aff_tbl[1].X.d[i] & top_two);
        sel.Y.d[i] = (aff_tbl[0].Y.d[i] & ~top_two) | (aff_tbl[1].Y.d[i] & top_two);
    }
    tmp.X = sel.X;
    tmp.Y = sel.Y;
    tmp.Z = FE521_ONE;
    pt521_cmov_jac_ct(&acc, &tmp, top_nz);

    for (size_t rev = 0; rev < 104U; ++rev) {
        size_t m = 103U - rev;
        pt521_jac_dbl(&acc, &acc);
        pt521_jac_dbl(&acc, &acc);
        pt521_jac_dbl(&acc, &acc);
        pt521_jac_dbl(&acc, &acc);
        pt521_jac_dbl(&acc, &acc);

        uint64_t d = mag[m];
        uint64_t nm = neg_mask[m];
        uint64_t nz = ct_nonzero_mask_u64(d);
        uint64_t idx = (d - 1ULL) & nz;

        pt521_select_16_aff_ct(&sel, aff_tbl, idx);
        fe521_neg(&neg_y, &sel.Y);
        for (size_t i = 0; i < 9; ++i) {
            sel.Y.d[i] = (sel.Y.d[i] & ~nm) | (neg_y.d[i] & nm);
        }
        pt521_jac_madd_ct(&tmp, &acc, &sel);
        pt521_cmov_jac_ct(&acc, &tmp, nz);
    }

    /* Branchless Jacobian -> projective, masking to O if acc == O or input P == O */
    uint64_t out_inf = p_is_inf | fe521_is_zero_mask(&acc.Z);
    pt521_proj_t res, inf_proj;
    pt521_set_inf(&inf_proj);
    fe521_sqr(&z2, &acc.Z);
    fe521_mul(&res.X, &acc.X, &acc.Z);
    res.Y = acc.Y;
    fe521_mul(&res.Z, &z2, &acc.Z);
    pt521_cmov_proj_ct(&res, &inf_proj, out_inf);
    r->pt = res;

    p521_backend_memzero(&p_safe, sizeof(p_safe));
    p521_backend_memzero(proj_tbl, sizeof(proj_tbl));
    p521_backend_memzero(aff_tbl, sizeof(aff_tbl));
    p521_backend_memzero(pref, sizeof(pref));
    p521_backend_memzero(&prod, sizeof(prod));
    p521_backend_memzero(&inv_acc, sizeof(inv_acc));
    p521_backend_memzero(&zi, sizeof(zi));
    p521_backend_memzero(mag, sizeof(mag));
    p521_backend_memzero(neg_mask, sizeof(neg_mask));
    p521_backend_memzero(&top_d, sizeof(top_d));
    p521_backend_memzero(&top_nz, sizeof(top_nz));
    p521_backend_memzero(&top_two, sizeof(top_two));
    p521_backend_memzero(&p_is_inf, sizeof(p_is_inf));
    p521_backend_memzero(&acc, sizeof(acc));
    p521_backend_memzero(&tmp, sizeof(tmp));
    p521_backend_memzero(&sel, sizeof(sel));
    p521_backend_memzero(&neg_y, sizeof(neg_y));
    p521_backend_memzero(&z2, sizeof(z2));
    p521_backend_memzero(&res, sizeof(res));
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

/*
 * Variable-time width-w NAF recoding for public canonical scalars (< n < 2^521).
 * Supports w in [4, 8]; produces at most 522 signed digits in [-127, 127].
 */
static size_t scalar_to_wnaf(int8_t naf[522], const p521_scalar_t *s, unsigned int w) {
    uint64_t d[10];
    int top = -1;
    for (int i = 0; i < 9; ++i) {
        d[i] = s->d[i];
        if (d[i] != 0ULL) top = i;
    }
    d[9] = 0ULL;
    if (top < 0) return 0;

    uint64_t mask = (1ULL << w) - 1ULL;
    int32_t half = (int32_t)(1U << (w - 1U));
    int32_t full = (int32_t)(1U << w);
    size_t pos = 0;

    while (top >= 0 && pos < 522U) {
        if ((d[0] & 1ULL) != 0ULL) {
            int32_t val = (int32_t)(d[0] & mask);
            if (val >= half) {
                val -= full;
                uint64_t add = (uint64_t)(-val);
                uint64_t prev = d[0];
                d[0] += add;
                if (d[0] < prev) {
                    for (int i = 1; i < 10; ++i) {
                        if (++d[i] != 0ULL) {
                            if (i > top) top = i;
                            break;
                        }
                    }
                }
            } else {
                d[0] -= (uint64_t)val;
            }
            naf[pos] = (int8_t)val;
        } else {
            naf[pos] = 0;
        }
        ++pos;

        for (int i = 0; i < top; ++i) {
            d[i] = (d[i] >> 1) | (d[i + 1] << 63);
        }
        d[top] >>= 1;
        while (top >= 0 && d[top] == 0ULL) {
            --top;
        }
    }
    return pos;
}

/*
 * Variable-time public k * G using the precomputed signed 5-bit affine comb in Jacobian.
 * Precondition: k is a canonical public scalar (< n < 2^521).
 */
static void mul_gen_vartime_jac(pt521_jac_t *out, const p521_scalar_t *k) {
    pt521_jac_set_inf(out);
    if (!k || p521_scalar_is_zero(k)) return;

    int8_t digits[104];
    uint32_t carry = 0U;
    for (size_t m = 0; m < 104U; ++m) {
        uint32_t raw = scalar_extract_window(k, m * 5U, 5U) + carry;
        if (raw > 16U) {
            digits[m] = (int8_t)((int32_t)raw - 32);
            carry = 1U;
        } else {
            digits[m] = (int8_t)raw;
            carry = 0U;
        }
    }
    uint32_t top_d = (uint32_t)((k->d[8] >> 8) & 1ULL) + carry;

    pt521_jac_t acc;
    pt521_jac_set_inf(&acc);
    for (int s = 3; s >= 0; --s) {
        if (s < 3 && !fe521_is_zero_vartime_wr(&acc.Z)) {
            pt521_jac_dbl(&acc, &acc);
            pt521_jac_dbl(&acc, &acc);
            pt521_jac_dbl(&acc, &acc);
            pt521_jac_dbl(&acc, &acc);
            pt521_jac_dbl(&acc, &acc);
        }
        for (size_t j = 0; j < 26U; ++j) {
            int8_t d = digits[j * 4U + (size_t)s];
            if (d > 0) {
                pt521_jac_madd(&acc, &acc, &P521_G_COMB[j][(size_t)d - 1U]);
            } else if (d < 0) {
                pt521_aff_t neg_pt = P521_G_COMB[j][(size_t)(-d) - 1U];
                fe521_neg(&neg_pt.Y, &neg_pt.Y);
                pt521_jac_madd(&acc, &acc, &neg_pt);
            }
        }
    }
    if (top_d == 1U) {
        pt521_jac_madd(&acc, &acc, &P521_G_COMB_TOP[0]);
    } else if (top_d == 2U) {
        pt521_jac_madd(&acc, &acc, &P521_G_COMB_TOP[1]);
    }
    *out = acc;
}

/* Fallback affine odd-multiples table builder via general Jacobian add + batch inv */
static void build_odd_multiples_aff_fallback(pt521_aff_t *aff_out,
                                             const pt521_proj_t *p,
                                             size_t table_sz) {
    pt521_jac_t jac_tbl[16];
    fe521_t pref[16];
    pt521_jac_t two_p;
    pt521_proj_to_jac(&jac_tbl[0], p);
    pt521_jac_dbl(&two_p, &jac_tbl[0]);
    for (size_t k = 1; k < table_sz; ++k) {
        pt521_jac_add(&jac_tbl[k], &jac_tbl[k - 1U], &two_p);
    }
    pt521_jac_batch_to_aff(aff_out, jac_tbl, pref, table_sz);
}

/* Strauss simultaneous wNAF in Jacobian coordinates for public g_scalar * G + p_scalar * P */
p521_status_t p521_point_mul_add(p521_ctx_t *ctx, p521_point_t *r,
                                 const p521_scalar_t *g_scalar,
                                 const p521_scalar_t *p_scalar,
                                 const p521_point_t *p) {
    if (!ctx || !r) return P521_ERR_INVALID_ARG;
    if (p_scalar && !p) return P521_ERR_INVALID_ARG;

    int has_g = (g_scalar != NULL) && !p521_scalar_is_zero(g_scalar);
    int has_p = (p_scalar != NULL) && !p521_scalar_is_zero(p_scalar) &&
                !fe521_is_zero_vartime_wr(&p->pt.Z);

    if (!has_g && !has_p) {
        pt521_set_inf(&r->pt);
        return P521_OK;
    }

    /* Fast comb path when there is no P term (or P term has scalar 1) */
    if (!has_p) {
        pt521_jac_t g_acc;
        mul_gen_vartime_jac(&g_acc, g_scalar);
        pt521_jac_to_proj(&r->pt, &g_acc);
        return P521_OK;
    }
    if (p521_scalar_is_one(p_scalar)) {
        pt521_jac_t acc;
        if (has_g) {
            mul_gen_vartime_jac(&acc, g_scalar);
        } else {
            pt521_jac_set_inf(&acc);
        }
        if (fe521_is_literal_one(&p->pt.Z)) {
            pt521_aff_t p_aff = { p->pt.X, p->pt.Y };
            pt521_jac_madd(&acc, &acc, &p_aff);
        } else {
            pt521_jac_t p_jac;
            pt521_proj_to_jac(&p_jac, &p->pt);
            pt521_jac_add(&acc, &acc, &p_jac);
        }
        pt521_jac_to_proj(&r->pt, &acc);
        return P521_OK;
    }

    int8_t g_naf[522];
    int8_t p_naf[522];
    size_t p_bits = scalar_bit_length(p_scalar);
    unsigned int p_w = (p_bits > 300U) ? 6U : 5U;
    size_t p_tbl_sz = (size_t)1U << (p_w - 2U);
    size_t g_len = has_g ? scalar_to_wnaf(g_naf, g_scalar, 8U) : 0U;
    size_t p_len = scalar_to_wnaf(p_naf, p_scalar, p_w);
    size_t max_len = (g_len > p_len) ? g_len : p_len;

    /* Build affine odd multiples of P via Co-Z + 1 fast inversion */
    pt521_aff_t p_aff_tbl[16];
    pt521_aff_t p_coz_xy[16];
    fe521_t p_h[16];
    fe521_t z_final;
    if (pt521_coz_odd_multiples_build(p_coz_xy, p_h, &z_final, &p->pt, p_tbl_sz)) {
        fe521_t z_inv;
        fe521_inv_vartime(&z_inv, &z_final);
        pt521_coz_odd_multiples_finish(p_aff_tbl, p_coz_xy, p_h, p_tbl_sz, &z_inv, &p->pt);
    } else {
        build_odd_multiples_aff_fallback(p_aff_tbl, &p->pt, p_tbl_sz);
    }

    pt521_jac_t acc;
    pt521_jac_set_inf(&acc);

    for (size_t rev = 0; rev < max_len; ++rev) {
        size_t bit = max_len - 1U - rev;
        if (!fe521_is_zero_vartime_wr(&acc.Z)) {
            pt521_jac_dbl(&acc, &acc);
        }
        if (bit < g_len) {
            int8_t gd = g_naf[bit];
            if (gd > 0) {
                pt521_jac_madd(&acc, &acc, &P521_G_WNAF[(size_t)(gd - 1) >> 1]);
            } else if (gd < 0) {
                pt521_aff_t neg_g = P521_G_WNAF[(size_t)(-gd - 1) >> 1];
                fe521_neg(&neg_g.Y, &neg_g.Y);
                pt521_jac_madd(&acc, &acc, &neg_g);
            }
        }
        if (bit < p_len) {
            int8_t pd = p_naf[bit];
            if (pd > 0) {
                pt521_jac_madd(&acc, &acc, &p_aff_tbl[(size_t)(pd - 1) >> 1]);
            } else if (pd < 0) {
                pt521_aff_t neg_p = p_aff_tbl[(size_t)(-pd - 1) >> 1];
                fe521_neg(&neg_p.Y, &neg_p.Y);
                pt521_jac_madd(&acc, &acc, &neg_p);
            }
        }
    }

    pt521_jac_to_proj(&r->pt, &acc);
    return P521_OK;
}

/*
 * Verify public Schnorr equation s * G - e * P == R via Antipa Half-GCD:
 *   Finds signed 261-bit (v0, v1) with v0 * e == v1 (mod n), v0 != 0.
 *   Splits uG = (v0 * s mod n) = uG0 + 2^261 * uG1, and checks:
 *     uG0 * G + uG1 * (2^261 * G) + (-v1) * P + (-v0) * R == O
 *   in 261 Jacobian doublings (half of 521) with zero final inversion.
 */
int p521_point_verify_schnorr_eq(p521_ctx_t *ctx,
                                 const p521_scalar_t *s,
                                 const p521_scalar_t *e,
                                 const p521_point_t *P,
                                 const p521_point_t *R) {
    if (!ctx || !s || !e || !P || !R) return 0;

    int r_inf = fe521_is_zero_vartime_wr(&R->pt.Z);
    int p_inf = fe521_is_zero_vartime_wr(&P->pt.Z);
    int e_zero = p521_scalar_is_zero(e);

    if (e_zero || p_inf) {
        pt521_jac_t g_acc;
        mul_gen_vartime_jac(&g_acc, s);
        if (r_inf) return fe521_is_zero_vartime_wr(&g_acc.Z);
        p521_point_t g_pt;
        pt521_jac_to_proj(&g_pt.pt, &g_acc);
        return p521_point_equal(ctx, &g_pt, R);
    }
    if (r_inf) {
        p521_scalar_t neg_e;
        p521_point_t chk;
        if (p521_scalar_neg(ctx, &neg_e, e) != P521_OK ||
            p521_point_mul_add(ctx, &chk, s, &neg_e, P) != P521_OK) {
            return 0;
        }
        return fe521_is_zero_vartime_wr(&chk.pt.Z);
    }

    uint64_t v0_limbs[5], v1_limbs[5];
    int v0_neg = 0;
    sg_half_gcd_n_var(v0_limbs, &v0_neg, v1_limbs, e->d);

    p521_scalar_t v0_sc, v1_sc, uG, uG0, uG1;
    memset(&v0_sc, 0, sizeof(v0_sc));
    memset(&v1_sc, 0, sizeof(v1_sc));
    memset(&uG0, 0, sizeof(uG0));
    memset(&uG1, 0, sizeof(uG1));
    memcpy(v0_sc.d, v0_limbs, sizeof(v0_limbs));
    memcpy(v1_sc.d, v1_limbs, sizeof(v1_limbs));

    if (p521_scalar_mul(ctx, &uG, &v0_sc, s) != P521_OK) return 0;
    if (v0_neg && p521_scalar_neg(ctx, &uG, &uG) != P521_OK) return 0;

    /* Split uG = uG0 + 2^261 * uG1 (both < 2^261) */
    uG0.d[0] = uG.d[0];
    uG0.d[1] = uG.d[1];
    uG0.d[2] = uG.d[2];
    uG0.d[3] = uG.d[3];
    uG0.d[4] = uG.d[4] & 0x1FULL;

    uG1.d[0] = (uG.d[4] >> 5) | (uG.d[5] << 59);
    uG1.d[1] = (uG.d[5] >> 5) | (uG.d[6] << 59);
    uG1.d[2] = (uG.d[6] >> 5) | (uG.d[7] << 59);
    uG1.d[3] = (uG.d[7] >> 5) | (uG.d[8] << 59);
    uG1.d[4] = (uG.d[8] >> 5);

    /* Apply signs into P_eff = -P and R_eff = (v0_neg ? +R : -R) */
    pt521_proj_t p_eff = P->pt;
    fe521_neg(&p_eff.Y, &p_eff.Y);
    pt521_proj_t r_eff = R->pt;
    if (!v0_neg) {
        fe521_neg(&r_eff.Y, &r_eff.Y);
    }

    /* Build affine odd-multiples tables for P_eff and R_eff with ONE fast inversion */
    pt521_aff_t p_aff_tbl[8], r_aff_tbl[8];
    pt521_aff_t p_coz_xy[8], r_coz_xy[8];
    fe521_t p_h[8], r_h[8];
    fe521_t zp, zr;
    int p_ok = pt521_coz_odd_multiples_build(p_coz_xy, p_h, &zp, &p_eff, 8U);
    int r_ok = pt521_coz_odd_multiples_build(r_coz_xy, r_h, &zr, &r_eff, 8U);
    if (p_ok && r_ok) {
        fe521_t z_prod, z_prod_inv, zp_inv, zr_inv;
        fe521_mul(&z_prod, &zp, &zr);
        fe521_inv_vartime(&z_prod_inv, &z_prod);
        fe521_mul(&zp_inv, &z_prod_inv, &zr);
        fe521_mul(&zr_inv, &z_prod_inv, &zp);
        pt521_coz_odd_multiples_finish(p_aff_tbl, p_coz_xy, p_h, 8U, &zp_inv, &p_eff);
        pt521_coz_odd_multiples_finish(r_aff_tbl, r_coz_xy, r_h, 8U, &zr_inv, &r_eff);
    } else {
        if (p_ok) {
            fe521_t zp_inv;
            fe521_inv_vartime(&zp_inv, &zp);
            pt521_coz_odd_multiples_finish(p_aff_tbl, p_coz_xy, p_h, 8U, &zp_inv, &p_eff);
        } else {
            build_odd_multiples_aff_fallback(p_aff_tbl, &p_eff, 8U);
        }
        if (r_ok) {
            fe521_t zr_inv;
            fe521_inv_vartime(&zr_inv, &zr);
            pt521_coz_odd_multiples_finish(r_aff_tbl, r_coz_xy, r_h, 8U, &zr_inv, &r_eff);
        } else {
            build_odd_multiples_aff_fallback(r_aff_tbl, &r_eff, 8U);
        }
    }

    int8_t g0_naf[522], g1_naf[522], p_naf[522], r_naf[522];
    size_t g0_len = scalar_to_wnaf(g0_naf, &uG0, 8U);
    size_t g1_len = scalar_to_wnaf(g1_naf, &uG1, 8U);
    size_t p_len  = scalar_to_wnaf(p_naf,  &v1_sc, 5U);
    size_t r_len  = scalar_to_wnaf(r_naf,  &v0_sc, 5U);
    size_t max_len = g0_len;
    if (g1_len > max_len) max_len = g1_len;
    if (p_len > max_len) max_len = p_len;
    if (r_len > max_len) max_len = r_len;

    pt521_jac_t acc;
    pt521_jac_set_inf(&acc);

    for (size_t rev = 0; rev < max_len; ++rev) {
        size_t bit = max_len - 1U - rev;
        if (!fe521_is_zero_vartime_wr(&acc.Z)) {
            pt521_jac_dbl(&acc, &acc);
        }
        if (bit < g0_len) {
            int8_t d = g0_naf[bit];
            if (d > 0) {
                pt521_jac_madd(&acc, &acc, &P521_G_WNAF[(size_t)(d - 1) >> 1]);
            } else if (d < 0) {
                pt521_aff_t neg_pt = P521_G_WNAF[(size_t)(-d - 1) >> 1];
                fe521_neg(&neg_pt.Y, &neg_pt.Y);
                pt521_jac_madd(&acc, &acc, &neg_pt);
            }
        }
        if (bit < g1_len) {
            int8_t d = g1_naf[bit];
            if (d > 0) {
                pt521_jac_madd(&acc, &acc, &P521_G_WNAF_HI[(size_t)(d - 1) >> 1]);
            } else if (d < 0) {
                pt521_aff_t neg_pt = P521_G_WNAF_HI[(size_t)(-d - 1) >> 1];
                fe521_neg(&neg_pt.Y, &neg_pt.Y);
                pt521_jac_madd(&acc, &acc, &neg_pt);
            }
        }
        if (bit < p_len) {
            int8_t d = p_naf[bit];
            if (d > 0) {
                pt521_jac_madd(&acc, &acc, &p_aff_tbl[(size_t)(d - 1) >> 1]);
            } else if (d < 0) {
                pt521_aff_t neg_pt = p_aff_tbl[(size_t)(-d - 1) >> 1];
                fe521_neg(&neg_pt.Y, &neg_pt.Y);
                pt521_jac_madd(&acc, &acc, &neg_pt);
            }
        }
        if (bit < r_len) {
            int8_t d = r_naf[bit];
            if (d > 0) {
                pt521_jac_madd(&acc, &acc, &r_aff_tbl[(size_t)(d - 1) >> 1]);
            } else if (d < 0) {
                pt521_aff_t neg_pt = r_aff_tbl[(size_t)(-d - 1) >> 1];
                fe521_neg(&neg_pt.Y, &neg_pt.Y);
                pt521_jac_madd(&acc, &acc, &neg_pt);
            }
        }
    }

    return fe521_is_zero_vartime_wr(&acc.Z);
}

static void pt521_jac_mul_u32_inplace(pt521_jac_t *acc, uint32_t scalar_u32) {
    if (scalar_u32 == 1U || fe521_is_zero_vartime_wr(&acc->Z)) return;
    if (scalar_u32 == 0U) {
        pt521_jac_set_inf(acc);
        return;
    }

    int is_aff = fe521_is_literal_one(&acc->Z);
    pt521_aff_t base_aff = { acc->X, acc->Y };
    pt521_jac_t base_jac = *acc;
    pt521_jac_t res = base_jac;

    int top_bit = 31;
    while (top_bit > 0 && ((scalar_u32 >> (unsigned int)top_bit) & 1U) == 0U) {
        --top_bit;
    }
    for (int bit = top_bit - 1; bit >= 0; --bit) {
        pt521_jac_dbl(&res, &res);
        if (((scalar_u32 >> (unsigned int)bit) & 1U) != 0U) {
            if (is_aff) {
                pt521_jac_madd(&res, &res, &base_aff);
            } else {
                pt521_jac_add(&res, &res, &base_jac);
            }
        }
    }
    *acc = res;
}

p521_status_t p521_point_mul_u32(p521_ctx_t *ctx, p521_point_t *r,
                                 uint32_t scalar_u32, const p521_point_t *p) {
    if (!ctx || !r || !p) return P521_ERR_INVALID_ARG;
    if (scalar_u32 == 0U || fe521_is_zero_vartime_wr(&p->pt.Z)) {
        return p521_point_set_infinity(ctx, r);
    }
    if (scalar_u32 == 1U) {
        return (r == p) ? P521_OK : p521_point_copy(r, p);
    }

    pt521_jac_t acc;
    pt521_proj_to_jac(&acc, &p->pt);
    pt521_jac_mul_u32_inplace(&acc, scalar_u32);
    pt521_jac_to_proj(&r->pt, &acc);
    return P521_OK;
}

p521_status_t p521_point_eval_poly_u32(p521_ctx_t *ctx, p521_point_t *out,
                                       p521_point_t *const *coeffs,
                                       size_t n_coeffs, uint32_t x_id) {
    if (!ctx || !out || (n_coeffs > 0 && !coeffs)) return P521_ERR_INVALID_ARG;
    if (n_coeffs == 0) {
        return p521_point_set_infinity(ctx, out);
    }
    for (size_t i = 0; i < n_coeffs; ++i) {
        if (!coeffs[i]) return P521_ERR_INVALID_ARG;
    }
    if (x_id == 0U) {
        return p521_point_copy(out, coeffs[0]);
    }

    pt521_jac_t acc;
    pt521_jac_set_inf(&acc);
    for (size_t k = n_coeffs; k > 0; --k) {
        if (!fe521_is_zero_vartime_wr(&acc.Z)) {
            pt521_jac_mul_u32_inplace(&acc, x_id);
        }
        const pt521_proj_t *ck = &coeffs[k - 1U]->pt;
        if (!fe521_is_zero_vartime_wr(&ck->Z)) {
            if (fe521_is_literal_one(&ck->Z)) {
                pt521_aff_t ap = { ck->X, ck->Y };
                pt521_jac_madd(&acc, &acc, &ap);
            } else {
                pt521_jac_t jp;
                pt521_proj_to_jac(&jp, ck);
                pt521_jac_add(&acc, &acc, &jp);
            }
        }
    }
    pt521_jac_to_proj(&out->pt, &acc);
    return P521_OK;
}

/* Batch-convert n projective points (Z != 0) to affine with one variable-time inversion. */
static void pt521_proj_batch_to_aff(pt521_aff_t *aff_out,
                                    uint8_t *is_inf_out,
                                    p521_point_t *const *points,
                                    fe521_t *pref,
                                    size_t n) {
    fe521_t prod = FE521_ONE;
    for (size_t i = 0; i < n; ++i) {
        pref[i] = prod;
        if (fe521_is_zero_vartime_wr(&points[i]->pt.Z)) {
            is_inf_out[i] = 1U;
        } else {
            is_inf_out[i] = 0U;
            if (!fe521_is_literal_one(&points[i]->pt.Z)) {
                fe521_mul(&prod, &prod, &points[i]->pt.Z);
            }
        }
    }

    fe521_t inv_acc;
    if (fe521_is_literal_one(&prod)) {
        inv_acc = FE521_ONE;
    } else {
        fe521_inv_vartime(&inv_acc, &prod);
    }

    for (size_t rev = 0; rev < n; ++rev) {
        size_t i = n - 1U - rev;
        if (is_inf_out[i]) {
            memset(&aff_out[i], 0, sizeof(aff_out[i]));
        } else if (fe521_is_literal_one(&points[i]->pt.Z)) {
            aff_out[i].X = points[i]->pt.X;
            aff_out[i].Y = points[i]->pt.Y;
        } else {
            fe521_t zi;
            fe521_mul(&zi, &inv_acc, &pref[i]);
            fe521_mul(&inv_acc, &inv_acc, &points[i]->pt.Z);
            fe521_mul(&aff_out[i].X, &points[i]->pt.X, &zi);
            fe521_mul(&aff_out[i].Y, &points[i]->pt.Y, &zi);
        }
    }
}

#define P521_MSM_STRAUSS_MAX 160U

/* Interleaved Jacobian Strauss wNAF with Co-Z batch-affine odd multiples */
static p521_status_t msm_strauss_jac(p521_ctx_t *ctx, p521_point_t *r,
                                     const p521_scalar_t *g_scalar,
                                     size_t n_terms,
                                     const p521_scalar_t *scalars,
                                     p521_point_t *const *points,
                                     size_t max_bits) {
    (void)ctx;
    size_t active_idx[P521_MSM_STRAUSS_MAX];
    size_t unit_idx[P521_MSM_STRAUSS_MAX];
    size_t n_active = 0;
    size_t n_unit = 0;

    for (size_t i = 0; i < n_terms; ++i) {
        if (fe521_is_zero_vartime_wr(&points[i]->pt.Z) || p521_scalar_is_zero(&scalars[i])) {
            continue;
        }
        if (p521_scalar_is_one(&scalars[i])) {
            unit_idx[n_unit++] = i;
        } else {
            active_idx[n_active++] = i;
        }
    }

    int has_g = (g_scalar != NULL) && !p521_scalar_is_zero(g_scalar);
    pt521_jac_t acc;
    pt521_jac_set_inf(&acc);

    if (n_active == 0) {
        if (has_g) {
            mul_gen_vartime_jac(&acc, g_scalar);
        }
        for (size_t u = 0; u < n_unit; ++u) {
            const pt521_proj_t *up = &points[unit_idx[u]]->pt;
            if (fe521_is_literal_one(&up->Z)) {
                pt521_aff_t ap = { up->X, up->Y };
                pt521_jac_madd(&acc, &acc, &ap);
            } else {
                pt521_jac_t jp;
                pt521_proj_to_jac(&jp, up);
                pt521_jac_add(&acc, &acc, &jp);
            }
        }
        pt521_jac_to_proj(&r->pt, &acc);
        return P521_OK;
    }

    /* With Co-Z (5M+2S per entry), w=6 (16 odd multiples) beats w=5 for 521-bit scalars */
    const unsigned int w = (max_bits > 300U) ? 6U : 5U;
    const size_t table_sz = (size_t)1U << (w - 2U);
    size_t total_tbl = n_active * table_sz;

    pt521_aff_t *coz_xy  = calloc(total_tbl, sizeof(*coz_xy));
    pt521_aff_t *aff_tbl = calloc(total_tbl, sizeof(*aff_tbl));
    fe521_t     *h_chain = calloc(total_tbl, sizeof(*h_chain));
    fe521_t     *z_fin   = calloc(n_active, sizeof(*z_fin));
    fe521_t     *z_pref  = calloc(n_active, sizeof(*z_pref));
    uint8_t     *coz_ok  = calloc(n_active, sizeof(*coz_ok));
    int8_t      *nafs    = calloc(n_active * 522U, sizeof(*nafs));
    size_t naf_len[P521_MSM_STRAUSS_MAX];

    if (!coz_xy || !aff_tbl || !h_chain || !z_fin || !z_pref || !coz_ok || !nafs) {
        free(coz_xy);
        free(aff_tbl);
        free(h_chain);
        free(z_fin);
        free(z_pref);
        free(coz_ok);
        free(nafs);
        return P521_ERR_ALLOC;
    }

    size_t max_len = 0;
    fe521_t prod = FE521_ONE;
    for (size_t k = 0; k < n_active; ++k) {
        size_t idx = active_idx[k];
        naf_len[k] = scalar_to_wnaf(&nafs[k * 522U], &scalars[idx], w);
        if (naf_len[k] > max_len) max_len = naf_len[k];

        z_pref[k] = prod;
        if (pt521_coz_odd_multiples_build(&coz_xy[k * table_sz],
                                          &h_chain[k * table_sz],
                                          &z_fin[k], &points[idx]->pt, table_sz)) {
            coz_ok[k] = 1U;
            fe521_mul(&prod, &prod, &z_fin[k]);
        } else {
            coz_ok[k] = 0U;
        }
    }

    fe521_t inv_acc;
    if (fe521_is_literal_one(&prod)) {
        inv_acc = FE521_ONE;
    } else {
        fe521_inv_vartime(&inv_acc, &prod);
    }

    for (size_t rev = 0; rev < n_active; ++rev) {
        size_t k = n_active - 1U - rev;
        size_t idx = active_idx[k];
        if (coz_ok[k]) {
            fe521_t zi;
            fe521_mul(&zi, &inv_acc, &z_pref[k]);
            fe521_mul(&inv_acc, &inv_acc, &z_fin[k]);
            pt521_coz_odd_multiples_finish(&aff_tbl[k * table_sz],
                                           &coz_xy[k * table_sz],
                                           &h_chain[k * table_sz],
                                           table_sz, &zi, &points[idx]->pt);
        } else {
            build_odd_multiples_aff_fallback(&aff_tbl[k * table_sz],
                                             &points[idx]->pt, table_sz);
        }
    }

    int8_t g_naf[522];
    int8_t g1_naf[522];
    size_t g_len = 0U;
    size_t g1_len = 0U;
    if (has_g) {
        if (max_len <= 262U) {
            /* Split g_scalar = g0 + 2^261 * g1 so G does not double loop length */
            p521_scalar_t g0, g1;
            memset(&g0, 0, sizeof(g0));
            memset(&g1, 0, sizeof(g1));
            g0.d[0] = g_scalar->d[0];
            g0.d[1] = g_scalar->d[1];
            g0.d[2] = g_scalar->d[2];
            g0.d[3] = g_scalar->d[3];
            g0.d[4] = g_scalar->d[4] & 0x1FULL;
            g1.d[0] = (g_scalar->d[4] >> 5) | (g_scalar->d[5] << 59);
            g1.d[1] = (g_scalar->d[5] >> 5) | (g_scalar->d[6] << 59);
            g1.d[2] = (g_scalar->d[6] >> 5) | (g_scalar->d[7] << 59);
            g1.d[3] = (g_scalar->d[7] >> 5) | (g_scalar->d[8] << 59);
            g1.d[4] = (g_scalar->d[8] >> 5);
            g_len = scalar_to_wnaf(g_naf, &g0, 8U);
            g1_len = scalar_to_wnaf(g1_naf, &g1, 8U);
            if (g_len > max_len) max_len = g_len;
            if (g1_len > max_len) max_len = g1_len;
        } else {
            g_len = scalar_to_wnaf(g_naf, g_scalar, 8U);
            if (g_len > max_len) max_len = g_len;
        }
    }

    for (size_t rev = 0; rev < max_len; ++rev) {
        size_t bit = max_len - 1U - rev;
        if (!fe521_is_zero_vartime_wr(&acc.Z)) {
            pt521_jac_dbl(&acc, &acc);
        }
        if (bit < g_len) {
            int8_t gd = g_naf[bit];
            if (gd > 0) {
                pt521_jac_madd(&acc, &acc, &P521_G_WNAF[(size_t)(gd - 1) >> 1]);
            } else if (gd < 0) {
                pt521_aff_t neg_g = P521_G_WNAF[(size_t)(-gd - 1) >> 1];
                fe521_neg(&neg_g.Y, &neg_g.Y);
                pt521_jac_madd(&acc, &acc, &neg_g);
            }
        }
        if (bit < g1_len) {
            int8_t gd = g1_naf[bit];
            if (gd > 0) {
                pt521_jac_madd(&acc, &acc, &P521_G_WNAF_HI[(size_t)(gd - 1) >> 1]);
            } else if (gd < 0) {
                pt521_aff_t neg_g = P521_G_WNAF_HI[(size_t)(-gd - 1) >> 1];
                fe521_neg(&neg_g.Y, &neg_g.Y);
                pt521_jac_madd(&acc, &acc, &neg_g);
            }
        }
        for (size_t k = 0; k < n_active; ++k) {
            if (bit >= naf_len[k]) continue;
            int8_t d = nafs[k * 522U + bit];
            if (d > 0) {
                pt521_jac_madd(&acc, &acc, &aff_tbl[k * table_sz + ((size_t)(d - 1) >> 1)]);
            } else if (d < 0) {
                pt521_aff_t neg_p = aff_tbl[k * table_sz + ((size_t)(-d - 1) >> 1)];
                fe521_neg(&neg_p.Y, &neg_p.Y);
                pt521_jac_madd(&acc, &acc, &neg_p);
            }
        }
    }

    for (size_t u = 0; u < n_unit; ++u) {
        const pt521_proj_t *up = &points[unit_idx[u]]->pt;
        if (fe521_is_literal_one(&up->Z)) {
            pt521_aff_t ap = { up->X, up->Y };
            pt521_jac_madd(&acc, &acc, &ap);
        } else {
            pt521_jac_t jp;
            pt521_proj_to_jac(&jp, up);
            pt521_jac_add(&acc, &acc, &jp);
        }
    }

    pt521_jac_to_proj(&r->pt, &acc);
    free(coz_xy);
    free(aff_tbl);
    free(h_chain);
    free(z_fin);
    free(z_pref);
    free(coz_ok);
    free(nafs);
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
            pt521_jac_t g_acc;
            mul_gen_vartime_jac(&g_acc, g_scalar);
            pt521_jac_to_proj(&r->pt, &g_acc);
            return P521_OK;
        }
        return p521_point_set_infinity(ctx, r);
    }
    if (n_terms == 1) {
        if (!points[0]) return P521_ERR_INVALID_ARG;
        return p521_point_mul_add(ctx, r, g_scalar, &scalars[0], points[0]);
    }

    size_t max_bits = 0;
    size_t total_bits = 0;
    for (size_t i = 0; i < n_terms; ++i) {
        if (!points[i]) return P521_ERR_INVALID_ARG;
        size_t bl = scalar_bit_length(&scalars[i]);
        if (bl > max_bits) max_bits = bl;
        if (bl > 1U && !fe521_is_zero_vartime_wr(&points[i]->pt.Z)) {
            if (total_bits <= SIZE_MAX - bl) {
                total_bits += bl;
            } else {
                total_bits = SIZE_MAX;
            }
        }
    }

    if (max_bits == 0) {
        if (g_scalar && !p521_scalar_is_zero(g_scalar)) {
            pt521_jac_t g_acc;
            mul_gen_vartime_jac(&g_acc, g_scalar);
            pt521_jac_to_proj(&r->pt, &g_acc);
            return P521_OK;
        }
        return p521_point_set_infinity(ctx, r);
    }

    /* Small/medium-N crossover: Co-Z Strauss beats Pippenger bucket overhead */
    if (n_terms <= P521_MSM_STRAUSS_MAX) {
        return msm_strauss_jac(ctx, r, g_scalar, n_terms, scalars, points, max_bits);
    }

    /* Choose Pippenger window by average active terms per window */
    size_t eff_terms = total_bits / max_bits;
    unsigned int w = 6U;
    if (eff_terms >= 760U) {
        w = 8U;
    } else if (eff_terms >= 380U) {
        w = 7U;
    }

    /* Signed-digit XYZZ Pippenger with affine inputs: digits in [-2^(w-1), +2^(w-1)] */
    uint32_t half = 1U << (w - 1U);
    size_t n_buckets = (size_t)half;
    size_t base_windows = (max_bits + w - 1U) / w;
    size_t n_windows = base_windows + 1U;
    if (n_terms > SIZE_MAX / n_windows) {
        return P521_ERR_INVALID_ARG;
    }

    pt521_xyzz_t *buckets = calloc(n_buckets, sizeof(*buckets));
    uint8_t *used = calloc(n_buckets, sizeof(*used));
    pt521_aff_t *aff_pts = calloc(n_terms, sizeof(*aff_pts));
    pt521_aff_t *neg_aff_pts = calloc(n_terms, sizeof(*neg_aff_pts));
    uint8_t *is_inf = calloc(n_terms, sizeof(*is_inf));
    fe521_t *pref = calloc(n_terms, sizeof(*pref));
    size_t *term_top_win = calloc(n_terms, sizeof(*term_top_win));
    uint8_t *term_mode = calloc(n_terms, sizeof(*term_mode)); /* 0=skip, 1=unit, 2=active */
    int16_t *digits = calloc(n_terms * n_windows, sizeof(*digits));
    if (!buckets || !used || !aff_pts || !neg_aff_pts || !is_inf ||
        !pref || !term_top_win || !term_mode || !digits) {
        free(buckets);
        free(used);
        free(aff_pts);
        free(neg_aff_pts);
        free(is_inf);
        free(pref);
        free(term_top_win);
        free(term_mode);
        free(digits);
        return P521_ERR_ALLOC;
    }

    pt521_proj_batch_to_aff(aff_pts, is_inf, points, pref, n_terms);

    size_t top_active_win = 0;
    int any_active = 0;
    for (size_t i = 0; i < n_terms; ++i) {
        if (is_inf[i]) continue;
        size_t bl = scalar_bit_length(&scalars[i]);
        if (bl == 0) continue;
        if (bl == 1 && scalars[i].d[0] == 1ULL) {
            term_mode[i] = 1U;
            continue;
        }

        term_mode[i] = 2U;
        any_active = 1;
        size_t term_base = (bl + w - 1U) / w;
        uint32_t carry = 0U;
        int need_neg = 0;
        size_t top_w = 0;
        int16_t *row = digits + i * n_windows;
        for (size_t win = 0; win < term_base; ++win) {
            uint32_t raw = scalar_extract_window(&scalars[i], win * w, w) + carry;
            if (raw > half) {
                row[win] = (int16_t)((int32_t)raw - (int32_t)(1U << w));
                carry = 1U;
                if (row[win] < 0) need_neg = 1;
            } else {
                row[win] = (int16_t)raw;
                carry = 0U;
            }
            if (row[win] != 0) top_w = win;
        }
        if (carry != 0U) {
            row[term_base] = (int16_t)carry;
            top_w = term_base;
        }
        term_top_win[i] = top_w;
        if (top_w > top_active_win) top_active_win = top_w;

        if (need_neg) {
            neg_aff_pts[i].X = aff_pts[i].X;
            fe521_neg(&neg_aff_pts[i].Y, &aff_pts[i].Y);
        }
    }

    pt521_jac_t acc;
    pt521_xyzz_t running, win_sum;
    pt521_jac_set_inf(&acc);

    if (any_active) {
        size_t active_windows = top_active_win + 1U;
        for (size_t win_rev = 0; win_rev < active_windows; ++win_rev) {
            size_t win = active_windows - 1U - win_rev;
            if (win_rev > 0 && !fe521_is_zero_vartime_wr(&acc.Z)) {
                for (unsigned int d = 0; d < w; ++d) {
                    pt521_jac_dbl(&acc, &acc);
                }
            }

            memset(used, 0, n_buckets);

            for (size_t i = 0; i < n_terms; ++i) {
                if (term_mode[i] != 2U || win > term_top_win[i]) continue;
                int16_t d = digits[i * n_windows + win];
                if (d == 0) continue;
                const pt521_aff_t *ap;
                size_t idx;
                if (d > 0) {
                    idx = (size_t)d - 1U;
                    ap = &aff_pts[i];
                } else {
                    idx = (size_t)(-d) - 1U;
                    ap = &neg_aff_pts[i];
                }
                if (!used[idx]) {
                    buckets[idx].X = ap->X;
                    buckets[idx].Y = ap->Y;
                    buckets[idx].ZZ = FE521_ONE;
                    buckets[idx].ZZZ = FE521_ONE;
                    used[idx] = 1U;
                } else {
                    pt521_xyzz_madd(&buckets[idx], &buckets[idx], ap);
                }
            }

            int running_valid = 0;
            int win_valid = 0;
            for (size_t b_rev = 0; b_rev < n_buckets; ++b_rev) {
                size_t b = n_buckets - 1U - b_rev;
                if (used[b]) {
                    if (!running_valid) {
                        running = buckets[b];
                        running_valid = 1;
                    } else if (pt521_xyzz_is_affine(&buckets[b])) {
                        pt521_aff_t b_aff = { buckets[b].X, buckets[b].Y };
                        pt521_xyzz_madd(&running, &running, &b_aff);
                    } else {
                        pt521_xyzz_add(&running, &running, &buckets[b]);
                    }
                }
                if (running_valid) {
                    if (!win_valid) {
                        win_sum = running;
                        win_valid = 1;
                    } else if (pt521_xyzz_is_affine(&running)) {
                        pt521_aff_t r_aff = { running.X, running.Y };
                        pt521_xyzz_madd(&win_sum, &win_sum, &r_aff);
                    } else {
                        pt521_xyzz_add(&win_sum, &win_sum, &running);
                    }
                }
            }

            if (win_valid) {
                pt521_jac_t win_jac;
                pt521_xyzz_to_jac(&win_jac, &win_sum);
                pt521_jac_add(&acc, &acc, &win_jac);
            }
        }
    }

    for (size_t i = 0; i < n_terms; ++i) {
        if (term_mode[i] == 1U) {
            pt521_jac_madd(&acc, &acc, &aff_pts[i]);
        }
    }

    if (g_scalar && !p521_scalar_is_zero(g_scalar)) {
        pt521_jac_t g_term;
        mul_gen_vartime_jac(&g_term, g_scalar);
        pt521_jac_add(&acc, &acc, &g_term);
    }

    pt521_jac_to_proj(&r->pt, &acc);
    free(buckets);
    free(used);
    free(aff_pts);
    free(neg_aff_pts);
    free(is_inf);
    free(pref);
    free(term_top_win);
    free(term_mode);
    free(digits);
    return P521_OK;
}

#if defined(P521_INTERNAL_TESTING)
int p521_test_jacobi_p_vs_euler(const uint64_t a[9]) {
    fe521_t x;
    x.d[0] =  a[0]                           & FE521_MASK58;
    x.d[1] = ((a[0] >> 58) | (a[1] <<  6))   & FE521_MASK58;
    x.d[2] = ((a[1] >> 52) | (a[2] << 12))   & FE521_MASK58;
    x.d[3] = ((a[2] >> 46) | (a[3] << 18))   & FE521_MASK58;
    x.d[4] = ((a[3] >> 40) | (a[4] << 24))   & FE521_MASK58;
    x.d[5] = ((a[4] >> 34) | (a[5] << 30))   & FE521_MASK58;
    x.d[6] = ((a[5] >> 28) | (a[6] << 36))   & FE521_MASK58;
    x.d[7] = ((a[6] >> 22) | (a[7] << 42))   & FE521_MASK58;
    x.d[8] = ((a[7] >> 16) | (a[8] << 48))   & FE521_MASK57;

    /* Compute x^((p - 1) / 2) = x^(2^520 - 1) mod (2^521 - 1) via 512 + 8 chain */
    fe521_t x2, x4, x8, x16, x32, x64, x128, x256, x512, x520, t;
    fe521_sqr_n(&t, &x, 1);       fe521_mul(&x2, &t, &x);
    fe521_sqr_n(&t, &x2, 2);      fe521_mul(&x4, &t, &x2);
    fe521_sqr_n(&t, &x4, 4);      fe521_mul(&x8, &t, &x4);
    fe521_sqr_n(&t, &x8, 8);      fe521_mul(&x16, &t, &x8);
    fe521_sqr_n(&t, &x16, 16);    fe521_mul(&x32, &t, &x16);
    fe521_sqr_n(&t, &x32, 32);    fe521_mul(&x64, &t, &x32);
    fe521_sqr_n(&t, &x64, 64);    fe521_mul(&x128, &t, &x64);
    fe521_sqr_n(&t, &x128, 128);  fe521_mul(&x256, &t, &x128);
    fe521_sqr_n(&t, &x256, 256);  fe521_mul(&x512, &t, &x256);
    fe521_sqr_n(&t, &x512, 8);    fe521_mul(&x520, &t, &x8);
    fe521_freeze(&x520);

    int euler = 2; /* sentinel invalid */
    if (fe521_is_zero_mask(&x520)) {
        euler = 0;
    } else if (fe521_is_literal_one(&x520)) {
        euler = 1;
    } else {
        fe521_t p_minus_1 = {{
            FE521_MASK58 - 1ULL, FE521_MASK58, FE521_MASK58, FE521_MASK58,
            FE521_MASK58, FE521_MASK58, FE521_MASK58, FE521_MASK58, FE521_MASK57
        }};
        if (fe521_equal_mask(&x520, &p_minus_1)) {
            euler = -1;
        }
    }
    return sg_jacobi_p_var(a) == euler;
}

void p521_test_half_gcd_n(uint64_t v0[5], int *v0_neg, uint64_t v1[5], const uint64_t e[9]) {
    sg_half_gcd_n_var(v0, v0_neg, v1, e);
}
#endif
