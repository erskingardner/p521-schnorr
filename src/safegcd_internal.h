#ifndef P521_SAFEGCD_INTERNAL_H
#define P521_SAFEGCD_INTERNAL_H

#include "backend.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/*
 * Bernstein-Yang safegcd (62-bit signed-limb divsteps62) and Lehmer GCD/Jacobi
 * for 521-bit moduli:
 *   - Constant-time modular inversion mod p = 2^521 - 1 and mod n (P-521 order)
 *   - Variable-time modular inversion mod p = 2^521 - 1 (public inputs only)
 *   - Variable-time Lehmer Jacobi symbol mod p = 2^521 - 1 (public pubkey validation)
 *   - Variable-time Lehmer Half-GCD mod n (public Antipa Schnorr verification)
 *
 * Uses 9 signed 62-bit limbs (9 * 62 = 558 bits >= 521 bits) and 25 fixed
 * 62-divstep batches (1550 divsteps > floor((49*521 + 57)/17) = 1505) for CT.
 * All shifts avoid signed-shift UB and compile cleanly in strict C11 with both
 * native __int128 and portable -DP521_FORCE_PORTABLE_SCALAR builds.
 */

#define SG_M62 ((1ULL << 62) - 1ULL)

typedef struct {
    int64_t v[9];
} sg_s62_t;

typedef struct {
    int64_t u;
    int64_t v;
    int64_t q;
    int64_t r;
} sg_trans2x2_t;

#if defined(P521_SAFEGCD_NEED_P)
static const uint64_t SG_P62[9] = {
    0x3FFFFFFFFFFFFFFFULL, 0x3FFFFFFFFFFFFFFFULL, 0x3FFFFFFFFFFFFFFFULL,
    0x3FFFFFFFFFFFFFFFULL, 0x3FFFFFFFFFFFFFFFULL, 0x3FFFFFFFFFFFFFFFULL,
    0x3FFFFFFFFFFFFFFFULL, 0x3FFFFFFFFFFFFFFFULL, 0x0000000001FFFFFFULL
};

static const uint64_t SG_P64[9] = {
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0x00000000000001FFULL
};

static const uint64_t SG_N64[9] = {
    0xBB6FB71E91386409ULL, 0x3BB5C9B8899C47AEULL, 0x7FCC0148F709A5D0ULL,
    0x51868783BF2F966BULL, 0xFFFFFFFFFFFFFFFAULL, 0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0x00000000000001FFULL
};
#endif

#if defined(P521_SAFEGCD_NEED_N)
static const uint64_t SG_N62[9] = {
    0x3B6FB71E91386409ULL, 0x2ED726E226711EBAULL, 0x3CC0148F709A5D03ULL,
    0x21A1E0EFCBE59ADFULL, 0x3FFFFFFFFFFFFA51ULL, 0x3FFFFFFFFFFFFFFFULL,
    0x3FFFFFFFFFFFFFFFULL, 0x3FFFFFFFFFFFFFFFULL, 0x0000000001FFFFFFULL
};

/* N^(-1) mod 2^62 */
#define SG_N_INV62 0x22D0A33286566A39ULL

/* DELTA = 2^521 - N in 62-bit limbs (only 5 non-zero limbs) */
static const uint64_t SG_DELTA62[5] = {
    0x049048E16EC79BF7ULL, 0x1128D91DD98EE145ULL, 0x033FEB708F65A2FCULL,
    0x1E5E1F10341A6520ULL, 0x00000000000005AEULL
};
#endif

static inline uint64_t sg_ct_barrier_u64(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
#endif
    return v;
}

/* Returns ~0ULL if x < 0, else 0ULL (branchless, no signed-shift UB) */
static inline uint64_t sg_sign_mask_i64(int64_t x) {
    return sg_ct_barrier_u64(0ULL - ((uint64_t)x >> 63));
}

static inline int sg_ctz64(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_ctzll(x);
#else
    int n = 0;
    while ((x & 1ULL) == 0ULL) {
        x >>= 1;
        ++n;
    }
    return n;
#endif
}

static inline int sg_clz64(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_clzll(x);
#else
    int n = 0;
    while ((x & (1ULL << 63)) == 0ULL) {
        x <<= 1;
        ++n;
    }
    return n;
#endif
}

/* ============================================================================
 * Signed & Unsigned 128-bit Arithmetic (Native __int128 or Portable Fallback)
 * ============================================================================ */

#if defined(__SIZEOF_INT128__) && !defined(P521_FORCE_PORTABLE_SCALAR)
__extension__ typedef __int128 sg_i128_t;
__extension__ typedef unsigned __int128 sg_u128_t;

static inline sg_i128_t sg_i128_zero(void) {
    return (sg_i128_t)0;
}

static inline sg_i128_t sg_i128_from_i64(int64_t x) {
    return (sg_i128_t)x;
}

static inline sg_i128_t sg_i128_add(sg_i128_t a, sg_i128_t b) {
    return (sg_i128_t)((sg_u128_t)a + (sg_u128_t)b);
}

static inline sg_i128_t sg_i128_sub(sg_i128_t a, sg_i128_t b) {
    return (sg_i128_t)((sg_u128_t)a - (sg_u128_t)b);
}

static inline sg_i128_t sg_i128_mul(int64_t a, int64_t b) {
    return (sg_i128_t)a * (sg_i128_t)b;
}

static inline sg_i128_t sg_i128_mul_u64(uint64_t a, uint64_t b) {
    return (sg_i128_t)((sg_u128_t)a * (sg_u128_t)b);
}

static inline sg_i128_t sg_i128_mac(sg_i128_t acc, int64_t a, int64_t b) {
    return (sg_i128_t)((sg_u128_t)acc + (sg_u128_t)((sg_i128_t)a * (sg_i128_t)b));
}

static inline sg_i128_t sg_i128_msub(sg_i128_t acc, int64_t a, int64_t b) {
    return (sg_i128_t)((sg_u128_t)acc - (sg_u128_t)((sg_i128_t)a * (sg_i128_t)b));
}

static inline sg_i128_t sg_i128_add_shl25(sg_i128_t acc, int64_t a) {
    sg_u128_t ua = (sg_u128_t)(sg_i128_t)a;
    return (sg_i128_t)((sg_u128_t)acc + (ua << 25));
}

static inline int64_t sg_i128_lo62(sg_i128_t x) {
    return (int64_t)((uint64_t)x & SG_M62);
}

static inline sg_i128_t sg_i128_sar62(sg_i128_t x) {
    sg_u128_t ux = (sg_u128_t)x;
    sg_u128_t sign = (sg_u128_t)0 - (ux >> 127);
    return (sg_i128_t)((ux >> 62) | (sign << 66));
}

static inline sg_i128_t sg_i128_sar64(sg_i128_t x) {
    sg_u128_t ux = (sg_u128_t)x;
    sg_u128_t sign = (sg_u128_t)0 - (ux >> 127);
    return (sg_i128_t)((ux >> 64) | (sign << 64));
}

static inline int64_t sg_i128_to_i64(sg_i128_t x) {
    return (int64_t)(uint64_t)x;
}

static inline uint64_t sg_i128_lo64(sg_i128_t x) {
    return (uint64_t)x;
}

static inline void sg_u64_mul_add2(uint64_t a, uint64_t b, uint64_t add1, uint64_t add2,
                                   uint64_t *lo, uint64_t *hi) {
    sg_u128_t p = (sg_u128_t)a * (sg_u128_t)b + (sg_u128_t)add1 + (sg_u128_t)add2;
    *lo = (uint64_t)p;
    *hi = (uint64_t)(p >> 64);
}
#else
typedef struct {
    uint64_t lo;
    uint64_t hi;
} sg_i128_t;

static inline sg_i128_t sg_i128_zero(void) {
    sg_i128_t r = { 0ULL, 0ULL };
    return r;
}

static inline sg_i128_t sg_i128_from_i64(int64_t x) {
    uint64_t ux = (uint64_t)x;
    sg_i128_t r = { ux, 0ULL - (ux >> 63) };
    return r;
}

static inline sg_i128_t sg_i128_add(sg_i128_t a, sg_i128_t b) {
    sg_i128_t r;
    r.lo = a.lo + b.lo;
    uint64_t c = ((a.lo & b.lo) | ((a.lo | b.lo) & ~r.lo)) >> 63;
    r.hi = a.hi + b.hi + c;
    return r;
}

static inline sg_i128_t sg_i128_sub(sg_i128_t a, sg_i128_t b) {
    sg_i128_t r;
    r.lo = a.lo - b.lo;
    uint64_t borrow = ((~a.lo & b.lo) | ((~a.lo | b.lo) & r.lo)) >> 63;
    r.hi = a.hi - b.hi - borrow;
    return r;
}

static inline sg_i128_t sg_i128_mul_u64(uint64_t ua, uint64_t ub) {
    uint64_t a_lo = (uint32_t)ua, a_hi = ua >> 32;
    uint64_t b_lo = (uint32_t)ub, b_hi = ub >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (uint32_t)p1 + (uint32_t)p2;
    sg_i128_t r;
    r.lo = (p0 & 0xFFFFFFFFULL) | (mid << 32);
    r.hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
    return r;
}

static inline sg_i128_t sg_i128_mul(int64_t a, int64_t b) {
    uint64_t ua = (uint64_t)a;
    uint64_t ub = (uint64_t)b;
    sg_i128_t r = sg_i128_mul_u64(ua, ub);
    uint64_t sa = 0ULL - (ua >> 63);
    uint64_t sb = 0ULL - (ub >> 63);
    r.hi -= (ub & sa) + (ua & sb);
    return r;
}

static inline sg_i128_t sg_i128_mac(sg_i128_t acc, int64_t a, int64_t b) {
    return sg_i128_add(acc, sg_i128_mul(a, b));
}

static inline sg_i128_t sg_i128_msub(sg_i128_t acc, int64_t a, int64_t b) {
    return sg_i128_sub(acc, sg_i128_mul(a, b));
}

static inline sg_i128_t sg_i128_add_shl25(sg_i128_t acc, int64_t a) {
    sg_i128_t s = sg_i128_from_i64(a);
    sg_i128_t sh;
    sh.hi = (s.hi << 25) | (s.lo >> 39);
    sh.lo = s.lo << 25;
    return sg_i128_add(acc, sh);
}

static inline int64_t sg_i128_lo62(sg_i128_t x) {
    return (int64_t)(x.lo & SG_M62);
}

static inline sg_i128_t sg_i128_sar62(sg_i128_t x) {
    sg_i128_t r;
    uint64_t sign = 0ULL - (x.hi >> 63);
    r.lo = (x.lo >> 62) | (x.hi << 2);
    r.hi = (x.hi >> 62) | (sign << 2);
    return r;
}

static inline sg_i128_t sg_i128_sar64(sg_i128_t x) {
    sg_i128_t r;
    r.lo = x.hi;
    r.hi = 0ULL - (x.hi >> 63);
    return r;
}

static inline int64_t sg_i128_to_i64(sg_i128_t x) {
    return (int64_t)x.lo;
}

static inline uint64_t sg_i128_lo64(sg_i128_t x) {
    return x.lo;
}

static inline void sg_u64_mul_add2(uint64_t a, uint64_t b, uint64_t add1, uint64_t add2,
                                   uint64_t *lo, uint64_t *hi) {
    sg_i128_t p = sg_i128_mul_u64(a, b);
    uint64_t s1 = p.lo + add1;
    uint64_t c1 = (s1 < p.lo) ? 1ULL : 0ULL;
    uint64_t s2 = s1 + add2;
    uint64_t c2 = (s2 < s1) ? 1ULL : 0ULL;
    *lo = s2;
    *hi = p.hi + c1 + c2;
}
#endif

/* ============================================================================
 * Constant-Time & Variable-Time 62-Step Divsteps Core
 * ============================================================================ */

static int64_t sg_divsteps_62_ct(int64_t zeta, uint64_t f0, uint64_t g0, sg_trans2x2_t *t) {
    uint64_t u = 1ULL, v = 0ULL, q = 0ULL, r = 1ULL;
    uint64_t f = f0, g = g0;
    uint64_t z = (uint64_t)zeta;

    for (int i = 0; i < 62; ++i) {
        uint64_t c1 = sg_ct_barrier_u64(0ULL - (z >> 63));        /* ~0 iff zeta < 0 */
        uint64_t c2 = sg_ct_barrier_u64(0ULL - (g & 1ULL));       /* ~0 iff g is odd */
        uint64_t m = c1 & c2;                                     /* ~0 iff swap */

        uint64_t fx = ((f ^ c1) - c1) & c2;
        uint64_t ux = ((u ^ c1) - c1) & c2;
        uint64_t vx = ((v ^ c1) - c1) & c2;

        uint64_t f_new = (f & ~m) | (g & m);
        uint64_t g_new = (g + fx) >> 1;
        uint64_t u_new = ((u & ~m) | (q & m)) << 1;
        uint64_t v_new = ((v & ~m) | (r & m)) << 1;

        q = q + ux;
        r = r + vx;
        f = f_new;
        g = g_new;
        u = u_new;
        v = v_new;
        z = ((z ^ m) - m) - 1ULL;
    }

    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;
    return (int64_t)z;
}

#if defined(P521_SAFEGCD_NEED_P)
/*
 * Variable-time 62-step Brent-Kung / Pornin plus-minus transition batch:
 * picks g +/- f == 0 (mod 4) to clear >= 2 trailing bits per reduction while
 * keeping |u| + |v| <= 2^62 and |q| + |r| <= 2^62 so update_de/update_fg stay
 * within identical signed 62-bit limb bounds. Used on public inputs only.
 */
static int64_t sg_divsteps_62_var(int64_t eta, uint64_t f, uint64_t g, sg_trans2x2_t *t) {
    uint64_t u = 1ULL, v = 0ULL, q = 0ULL, r = 1ULL;
    int i = 62;

    for (;;) {
        int zeros = (g == 0ULL) ? i : sg_ctz64(g);
        if (zeros > i) zeros = i;
        if (zeros > 0) {
            g >>= (unsigned int)zeros;
            u <<= (unsigned int)zeros;
            v <<= (unsigned int)zeros;
            eta -= zeros;
            i -= zeros;
        }
        if (i == 0) break;

        if (eta < 0) {
            uint64_t tmp;
            eta = -eta;
            tmp = f; f = g; g = 0ULL - tmp;
            tmp = u; u = q; q = 0ULL - tmp;
            tmp = v; v = r; r = 0ULL - tmp;
        }

        if (((f + g) & 3ULL) == 0ULL) {
            g += f;
            q += u;
            r += v;
        } else {
            g -= f;
            q -= u;
            r -= v;
        }
    }

    t->u = (int64_t)u;
    t->v = (int64_t)v;
    t->q = (int64_t)q;
    t->r = (int64_t)r;
    return eta;
}
#endif

static void sg_update_fg_62(sg_s62_t *f, sg_s62_t *g, const sg_trans2x2_t *t) {
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    sg_i128_t cf = sg_i128_mac(sg_i128_mul(u, f->v[0]), v, g->v[0]);
    sg_i128_t cg = sg_i128_mac(sg_i128_mul(q, f->v[0]), r, g->v[0]);
    cf = sg_i128_sar62(cf);
    cg = sg_i128_sar62(cg);

    for (size_t i = 1; i < 9U; ++i) {
        cf = sg_i128_mac(sg_i128_mac(cf, u, f->v[i]), v, g->v[i]);
        cg = sg_i128_mac(sg_i128_mac(cg, q, f->v[i]), r, g->v[i]);
        f->v[i - 1U] = sg_i128_lo62(cf);
        g->v[i - 1U] = sg_i128_lo62(cg);
        cf = sg_i128_sar62(cf);
        cg = sg_i128_sar62(cg);
    }
    f->v[8] = sg_i128_to_i64(cf);
    g->v[8] = sg_i128_to_i64(cg);
}

#if defined(P521_SAFEGCD_NEED_P)
/* Specialized update_de for p = 2^521 - 1: md * p = -md + md * 2^25 * 2^(8*62) */
static void sg_update_de_62_p(sg_s62_t *d, sg_s62_t *e, const sg_trans2x2_t *t) {
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    const uint64_t sd = sg_sign_mask_i64(d->v[8]);
    const uint64_t se = sg_sign_mask_i64(e->v[8]);

    int64_t md = (int64_t)(((uint64_t)u & sd) + ((uint64_t)v & se));
    int64_t me = (int64_t)(((uint64_t)q & sd) + ((uint64_t)r & se));

    sg_i128_t cd = sg_i128_mac(sg_i128_mul(u, d->v[0]), v, e->v[0]);
    sg_i128_t ce = sg_i128_mac(sg_i128_mul(q, d->v[0]), r, e->v[0]);

    uint64_t cd0 = (uint64_t)sg_i128_lo62(cd);
    uint64_t ce0 = (uint64_t)sg_i128_lo62(ce);
    md -= (int64_t)(((uint64_t)md - cd0) & SG_M62);
    me -= (int64_t)(((uint64_t)me - ce0) & SG_M62);

    cd = sg_i128_sub(cd, sg_i128_from_i64(md));
    ce = sg_i128_sub(ce, sg_i128_from_i64(me));
    cd = sg_i128_sar62(cd);
    ce = sg_i128_sar62(ce);

    for (size_t i = 1; i < 8U; ++i) {
        cd = sg_i128_mac(sg_i128_mac(cd, u, d->v[i]), v, e->v[i]);
        ce = sg_i128_mac(sg_i128_mac(ce, q, d->v[i]), r, e->v[i]);
        d->v[i - 1U] = sg_i128_lo62(cd);
        e->v[i - 1U] = sg_i128_lo62(ce);
        cd = sg_i128_sar62(cd);
        ce = sg_i128_sar62(ce);
    }

    cd = sg_i128_mac(sg_i128_mac(cd, u, d->v[8]), v, e->v[8]);
    ce = sg_i128_mac(sg_i128_mac(ce, q, d->v[8]), r, e->v[8]);
    cd = sg_i128_add_shl25(cd, md);
    ce = sg_i128_add_shl25(ce, me);
    d->v[7] = sg_i128_lo62(cd);
    e->v[7] = sg_i128_lo62(ce);
    d->v[8] = sg_i128_to_i64(sg_i128_sar62(cd));
    e->v[8] = sg_i128_to_i64(sg_i128_sar62(ce));
}
#endif

#if defined(P521_SAFEGCD_NEED_N)
/* Specialized update_de for n = 2^521 - DELTA (DELTA fits in 5 62-bit limbs) */
static void sg_update_de_62_n(sg_s62_t *d, sg_s62_t *e, const sg_trans2x2_t *t) {
    const int64_t u = t->u, v = t->v, q = t->q, r = t->r;
    const uint64_t sd = sg_sign_mask_i64(d->v[8]);
    const uint64_t se = sg_sign_mask_i64(e->v[8]);

    int64_t md = (int64_t)(((uint64_t)u & sd) + ((uint64_t)v & se));
    int64_t me = (int64_t)(((uint64_t)q & sd) + ((uint64_t)r & se));

    sg_i128_t cd = sg_i128_mac(sg_i128_mul(u, d->v[0]), v, e->v[0]);
    sg_i128_t ce = sg_i128_mac(sg_i128_mul(q, d->v[0]), r, e->v[0]);

    uint64_t cd0 = (uint64_t)sg_i128_lo62(cd);
    uint64_t ce0 = (uint64_t)sg_i128_lo62(ce);
    md -= (int64_t)((SG_N_INV62 * cd0 + (uint64_t)md) & SG_M62);
    me -= (int64_t)((SG_N_INV62 * ce0 + (uint64_t)me) & SG_M62);

    cd = sg_i128_msub(cd, md, (int64_t)SG_DELTA62[0]);
    ce = sg_i128_msub(ce, me, (int64_t)SG_DELTA62[0]);
    cd = sg_i128_sar62(cd);
    ce = sg_i128_sar62(ce);

    for (size_t i = 1; i < 5U; ++i) {
        cd = sg_i128_mac(sg_i128_mac(cd, u, d->v[i]), v, e->v[i]);
        ce = sg_i128_mac(sg_i128_mac(ce, q, d->v[i]), r, e->v[i]);
        cd = sg_i128_msub(cd, md, (int64_t)SG_DELTA62[i]);
        ce = sg_i128_msub(ce, me, (int64_t)SG_DELTA62[i]);
        d->v[i - 1U] = sg_i128_lo62(cd);
        e->v[i - 1U] = sg_i128_lo62(ce);
        cd = sg_i128_sar62(cd);
        ce = sg_i128_sar62(ce);
    }

    for (size_t i = 5; i < 8U; ++i) {
        cd = sg_i128_mac(sg_i128_mac(cd, u, d->v[i]), v, e->v[i]);
        ce = sg_i128_mac(sg_i128_mac(ce, q, d->v[i]), r, e->v[i]);
        d->v[i - 1U] = sg_i128_lo62(cd);
        e->v[i - 1U] = sg_i128_lo62(ce);
        cd = sg_i128_sar62(cd);
        ce = sg_i128_sar62(ce);
    }

    cd = sg_i128_mac(sg_i128_mac(cd, u, d->v[8]), v, e->v[8]);
    ce = sg_i128_mac(sg_i128_mac(ce, q, d->v[8]), r, e->v[8]);
    cd = sg_i128_add_shl25(cd, md);
    ce = sg_i128_add_shl25(ce, me);
    d->v[7] = sg_i128_lo62(cd);
    e->v[7] = sg_i128_lo62(ce);
    d->v[8] = sg_i128_to_i64(sg_i128_sar62(cd));
    e->v[8] = sg_i128_to_i64(sg_i128_sar62(ce));
}
#endif

/* Constant-time normalize r from (-2*M, M) to [0, M), negating mod M if f_neg_mask != 0 */
static void sg_normalize_62_ct(sg_s62_t *r, uint64_t f_neg_mask, const uint64_t mod62[9]) {
    for (int pass = 0; pass < 2; ++pass) {
        uint64_t neg = sg_sign_mask_i64(r->v[8]);
        int64_t carry = 0;
        for (size_t i = 0; i < 8U; ++i) {
            int64_t s = r->v[i] + (int64_t)(mod62[i] & neg) + carry;
            r->v[i] = (int64_t)((uint64_t)s & SG_M62);
            carry = (int64_t)((uint64_t)s >> 62);
        }
        r->v[8] = r->v[8] + (int64_t)(mod62[8] & neg) + carry;
    }

    uint64_t acc = 0ULL;
    for (size_t i = 0; i < 9U; ++i) {
        acc |= (uint64_t)r->v[i];
    }
    uint64_t nz = sg_ct_barrier_u64(0ULL - ((acc | (0ULL - acc)) >> 63));
    uint64_t do_neg = f_neg_mask & nz;

    int64_t borrow = 0;
    for (size_t i = 0; i < 9U; ++i) {
        int64_t diff = (int64_t)mod62[i] - r->v[i] - borrow;
        uint64_t b = (uint64_t)diff >> 63;
        int64_t limb = diff + (int64_t)(b << 62);
        r->v[i] = (int64_t)(((uint64_t)r->v[i] & ~do_neg) | ((uint64_t)limb & do_neg));
        borrow = (int64_t)b;
    }
}

static inline int sg_s62_is_zero_var(const sg_s62_t *x) {
    uint64_t acc = 0ULL;
    for (size_t i = 0; i < 9U; ++i) {
        acc |= (uint64_t)x->v[i];
    }
    return acc == 0ULL;
}

#if defined(P521_SAFEGCD_NEED_P)
/* Constant-time inversion mod p = 2^521 - 1 in 62-bit representation (x in [0, p-1]) */
static void sg_inv_p_ct(sg_s62_t *x) {
    sg_s62_t d = {{ 0, 0, 0, 0, 0, 0, 0, 0, 0 }};
    sg_s62_t e = {{ 1, 0, 0, 0, 0, 0, 0, 0, 0 }};
    sg_s62_t f;
    sg_s62_t g = *x;
    for (size_t i = 0; i < 9U; ++i) {
        f.v[i] = (int64_t)SG_P62[i];
    }

    int64_t zeta = -1;
    sg_trans2x2_t t;
    for (int i = 0; i < 25; ++i) {
        zeta = sg_divsteps_62_ct(zeta, (uint64_t)f.v[0], (uint64_t)g.v[0], &t);
        sg_update_de_62_p(&d, &e, &t);
        sg_update_fg_62(&f, &g, &t);
    }

    sg_normalize_62_ct(&d, sg_sign_mask_i64(f.v[8]), SG_P62);
    *x = d;

    p521_backend_memzero(&d, sizeof(d));
    p521_backend_memzero(&e, sizeof(e));
    p521_backend_memzero(&f, sizeof(f));
    p521_backend_memzero(&g, sizeof(g));
    p521_backend_memzero(&t, sizeof(t));
    p521_backend_memzero(&zeta, sizeof(zeta));
}

/* Variable-time inversion mod p = 2^521 - 1 for public non-secret inputs */
static void sg_inv_p_var(sg_s62_t *x) {
    if (sg_s62_is_zero_var(x)) return;

    sg_s62_t d = {{ 0, 0, 0, 0, 0, 0, 0, 0, 0 }};
    sg_s62_t e = {{ 1, 0, 0, 0, 0, 0, 0, 0, 0 }};
    sg_s62_t f;
    sg_s62_t g = *x;
    for (size_t i = 0; i < 9U; ++i) {
        f.v[i] = (int64_t)SG_P62[i];
    }

    int64_t eta = -1;
    /* Defensive cap (521-bit plus-minus finishes in <= ~18 batches); fallback to CT if hit. */
    for (int batch = 0; batch < 40; ++batch) {
        sg_trans2x2_t t;
        eta = sg_divsteps_62_var(eta, (uint64_t)f.v[0], (uint64_t)g.v[0], &t);
        sg_update_de_62_p(&d, &e, &t);
        sg_update_fg_62(&f, &g, &t);
        if (sg_s62_is_zero_var(&g)) {
            sg_normalize_62_ct(&d, sg_sign_mask_i64(f.v[8]), SG_P62);
            *x = d;
            return;
        }
    }
    sg_inv_p_ct(x);
}

/* ============================================================================
 * Variable-Time Lehmer Jacobi Symbol mod p = 2^521 - 1 & Half-GCD mod n
 * (Used ONLY on public inputs: pubkey verification and Antipa Schnorr verify)
 * ============================================================================ */

static int sg_limb_bitlen(const uint64_t *a, int nlimbs) {
    for (int i = nlimbs - 1; i >= 0; --i) {
        if (a[i] != 0ULL) {
            return i * 64 + (64 - sg_clz64(a[i]));
        }
    }
    return 0;
}

static uint64_t sg_extract_top63(const uint64_t *a, int nlimbs, int shift) {
    if (shift <= 0) return a[0];
    int word = shift / 64;
    unsigned int bit = (unsigned int)(shift % 64);
    if (word >= nlimbs) return 0ULL;
    uint64_t v = a[word] >> bit;
    if (bit != 0U && word + 1 < nlimbs) {
        v |= a[word + 1] << (64U - bit);
    }
    return v;
}

/* dst = a * x - b * y (exact non-negative result; a, b <= 2^62 so products < 2^126) */
static void sg_lincomb_sub(uint64_t *dst,
                           uint64_t a, const uint64_t *x,
                           uint64_t b, const uint64_t *y,
                           int nlimbs) {
    sg_i128_t carry = sg_i128_zero();
    for (int i = 0; i < nlimbs; ++i) {
        sg_i128_t p1 = sg_i128_mul_u64(a, x[i]);
        sg_i128_t p2 = sg_i128_mul_u64(b, y[i]);
        sg_i128_t term = sg_i128_sub(sg_i128_add(carry, p1), p2);
        dst[i] = sg_i128_lo64(term);
        carry = sg_i128_sar64(term);
    }
}

/* dst = a * x + b * y (unsigned; a, b < 2^31) */
static void sg_lincomb_add(uint64_t *dst,
                           uint64_t a, const uint64_t *x,
                           uint64_t b, const uint64_t *y,
                           int nlimbs) {
    uint64_t carry = 0ULL;
    for (int i = 0; i < nlimbs; ++i) {
        uint64_t lo1, hi1, lo2, hi2;
        sg_u64_mul_add2(a, x[i], carry, 0ULL, &lo1, &hi1);
        sg_u64_mul_add2(b, y[i], lo1, 0ULL, &lo2, &hi2);
        dst[i] = lo2;
        carry = hi1 + hi2;
    }
}

/* Exact multi-limb rem = r0 mod r1, with optional 5-limb quotient q_out */
static void sg_exact_divmod(uint64_t rem[9], uint64_t *q_out,
                            const uint64_t r0[9], const uint64_t r1[9]) {
    memcpy(rem, r0, 9U * sizeof(uint64_t));
    if (q_out) memset(q_out, 0, 5U * sizeof(uint64_t));

    int bl0 = sg_limb_bitlen(rem, 9);
    int bl1 = sg_limb_bitlen(r1, 9);

    while (bl0 >= bl1) {
        int diff = bl0 - bl1;
        if (diff < 62) {
            int shift = (bl0 > 63) ? (bl0 - 63) : 0;
            uint64_t hi0 = sg_extract_top63(rem, 9, shift);
            uint64_t hi1 = sg_extract_top63(r1, 9, shift);
            uint64_t q_est = hi0 / (hi1 + 1ULL);
            if (q_est == 0ULL) {
                int lt = 0;
                for (int i = 8; i >= 0; --i) {
                    if (rem[i] != r1[i]) {
                        lt = (rem[i] < r1[i]);
                        break;
                    }
                }
                if (lt) break;
                q_est = 1ULL;
            }
            int nr = (bl0 + 63) / 64;
            sg_lincomb_sub(rem, 1ULL, rem, q_est, r1, nr);
            if (q_out) {
                uint64_t c = q_est;
                for (int i = 0; i < 5 && c != 0ULL; ++i) {
                    uint64_t s = q_out[i] + c;
                    c = (s < q_out[i]) ? 1ULL : 0ULL;
                    q_out[i] = s;
                }
            }
        } else {
            int sh = diff - 1;
            int w = sh / 64;
            unsigned int b = (unsigned int)(sh % 64);
            uint64_t borrow = 0ULL;
            uint64_t prev = 0ULL;
            int nr = (bl0 + 63) / 64;
            for (int i = 0; i < nr; ++i) {
                uint64_t shifted = 0ULL;
                if (i >= w) {
                    uint64_t cur = r1[i - w];
                    shifted = (b == 0U) ? cur : ((cur << b) | prev);
                    prev = (b == 0U) ? 0ULL : (cur >> (64U - b));
                }
                uint64_t d1 = rem[i] - shifted;
                uint64_t b1 = (d1 > rem[i]) ? 1ULL : 0ULL;
                uint64_t d2 = d1 - borrow;
                uint64_t b2 = (d2 > d1) ? 1ULL : 0ULL;
                rem[i] = d2;
                borrow = b1 + b2;
            }
            if (q_out && w < 5) {
                uint64_t c = 1ULL << b;
                for (int i = w; i < 5 && c != 0ULL; ++i) {
                    uint64_t s = q_out[i] + c;
                    c = (s < q_out[i]) ? 1ULL : 0ULL;
                    q_out[i] = s;
                }
            }
        }
        bl0 = sg_limb_bitlen(rem, 9);
    }
}

static inline int sg_jacobi_step_lo(uint64_t b_lo, uint64_t c_lo,
                                    int b_tz, uint64_t b_odd_lo,
                                    int *c_tz_out, uint64_t *c_odd_out) {
    int flip = 0;
    int c_tz = sg_ctz64(c_lo);
    uint64_t c_odd = c_lo >> (unsigned int)c_tz;
    if (b_tz == 0) {
        if ((c_tz & 1) != 0) {
            uint64_t bm8 = b_lo & 7ULL;
            if (bm8 == 3ULL || bm8 == 5ULL) flip ^= 1;
        }
        if ((b_lo & c_odd & 2ULL) != 0ULL) flip ^= 1;
    } else {
        if ((b_tz & 1) != 0) {
            uint64_t cm8 = c_lo & 7ULL;
            if (cm8 == 3ULL || cm8 == 5ULL) flip ^= 1;
        }
        if ((b_odd_lo & c_lo & 2ULL) != 0ULL) flip ^= 1;
    }
    *c_tz_out = c_tz;
    *c_odd_out = c_odd;
    return flip;
}

static int sg_jacobi_limb_tz_and_odd(const uint64_t r[9], uint64_t *odd_lo_out) {
    int tz = 0;
    for (int i = 0; i < 9; ++i) {
        if (r[i] != 0ULL) {
            int t = sg_ctz64(r[i]);
            tz += t;
            uint64_t o = r[i] >> (unsigned int)t;
            if (t > 0 && i + 1 < 9) {
                o |= r[i + 1] << (64U - (unsigned int)t);
            }
            *odd_lo_out = o;
            return tz;
        }
        tz += 64;
    }
    *odd_lo_out = 0ULL;
    return tz;
}

/* Variable-time Jacobi symbol (a_in / p) for canonical 9x64-bit a_in in [0, p-1]. */
static int sg_jacobi_p_var(const uint64_t a_in[9]) {
    uint64_t r0[9], r1[9];
    memcpy(r0, SG_P64, sizeof(r0));
    memcpy(r1, a_in, sizeof(r1));

    int bl1 = sg_limb_bitlen(r1, 9);
    if (bl1 == 0) return 0;

    /* p = 2^521 - 1 == 7 (mod 8), so (2 / p) = +1 and (u / p) = (-1)^((u-1)/2) * (p / u). */
    uint64_t r1_odd = 0ULL;
    int r1_tz = sg_jacobi_limb_tz_and_odd(r1, &r1_odd);
    int neg = (int)((r1_odd >> 1) & 1ULL);

    while (bl1 > 1) {
        int bl0 = sg_limb_bitlen(r0, 9);

        if (bl0 <= 63) {
            uint64_t a = r0[0], b = r1[0];
            while (b > 1ULL) {
                uint64_t c = a % b;
                if (c == 0ULL) return 0;
                int c_tz = 0;
                uint64_t c_odd = 0ULL;
                neg ^= sg_jacobi_step_lo(b, c, r1_tz, r1_odd, &c_tz, &c_odd);
                a = b;
                b = c;
                r1_tz = c_tz;
                r1_odd = c_odd;
            }
            return neg ? -1 : 1;
        }

        if (bl0 - bl1 >= 30) {
            uint64_t rem[9];
            sg_exact_divmod(rem, NULL, r0, r1);
            int bl_rem = sg_limb_bitlen(rem, 9);
            if (bl_rem == 0) return 0;
            uint64_t c_odd = 0ULL;
            int c_tz = sg_jacobi_limb_tz_and_odd(rem, &c_odd);
            if (r1_tz == 0) {
                if ((c_tz & 1) != 0) {
                    uint64_t bm8 = r1[0] & 7ULL;
                    if (bm8 == 3ULL || bm8 == 5ULL) neg ^= 1;
                }
                if ((r1[0] & c_odd & 2ULL) != 0ULL) neg ^= 1;
            } else {
                if ((r1_tz & 1) != 0) {
                    uint64_t cm8 = rem[0] & 7ULL;
                    if (cm8 == 3ULL || cm8 == 5ULL) neg ^= 1;
                }
                if ((r1_odd & rem[0] & 2ULL) != 0ULL) neg ^= 1;
            }
            memcpy(r0, r1, sizeof(r0));
            memcpy(r1, rem, sizeof(r1));
            bl1 = bl_rem;
            r1_tz = c_tz;
            r1_odd = c_odd;
            continue;
        }

        int shift = bl0 - 63;
        uint64_t x = sg_extract_top63(r0, 9, shift);
        uint64_t y = sg_extract_top63(r1, 9, shift);
        uint64_t alo = r0[0], blo = r1[0];
        int b_tz = r1_tz;
        uint64_t b_odd = r1_odd;
        int batch_neg = 0;

        uint64_t a00 = 1ULL, a01 = 0ULL, a10 = 0ULL, a11 = 1ULL;
        int steps = 0;

        for (;;) {
            uint64_t q1, q2;
            if ((steps & 1) == 0) {
                if (y <= a10 || x < a01) break;
                q1 = (x + a00) / (y - a10);
                q2 = (x - a01) / (y + a11);
            } else {
                if (y <= a11 || x < a00) break;
                q1 = (x + a01) / (y - a11);
                q2 = (x - a00) / (y + a10);
            }
            if (q1 != q2 || q1 == 0ULL || q1 > 0x7FFFFFFFULL) break;
            uint64_t na10 = a00 + q1 * a10;
            uint64_t na11 = a01 + q1 * a11;
            if (na10 > 0x7FFFFFFFULL || na11 > 0x7FFFFFFFULL) break;

            uint64_t clo = alo - q1 * blo;
            if (clo == 0ULL || (clo & ((1ULL << 61) - 1ULL)) == 0ULL) break;

            int c_tz = 0;
            uint64_t c_odd = 0ULL;
            batch_neg ^= sg_jacobi_step_lo(blo, clo, b_tz, b_odd, &c_tz, &c_odd);

            uint64_t ny = x - q1 * y;
            x = y;
            y = ny;
            alo = blo;
            blo = clo;
            b_tz = c_tz;
            b_odd = c_odd;
            a00 = a10;
            a01 = a11;
            a10 = na10;
            a11 = na11;
            ++steps;
        }

        if (steps == 0) {
            uint64_t rem[9];
            sg_exact_divmod(rem, NULL, r0, r1);
            int bl_rem = sg_limb_bitlen(rem, 9);
            if (bl_rem == 0) return 0;
            uint64_t c_odd = 0ULL;
            int c_tz = sg_jacobi_limb_tz_and_odd(rem, &c_odd);
            if (r1_tz == 0) {
                if ((c_tz & 1) != 0) {
                    uint64_t bm8 = r1[0] & 7ULL;
                    if (bm8 == 3ULL || bm8 == 5ULL) neg ^= 1;
                }
                if ((r1[0] & c_odd & 2ULL) != 0ULL) neg ^= 1;
            } else {
                if ((r1_tz & 1) != 0) {
                    uint64_t cm8 = rem[0] & 7ULL;
                    if (cm8 == 3ULL || cm8 == 5ULL) neg ^= 1;
                }
                if ((r1_odd & rem[0] & 2ULL) != 0ULL) neg ^= 1;
            }
            memcpy(r0, r1, sizeof(r0));
            memcpy(r1, rem, sizeof(r1));
            bl1 = bl_rem;
            r1_tz = c_tz;
            r1_odd = c_odd;
        } else {
            uint64_t nr0[9], nr1[9];
            int nr = (bl0 + 63) / 64;
            memset(nr0, 0, sizeof(nr0));
            memset(nr1, 0, sizeof(nr1));
            if ((steps & 1) == 0) {
                sg_lincomb_sub(nr0, a00, r0, a01, r1, nr);
                sg_lincomb_sub(nr1, a11, r1, a10, r0, nr);
            } else {
                sg_lincomb_sub(nr0, a01, r1, a00, r0, nr);
                sg_lincomb_sub(nr1, a10, r0, a11, r1, nr);
            }
            memcpy(r0, nr0, sizeof(r0));
            memcpy(r1, nr1, sizeof(r1));
            neg ^= batch_neg;
            r1_tz = b_tz;
            r1_odd = b_odd;
            bl1 = sg_limb_bitlen(r1, 9);
        }
    }
    return (bl1 == 1) ? (neg ? -1 : 1) : 0;
}

static void sg_exact_euclid_step(uint64_t r0[9], uint64_t r1[9],
                                 uint64_t t0[5], uint64_t t1[5]) {
    uint64_t rem[9], q_acc[5];
    sg_exact_divmod(rem, q_acc, r0, r1);

    uint64_t t_new[5];
    memcpy(t_new, t0, sizeof(t_new));
    for (int i = 0; i < 5; ++i) {
        if (q_acc[i] == 0ULL) continue;
        uint64_t carry = 0ULL;
        for (int j = 0; i + j < 5; ++j) {
            sg_u64_mul_add2(q_acc[i], t1[j], t_new[i + j], carry, &t_new[i + j], &carry);
        }
    }
    memcpy(r0, r1, 9U * sizeof(uint64_t));
    memcpy(r1, rem, 9U * sizeof(uint64_t));
    memcpy(t0, t1, 5U * sizeof(uint64_t));
    memcpy(t1, t_new, 5U * sizeof(uint64_t));
}

/*
 * Variable-time Lehmer Half-GCD for Antipa Schnorr verification mod n:
 * Given canonical public e_in in [1, n - 1], finds (v0_out, *v0_neg, v1_out) with:
 *   ((-1)^(*v0_neg) * v0_out) * e_in == v1_out (mod n)
 *   1 <= v0_out < 2^261, 1 <= v1_out < 2^260.
 */
static void sg_half_gcd_n_var(uint64_t v0_out[5], int *v0_neg,
                              uint64_t v1_out[5],
                              const uint64_t e_in[9]) {
    uint64_t r0[9], r1[9];
    uint64_t t0[5] = { 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    uint64_t t1[5] = { 1ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    memcpy(r0, SG_N64, sizeof(r0));
    memcpy(r1, e_in, sizeof(r1));
    int parity = 0;

    while (sg_limb_bitlen(r1, 9) > 260) {
        int bl0 = sg_limb_bitlen(r0, 9);
        int bl1 = sg_limb_bitlen(r1, 9);

        if (bl0 - bl1 >= 30 || bl0 <= 262) {
            sg_exact_euclid_step(r0, r1, t0, t1);
            parity ^= 1;
            continue;
        }

        int shift = bl0 - 63;
        uint64_t x = sg_extract_top63(r0, 9, shift);
        uint64_t y = sg_extract_top63(r1, 9, shift);
        uint64_t thresh = (shift >= 260) ? 2ULL : ((1ULL << (260 - shift)) + 1ULL);

        uint64_t a00 = 1ULL, a01 = 0ULL, a10 = 0ULL, a11 = 1ULL;
        int steps = 0;

        for (;;) {
            uint64_t q1, q2;
            if ((steps & 1) == 0) {
                if (y <= a10 || x < a01) break;
                q1 = (x + a00) / (y - a10);
                q2 = (x - a01) / (y + a11);
            } else {
                if (y <= a11 || x < a00) break;
                q1 = (x + a01) / (y - a11);
                q2 = (x - a00) / (y + a10);
            }
            if (q1 != q2 || q1 == 0ULL || q1 > 0x7FFFFFFFULL) break;

            uint64_t na10 = a00 + q1 * a10;
            uint64_t na11 = a01 + q1 * a11;
            if (na10 > 0x7FFFFFFFULL || na11 > 0x7FFFFFFFULL) break;

            uint64_t ny = x - q1 * y;
            uint64_t err = ((steps & 1) == 0) ? na11 : na10;
            if (ny <= err + thresh) break;

            x = y;
            y = ny;
            a00 = a10;
            a01 = a11;
            a10 = na10;
            a11 = na11;
            ++steps;
        }

        if (steps == 0) {
            sg_exact_euclid_step(r0, r1, t0, t1);
            parity ^= 1;
        } else {
            uint64_t nr0[9], nr1[9], nt0[5], nt1[5];
            int nr = (bl0 + 63) / 64;
            memset(nr0, 0, sizeof(nr0));
            memset(nr1, 0, sizeof(nr1));
            if ((steps & 1) == 0) {
                sg_lincomb_sub(nr0, a00, r0, a01, r1, nr);
                sg_lincomb_sub(nr1, a11, r1, a10, r0, nr);
            } else {
                sg_lincomb_sub(nr0, a01, r1, a00, r0, nr);
                sg_lincomb_sub(nr1, a10, r0, a11, r1, nr);
                parity ^= 1;
            }
            sg_lincomb_add(nt0, a00, t0, a01, t1, 5);
            sg_lincomb_add(nt1, a10, t0, a11, t1, 5);
            memcpy(r0, nr0, sizeof(r0));
            memcpy(r1, nr1, sizeof(r1));
            memcpy(t0, nt0, sizeof(t0));
            memcpy(t1, nt1, sizeof(t1));
        }
    }

    memcpy(v0_out, t1, 5U * sizeof(uint64_t));
    *v0_neg = parity;
    memcpy(v1_out, r1, 5U * sizeof(uint64_t));
}
#endif /* P521_SAFEGCD_NEED_P */

#if defined(P521_SAFEGCD_NEED_N)
/* Constant-time inversion mod n (P-521 group order) in 62-bit representation (x in [1, n-1]) */
static void sg_inv_n_ct(sg_s62_t *x) {
    sg_s62_t d = {{ 0, 0, 0, 0, 0, 0, 0, 0, 0 }};
    sg_s62_t e = {{ 1, 0, 0, 0, 0, 0, 0, 0, 0 }};
    sg_s62_t f;
    sg_s62_t g = *x;
    for (size_t i = 0; i < 9U; ++i) {
        f.v[i] = (int64_t)SG_N62[i];
    }

    int64_t zeta = -1;
    sg_trans2x2_t t;
    for (int i = 0; i < 25; ++i) {
        zeta = sg_divsteps_62_ct(zeta, (uint64_t)f.v[0], (uint64_t)g.v[0], &t);
        sg_update_de_62_n(&d, &e, &t);
        sg_update_fg_62(&f, &g, &t);
    }

    sg_normalize_62_ct(&d, sg_sign_mask_i64(f.v[8]), SG_N62);
    *x = d;

    p521_backend_memzero(&d, sizeof(d));
    p521_backend_memzero(&e, sizeof(e));
    p521_backend_memzero(&f, sizeof(f));
    p521_backend_memzero(&g, sizeof(g));
    p521_backend_memzero(&t, sizeof(t));
    p521_backend_memzero(&zeta, sizeof(zeta));
}
#endif /* P521_SAFEGCD_NEED_N */

#endif /* P521_SAFEGCD_INTERNAL_H */
