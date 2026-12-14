#include "backend.h"

#include <string.h>

/*
 * Constant-time 9-limb (9 x 64-bit = 576-bit container for 521-bit) scalar
 * arithmetic modulo the NIST P-521 prime group order:
 *
 *   n = 2^521 - DELTA
 *   n = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
 *   DELTA = 2^521 - n = 0x05AE79787C40D069948033FEB708F65A2FC44A36477663B851449048E16EC79BF7 (< 2^259)
 *
 * All operations execute with fixed instruction counts, fixed memory access
 * patterns, zero secret-dependent branches, and zero heap allocations.
 */

static const uint64_t P521_N[9] = {
    0xBB6FB71E91386409ULL,
    0x3BB5C9B8899C47AEULL,
    0x7FCC0148F709A5D0ULL,
    0x51868783BF2F966BULL,
    0xFFFFFFFFFFFFFFFAULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0x00000000000001FFULL
};

static const uint64_t P521_DELTA[5] = {
    0x449048E16EC79BF7ULL,
    0xC44A36477663B851ULL,
    0x8033FEB708F65A2FULL,
    0xAE79787C40D06994ULL,
    0x0000000000000005ULL
};

static const uint64_t P521_N_MINUS_2[9] = {
    0xBB6FB71E91386407ULL,
    0x3BB5C9B8899C47AEULL,
    0x7FCC0148F709A5D0ULL,
    0x51868783BF2F966BULL,
    0xFFFFFFFFFFFFFFFAULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0xFFFFFFFFFFFFFFFFULL,
    0x00000000000001FFULL
};

#if defined(__SIZEOF_INT128__) && !defined(P521_FORCE_PORTABLE_SCALAR)
__extension__ typedef unsigned __int128 p521_u128_t;

static inline void mul_add_carry(uint64_t a, uint64_t b, uint64_t add1, uint64_t add2,
                                 uint64_t *lo, uint64_t *hi) {
    p521_u128_t p = (p521_u128_t)a * (p521_u128_t)b + (p521_u128_t)add1 + (p521_u128_t)add2;
    *lo = (uint64_t)p;
    *hi = (uint64_t)(p >> 64);
}

static inline uint64_t add64_carry(uint64_t a, uint64_t b, uint64_t cin, uint64_t *out) {
    p521_u128_t s = (p521_u128_t)a + (p521_u128_t)b + (p521_u128_t)cin;
    *out = (uint64_t)s;
    return (uint64_t)(s >> 64);
}

static inline uint64_t sub64_borrow(uint64_t a, uint64_t b, uint64_t bin, uint64_t *out) {
    p521_u128_t d = (p521_u128_t)a - (p521_u128_t)b - (p521_u128_t)bin;
    *out = (uint64_t)d;
    return (uint64_t)(d >> 127);
}
#else
static inline uint64_t add64_carry(uint64_t a, uint64_t b, uint64_t cin, uint64_t *out) {
    uint64_t s1 = a + b;
    uint64_t c1 = ((a & b) | ((a | b) & ~s1)) >> 63;
    uint64_t s2 = s1 + cin;
    uint64_t c2 = ((s1 & cin) | ((s1 | cin) & ~s2)) >> 63;
    *out = s2;
    return c1 + c2;
}

static inline uint64_t sub64_borrow(uint64_t a, uint64_t b, uint64_t bin, uint64_t *out) {
    uint64_t d1 = a - b;
    uint64_t b1 = ((~a & b) | ((~a | b) & d1)) >> 63;
    uint64_t d2 = d1 - bin;
    uint64_t b2 = ((~d1 & bin) | ((~d1 | bin) & d2)) >> 63;
    *out = d2;
    return b1 + b2;
}

static inline void mul_add_carry(uint64_t a, uint64_t b, uint64_t add1, uint64_t add2,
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

    uint64_t c = add64_carry(r_lo, add1, 0, &r_lo);
    r_hi += c;
    c = add64_carry(r_lo, add2, 0, &r_lo);
    r_hi += c;

    *lo = r_lo;
    *hi = r_hi;
}
#endif

/* Value barrier to prevent compiler from turning constant-time masks into branches */
static inline uint64_t ct_value_barrier(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
#endif
    return v;
}

/* Return all-ones mask if v != 0, else 0 */
static inline uint64_t ct_nonzero_mask(uint64_t v) {
    uint64_t nz = (v | (0ULL - v)) >> 63;
    return ct_value_barrier(0ULL - nz);
}

typedef struct {
    uint64_t prod[18];
    uint64_t p1[14];
    uint64_t p2[10];
    uint64_t p3[9];
    uint64_t h0[10];
    uint64_t h1[6];
    uint64_t h2[2];
    uint64_t t[9];
} scalar_reduce_scratch_t;

/* Given s in [0, 2n - 1], reduce to [0, n - 1] via single branchless subtraction */
static void scalar_cond_sub_n_raw(uint64_t out[9], const uint64_t s[9], uint64_t t[9]) {
    uint64_t borrow = 0;
    for (size_t i = 0; i < 9; ++i) {
        borrow = sub64_borrow(s[i], P521_N[i], borrow, &t[i]);
    }
    /* borrow == 1 iff s < n => keep s; borrow == 0 iff s >= n => select t */
    uint64_t keep_s = ct_value_barrier(0ULL - borrow);
    for (size_t i = 0; i < 9; ++i) {
        out[i] = (s[i] & keep_s) | (t[i] & ~keep_s);
    }
}

static void scalar_cond_sub_n(uint64_t out[9], const uint64_t s[9]) {
    uint64_t t[9];
    scalar_cond_sub_n_raw(out, s, t);
    p521_backend_memzero(t, sizeof(t));
}

/*
 * Constant-time reduction of an 18-limb (1152-bit) unsigned integer mod n
 * via 4 Solinas folds using 2^521 == DELTA (mod n), DELTA < 2^259.
 * Uses caller-provided scratch so loops (like scalar_inv) cleanse once on exit.
 */
static void scalar_reduce_18_scratch(p521_scalar_t *out, const uint64_t w[18],
                                     scalar_reduce_scratch_t *sc) {
    /* Fold 1: W < 2^1152 -> L0 (< 2^521, 9 limbs) + H0 (< 2^631, 10 limbs) * DELTA -> P1 (< 2^891, 14 limbs) */
    uint64_t *p1 = sc->p1;
    uint64_t *h0 = sc->h0;
    for (size_t i = 0; i < 8; ++i) p1[i] = w[i];
    p1[8] = w[8] & 0x1FFULL;
    for (size_t i = 9; i < 14; ++i) p1[i] = 0;

    for (size_t j = 0; j < 9; ++j) {
        h0[j] = (w[j + 8] >> 9) | (w[j + 9] << 55);
    }
    h0[9] = w[17] >> 9;

    for (size_t j = 0; j < 5; ++j) {
        uint64_t carry = 0;
        for (size_t i = 0; i < 10; ++i) {
            mul_add_carry(h0[i], P521_DELTA[j], p1[i + j], carry, &p1[i + j], &carry);
        }
        for (size_t k = 10 + j; k < 14; ++k) {
            carry = add64_carry(p1[k], 0, carry, &p1[k]);
        }
    }

    /* Fold 2: P1 < 2^891 -> L1 (< 2^521) + H1 (< 2^370, 6 limbs) * DELTA -> P2 (< 2^630, 10 limbs) */
    uint64_t *p2 = sc->p2;
    uint64_t *h1 = sc->h1;
    for (size_t i = 0; i < 8; ++i) p2[i] = p1[i];
    p2[8] = p1[8] & 0x1FFULL;
    p2[9] = 0;

    for (size_t j = 0; j < 5; ++j) {
        h1[j] = (p1[j + 8] >> 9) | (p1[j + 9] << 55);
    }
    h1[5] = p1[13] >> 9;

    for (size_t j = 0; j < 5; ++j) {
        uint64_t carry = 0;
        for (size_t i = 0; i < 6; ++i) {
            mul_add_carry(h1[i], P521_DELTA[j], p2[i + j], carry, &p2[i + j], &carry);
        }
        for (size_t k = 6 + j; k < 10; ++k) {
            carry = add64_carry(p2[k], 0, carry, &p2[k]);
        }
    }

    /* Fold 3: P2 < 2^630 -> L2 (< 2^521) + H2 (< 2^109, 2 limbs) * DELTA -> P3 (< 2^522, 9 limbs) */
    uint64_t *p3 = sc->p3;
    uint64_t *h2 = sc->h2;
    for (size_t i = 0; i < 8; ++i) p3[i] = p2[i];
    p3[8] = p2[8] & 0x1FFULL;

    h2[0] = (p2[8] >> 9) | (p2[9] << 55);
    h2[1] = p2[9] >> 9;

    for (size_t j = 0; j < 5; ++j) {
        uint64_t carry = 0;
        for (size_t i = 0; i < 2; ++i) {
            mul_add_carry(h2[i], P521_DELTA[j], p3[i + j], carry, &p3[i + j], &carry);
        }
        for (size_t k = 2 + j; k < 9; ++k) {
            carry = add64_carry(p3[k], 0, carry, &p3[k]);
        }
    }

    /* Fold 4: P3 < 2^522 -> q = P3 >> 521 in {0, 1}; P4 = (P3 mod 2^521) + q * DELTA < 2n */
    uint64_t q = p3[8] >> 9;
    p3[8] &= 0x1FFULL;
    uint64_t carry = 0;
    for (size_t j = 0; j < 5; ++j) {
        mul_add_carry(q, P521_DELTA[j], p3[j], carry, &p3[j], &carry);
    }
    for (size_t j = 5; j < 9; ++j) {
        carry = add64_carry(p3[j], 0, carry, &p3[j]);
    }

    scalar_cond_sub_n_raw(out->d, p3, sc->t);
}

static void scalar_reduce_18(p521_scalar_t *out, const uint64_t w[18]) {
    scalar_reduce_scratch_t sc;
    scalar_reduce_18_scratch(out, w, &sc);
    p521_backend_memzero(&sc, sizeof(sc));
}

void p521_scalar_clear(p521_scalar_t *s) {
    if (s) {
        p521_backend_memzero(s, sizeof(*s));
    }
}

p521_status_t p521_scalar_from_u64(p521_scalar_t *out, uint64_t v) {
    if (!out) return P521_ERR_INVALID_ARG;
    out->d[0] = v;
    for (size_t i = 1; i < 9; ++i) {
        out->d[i] = 0;
    }
    return P521_OK;
}

static uint64_t load_be64(const uint8_t b[8]) {
    return ((uint64_t)b[0] << 56) |
           ((uint64_t)b[1] << 48) |
           ((uint64_t)b[2] << 40) |
           ((uint64_t)b[3] << 32) |
           ((uint64_t)b[4] << 24) |
           ((uint64_t)b[5] << 16) |
           ((uint64_t)b[6] << 8)  |
           ((uint64_t)b[7]);
}

static void store_be64(uint8_t b[8], uint64_t v) {
    b[0] = (uint8_t)(v >> 56);
    b[1] = (uint8_t)(v >> 48);
    b[2] = (uint8_t)(v >> 40);
    b[3] = (uint8_t)(v >> 32);
    b[4] = (uint8_t)(v >> 24);
    b[5] = (uint8_t)(v >> 16);
    b[6] = (uint8_t)(v >> 8);
    b[7] = (uint8_t)(v);
}

p521_status_t p521_scalar_from_bytes(p521_ctx_t *ctx, p521_scalar_t *out,
                                     const uint8_t in[P521_SCALAR_SIZE]) {
    if (!ctx || !out || !in) return P521_ERR_INVALID_ARG;

    uint64_t tmp[9];
    for (size_t i = 0; i < 8; ++i) {
        tmp[i] = load_be64(in + (P521_SCALAR_SIZE - 8 * (i + 1)));
    }
    tmp[8] = ((uint64_t)in[0] << 8) | (uint64_t)in[1];

    /* Constant-time check: tmp < n iff subtracting n produces borrow == 1 */
    uint64_t diff[9];
    uint64_t borrow = 0;
    for (size_t i = 0; i < 9; ++i) {
        borrow = sub64_borrow(tmp[i], P521_N[i], borrow, &diff[i]);
    }
    p521_backend_memzero(diff, sizeof(diff));

    uint64_t valid_mask = ct_value_barrier(0ULL - borrow);
    for (size_t i = 0; i < 9; ++i) {
        out->d[i] = tmp[i] & valid_mask;
    }
    p521_backend_memzero(tmp, sizeof(tmp));

    return (borrow == 1ULL) ? P521_OK : P521_ERR_INVALID_SCALAR;
}

p521_status_t p521_scalar_to_bytes(p521_ctx_t *ctx, uint8_t out[P521_SCALAR_SIZE],
                                   const p521_scalar_t *s) {
    (void)ctx;
    if (!out || !s) return P521_ERR_INVALID_ARG;

    out[0] = (uint8_t)(s->d[8] >> 8);
    out[1] = (uint8_t)(s->d[8]);
    for (size_t i = 0; i < 8; ++i) {
        store_be64(out + (P521_SCALAR_SIZE - 8 * (i + 1)), s->d[i]);
    }
    return P521_OK;
}

p521_status_t p521_scalar_from_wide_bytes(p521_ctx_t *ctx, p521_scalar_t *out,
                                          const uint8_t *in, size_t in_len) {
    if (!ctx || !out || (!in && in_len > 0)) {
        return P521_ERR_INVALID_ARG;
    }

    /* Fast path: any <= 64-byte (512-bit) unsigned integer is strictly < 2^512 < n */
    if (in_len <= 64) {
        uint8_t pad[64];
        memset(pad, 0, sizeof(pad));
        if (in_len > 0) {
            memcpy(pad + (sizeof(pad) - in_len), in, in_len);
        }
        for (size_t i = 0; i < 8; ++i) {
            out->d[i] = load_be64(pad + (sizeof(pad) - 8 * (i + 1)));
        }
        out->d[8] = 0ULL;
        p521_backend_memzero(pad, sizeof(pad));
        return P521_OK;
    }

    if (in_len <= 144) {
        uint8_t pad[144];
        memset(pad, 0, sizeof(pad));
        if (in_len > 0) {
            memcpy(pad + (sizeof(pad) - in_len), in, in_len);
        }
        uint64_t w[18];
        for (size_t i = 0; i < 18; ++i) {
            w[i] = load_be64(pad + (sizeof(pad) - 8 * (i + 1)));
        }
        scalar_reduce_18(out, w);
        p521_backend_memzero(pad, sizeof(pad));
        p521_backend_memzero(w, sizeof(w));
        return P521_OK;
    }

    /* Arbitrary length > 144 bytes: Horner reduction in 64-byte blocks */
    p521_scalar_t acc, factor, chunk_s;
    p521_scalar_from_u64(&acc, 0);
    /* 2^512 mod n: limb 8 = 1, limbs 0..7 = 0 (< n since n >= 2^520) */
    p521_scalar_from_u64(&factor, 0);
    factor.d[8] = 1ULL;

    size_t offset = 0;
    size_t first = in_len % 64;
    if (first == 0) first = 64;
    p521_scalar_from_wide_bytes(ctx, &acc, in, first);
    offset = first;

    while (offset < in_len) {
        p521_scalar_mul(ctx, &acc, &acc, &factor);
        p521_scalar_from_wide_bytes(ctx, &chunk_s, in + offset, 64);
        p521_scalar_add(ctx, &acc, &acc, &chunk_s);
        offset += 64;
    }

    *out = acc;
    p521_scalar_clear(&acc);
    p521_scalar_clear(&chunk_s);
    return P521_OK;
}

int p521_scalar_is_zero(const p521_scalar_t *s) {
    if (!s) return 1;
    uint64_t acc = 0;
    for (size_t i = 0; i < 9; ++i) {
        acc |= s->d[i];
    }
    return ct_nonzero_mask(acc) == 0ULL;
}

int p521_scalar_is_one(const p521_scalar_t *s) {
    if (!s) return 0;
    uint64_t acc = s->d[0] ^ 1ULL;
    for (size_t i = 1; i < 9; ++i) {
        acc |= s->d[i];
    }
    return ct_nonzero_mask(acc) == 0ULL;
}

p521_status_t p521_scalar_copy(p521_scalar_t *dst, const p521_scalar_t *src) {
    if (!dst || !src) return P521_ERR_INVALID_ARG;
    *dst = *src;
    return P521_OK;
}

p521_status_t p521_scalar_add(p521_ctx_t *ctx, p521_scalar_t *r,
                              const p521_scalar_t *a, const p521_scalar_t *b) {
    if (!ctx || !r || !a || !b) return P521_ERR_INVALID_ARG;
    uint64_t sum[9];
    uint64_t carry = 0;
    for (size_t i = 0; i < 9; ++i) {
        carry = add64_carry(a->d[i], b->d[i], carry, &sum[i]);
    }
    scalar_cond_sub_n(r->d, sum);
    p521_backend_memzero(sum, sizeof(sum));
    return P521_OK;
}

p521_status_t p521_scalar_sub(p521_ctx_t *ctx, p521_scalar_t *r,
                              const p521_scalar_t *a, const p521_scalar_t *b) {
    if (!ctx || !r || !a || !b) return P521_ERR_INVALID_ARG;
    uint64_t diff[9];
    uint64_t borrow = 0;
    for (size_t i = 0; i < 9; ++i) {
        borrow = sub64_borrow(a->d[i], b->d[i], borrow, &diff[i]);
    }
    uint64_t mask = ct_value_barrier(0ULL - borrow);
    uint64_t carry = 0;
    for (size_t i = 0; i < 9; ++i) {
        carry = add64_carry(diff[i], P521_N[i] & mask, carry, &r->d[i]);
    }
    p521_backend_memzero(diff, sizeof(diff));
    return P521_OK;
}

p521_status_t p521_scalar_neg(p521_ctx_t *ctx, p521_scalar_t *r,
                              const p521_scalar_t *a) {
    if (!ctx || !r || !a) return P521_ERR_INVALID_ARG;
    uint64_t acc = 0;
    for (size_t i = 0; i < 9; ++i) {
        acc |= a->d[i];
    }
    uint64_t nz_mask = ct_nonzero_mask(acc);
    uint64_t borrow = 0;
    uint64_t diff[9];
    for (size_t i = 0; i < 9; ++i) {
        borrow = sub64_borrow(P521_N[i], a->d[i], borrow, &diff[i]);
        r->d[i] = diff[i] & nz_mask;
    }
    p521_backend_memzero(diff, sizeof(diff));
    return P521_OK;
}

static void scalar_mul_scratch(p521_scalar_t *r, const p521_scalar_t *a,
                               const p521_scalar_t *b, scalar_reduce_scratch_t *sc) {
    uint64_t *prod = sc->prod;
    memset(prod, 0, sizeof(sc->prod));

    for (size_t i = 0; i < 9; ++i) {
        uint64_t carry = 0;
        for (size_t j = 0; j < 9; ++j) {
            mul_add_carry(a->d[i], b->d[j], prod[i + j], carry, &prod[i + j], &carry);
        }
        prod[i + 9] = carry;
    }

    scalar_reduce_18_scratch(r, prod, sc);
}

/* Constant-time 9-limb squaring mod n (45 limb muls instead of 81) */
static void scalar_sqr_scratch(p521_scalar_t *r, const p521_scalar_t *a,
                               scalar_reduce_scratch_t *sc) {
    uint64_t *prod = sc->prod;
    memset(prod, 0, sizeof(sc->prod));

    /* Strict upper triangle: sum_{i < j} a[i] * a[j] * 2^(64*(i+j)) */
    for (size_t i = 0; i < 8; ++i) {
        uint64_t carry = 0;
        for (size_t j = i + 1; j < 9; ++j) {
            mul_add_carry(a->d[i], a->d[j], prod[i + j], carry, &prod[i + j], &carry);
        }
        prod[i + 9] = carry;
    }

    /* Double off-diagonal terms */
    uint64_t bit = 0;
    for (size_t k = 1; k < 17; ++k) {
        uint64_t next_bit = prod[k] >> 63;
        prod[k] = (prod[k] << 1) | bit;
        bit = next_bit;
    }
    prod[17] = bit;

    /* Add diagonal squares a[i]^2 at limbs 2*i and 2*i + 1 */
    uint64_t carry = 0;
    for (size_t i = 0; i < 9; ++i) {
        uint64_t lo, hi;
        mul_add_carry(a->d[i], a->d[i], prod[2 * i], carry, &lo, &hi);
        prod[2 * i] = lo;
        carry = add64_carry(prod[2 * i + 1], hi, 0, &prod[2 * i + 1]);
    }

    scalar_reduce_18_scratch(r, prod, sc);
}

static void scalar_sqr_n_scratch(p521_scalar_t *r, const p521_scalar_t *a,
                                 size_t n, scalar_reduce_scratch_t *sc) {
    *r = *a;
    for (size_t i = 0; i < n; ++i) {
        scalar_sqr_scratch(r, r, sc);
    }
}

p521_status_t p521_scalar_mul(p521_ctx_t *ctx, p521_scalar_t *r,
                              const p521_scalar_t *a, const p521_scalar_t *b) {
    if (!ctx || !r || !a || !b) return P521_ERR_INVALID_ARG;
    scalar_reduce_scratch_t sc;
    scalar_mul_scratch(r, a, b, &sc);
    p521_backend_memzero(&sc, sizeof(sc));
    return P521_OK;
}

/*
 * Constant-time Fermat inversion a^(n - 2) mod n.
 * The exponent P521_N_MINUS_2 is a public compile-time constant:
 *   - Top 262 bits (bits 520..259) are all 1s -> addition chain (10 muls).
 *   - Bits 258..256 are 0b010 (2).
 *   - Bottom 256 bits (bits 255..0) use 4-bit windows indexed by the constant nibbles.
 * Control flow and memory accesses depend ONLY on the public constant n - 2,
 * never on the secret input scalar a.
 */
p521_status_t p521_scalar_inv(p521_ctx_t *ctx, p521_scalar_t *r,
                              const p521_scalar_t *a) {
    if (!ctx || !r || !a) return P521_ERR_INVALID_ARG;
    if (p521_scalar_is_zero(a)) return P521_ERR_INVALID_SCALAR;

    scalar_reduce_scratch_t sc;
    p521_scalar_t tbl[16];
    p521_scalar_from_u64(&tbl[0], 1);
    tbl[1] = *a;
    scalar_sqr_scratch(&tbl[2], &tbl[1], &sc);
    scalar_mul_scratch(&tbl[3], &tbl[2], &tbl[1], &sc);
    for (size_t i = 4; i < 16; ++i) {
        if ((i & 1U) == 0U) {
            scalar_sqr_scratch(&tbl[i], &tbl[i >> 1], &sc);
        } else {
            scalar_mul_scratch(&tbl[i], &tbl[i - 1U], &tbl[1], &sc);
        }
    }

    /* Addition chain for a^(2^262 - 1): x2 = tbl[3], x4 = tbl[15] */
    p521_scalar_t x8, x16, x32, x64, x128, x256, acc, tmp;
    scalar_sqr_n_scratch(&tmp, &tbl[15], 4, &sc);   scalar_mul_scratch(&x8, &tmp, &tbl[15], &sc);
    scalar_sqr_n_scratch(&tmp, &x8, 8, &sc);        scalar_mul_scratch(&x16, &tmp, &x8, &sc);
    scalar_sqr_n_scratch(&tmp, &x16, 16, &sc);      scalar_mul_scratch(&x32, &tmp, &x16, &sc);
    scalar_sqr_n_scratch(&tmp, &x32, 32, &sc);      scalar_mul_scratch(&x64, &tmp, &x32, &sc);
    scalar_sqr_n_scratch(&tmp, &x64, 64, &sc);      scalar_mul_scratch(&x128, &tmp, &x64, &sc);
    scalar_sqr_n_scratch(&tmp, &x128, 128, &sc);    scalar_mul_scratch(&x256, &tmp, &x128, &sc);
    scalar_sqr_n_scratch(&tmp, &x256, 4, &sc);      scalar_mul_scratch(&acc, &tmp, &tbl[15], &sc);
    scalar_sqr_n_scratch(&tmp, &acc, 2, &sc);       scalar_mul_scratch(&acc, &tmp, &tbl[3], &sc);

    /* Bits 258..256 of (n - 2) = 0b010 (2) */
    scalar_sqr_n_scratch(&acc, &acc, 3, &sc);
    scalar_mul_scratch(&acc, &acc, &tbl[2], &sc);

    /* Remaining 256 bits (limbs 3..0): 64 4-bit windows */
    for (int w = 63; w >= 0; --w) {
        scalar_sqr_n_scratch(&acc, &acc, 4, &sc);
        int bit_pos = w * 4;
        size_t limb_idx = (size_t)(bit_pos / 64);
        unsigned int shift = (unsigned int)(bit_pos % 64);
        uint64_t nib = (P521_N_MINUS_2[limb_idx] >> shift) & 0xFULL;
        if (nib != 0ULL) {
            scalar_mul_scratch(&acc, &acc, &tbl[nib], &sc);
        }
    }

    *r = acc;
    p521_backend_memzero(&sc, sizeof(sc));
    p521_backend_memzero(tbl, sizeof(tbl));
    p521_scalar_clear(&x8);
    p521_scalar_clear(&x16);
    p521_scalar_clear(&x32);
    p521_scalar_clear(&x64);
    p521_scalar_clear(&x128);
    p521_scalar_clear(&x256);
    p521_scalar_clear(&acc);
    p521_scalar_clear(&tmp);
    return P521_OK;
}

p521_status_t p521_scalar_random(p521_ctx_t *ctx, p521_scalar_t *out) {
    if (!ctx || !out) return P521_ERR_INVALID_ARG;
    uint8_t wide[P521_WIDE_SCALAR_SIZE];
    p521_status_t st = P521_ERR_BACKEND;

    for (int tries = 0; tries < 16; ++tries) {
        st = p521_backend_rand_bytes(wide, sizeof(wide));
        if (st != P521_OK) break;
        st = p521_scalar_from_wide_bytes(ctx, out, wide, sizeof(wide));
        if (st != P521_OK) break;
        if (!p521_scalar_is_zero(out)) {
            p521_backend_memzero(wide, sizeof(wide));
            return P521_OK;
        }
    }
    p521_backend_memzero(wide, sizeof(wide));
    return st == P521_OK ? P521_ERR_BACKEND : st;
}
