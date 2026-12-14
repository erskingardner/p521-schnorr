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

/* Immutable once constructed: safe to share concurrently across threads. */
struct p521_ctx {
    EC_GROUP *group;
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

    ERR_set_mark();
    ctx->group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    ERR_pop_to_mark();
    if (!ctx->group) {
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

static BIGNUM *scalar_to_secure_bn(p521_ctx_t *ctx, const p521_scalar_t *k) {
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
    p->pt = EC_POINT_new(ctx->group);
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
    return EC_POINT_set_to_infinity(ctx->group, p->pt) == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_set_generator(p521_ctx_t *ctx, p521_point_t *p) {
    if (!ctx || !p) return P521_ERR_INVALID_ARG;
    const EC_POINT *g = EC_GROUP_get0_generator(ctx->group);
    if (!g) return P521_ERR_BACKEND;
    return EC_POINT_copy(p->pt, g) == 1 ? P521_OK : P521_ERR_BACKEND;
}

int p521_point_is_infinity(p521_ctx_t *ctx, const p521_point_t *p) {
    if (!ctx || !p) return 1;
    return EC_POINT_is_at_infinity(ctx->group, p->pt) == 1;
}

p521_status_t p521_point_copy(p521_point_t *dst, const p521_point_t *src) {
    if (!dst || !src) return P521_ERR_INVALID_ARG;
    return EC_POINT_copy(dst->pt, src->pt) == 1 ? P521_OK : P521_ERR_BACKEND;
}

int p521_point_equal(p521_ctx_t *ctx, const p521_point_t *a, const p521_point_t *b) {
    if (!ctx || !a || !b) return 0;
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) return 0;
    ERR_set_mark();
    int cmp = EC_POINT_cmp(ctx->group, a->pt, b->pt, bn_ctx);
    ERR_pop_to_mark();
    BN_CTX_free(bn_ctx);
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

p521_status_t p521_point_from_compressed(p521_ctx_t *ctx, p521_point_t *out,
                                         const uint8_t in[P521_PUBKEY_SIZE]) {
    if (!ctx || !out || !in) return P521_ERR_INVALID_ARG;
    if (in[0] != 0x02U && in[0] != 0x03U) return P521_ERR_INVALID_POINT;
    if (!p521_fe_is_canonical(ctx, in + 1)) return P521_ERR_INVALID_POINT;

    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) return P521_ERR_ALLOC;

    ERR_set_mark();
    int ok = EC_POINT_oct2point(ctx->group, out->pt, in, P521_PUBKEY_SIZE, bn_ctx);
    ERR_pop_to_mark();
    BN_CTX_free(bn_ctx);

    if (ok != 1 || EC_POINT_is_at_infinity(ctx->group, out->pt) == 1) {
        return P521_ERR_INVALID_POINT;
    }
    return P521_OK;
}

p521_status_t p521_point_to_compressed(p521_ctx_t *ctx, uint8_t out[P521_PUBKEY_SIZE],
                                       const p521_point_t *p) {
    if (!ctx || !out || !p) return P521_ERR_INVALID_ARG;
    if (EC_POINT_is_at_infinity(ctx->group, p->pt) == 1) return P521_ERR_INVALID_POINT;

    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) return P521_ERR_ALLOC;
    ERR_set_mark();
    size_t n = EC_POINT_point2oct(ctx->group, p->pt, POINT_CONVERSION_COMPRESSED,
                                  out, P521_PUBKEY_SIZE, bn_ctx);
    ERR_pop_to_mark();
    BN_CTX_free(bn_ctx);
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
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) return P521_ERR_ALLOC;
    ERR_set_mark();
    int ok = EC_POINT_add(ctx->group, r->pt, a->pt, b->pt, bn_ctx);
    ERR_pop_to_mark();
    BN_CTX_free(bn_ctx);
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_neg(p521_ctx_t *ctx, p521_point_t *r, const p521_point_t *a) {
    if (!ctx || !r || !a) return P521_ERR_INVALID_ARG;
    if (r != a && EC_POINT_copy(r->pt, a->pt) != 1) return P521_ERR_BACKEND;
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) return P521_ERR_ALLOC;
    ERR_set_mark();
    int ok = EC_POINT_invert(ctx->group, r->pt, bn_ctx);
    ERR_pop_to_mark();
    BN_CTX_free(bn_ctx);
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul_gen(p521_ctx_t *ctx, p521_point_t *r, const p521_scalar_t *k) {
    if (!ctx || !r || !k) return P521_ERR_INVALID_ARG;
    BIGNUM *k_bn = scalar_to_secure_bn(ctx, k);
    if (!k_bn) return P521_ERR_ALLOC;
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) {
        BN_clear_free(k_bn);
        return P521_ERR_ALLOC;
    }
    ERR_set_mark();
    int ok = EC_POINT_mul(ctx->group, r->pt, k_bn, NULL, NULL, bn_ctx);
    ERR_pop_to_mark();
    BN_CTX_free(bn_ctx);
    BN_clear_free(k_bn);
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul(p521_ctx_t *ctx, p521_point_t *r,
                             const p521_scalar_t *k, const p521_point_t *p) {
    if (!ctx || !r || !k || !p) return P521_ERR_INVALID_ARG;
    BIGNUM *k_bn = scalar_to_secure_bn(ctx, k);
    if (!k_bn) return P521_ERR_ALLOC;
    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) {
        BN_clear_free(k_bn);
        return P521_ERR_ALLOC;
    }
    ERR_set_mark();
    int ok = EC_POINT_mul(ctx->group, r->pt, NULL, p->pt, k_bn, bn_ctx);
    ERR_pop_to_mark();
    BN_CTX_free(bn_ctx);
    BN_clear_free(k_bn);
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul_add(p521_ctx_t *ctx, p521_point_t *r,
                                 const p521_scalar_t *g_scalar,
                                 const p521_scalar_t *p_scalar,
                                 const p521_point_t *p) {
    if (!ctx || !r) return P521_ERR_INVALID_ARG;
    if (p_scalar && !p) return P521_ERR_INVALID_ARG;

    BIGNUM *g_bn = NULL;
    BIGNUM *p_bn = NULL;
    if (g_scalar) {
        g_bn = scalar_to_secure_bn(ctx, g_scalar);
        if (!g_bn) return P521_ERR_ALLOC;
    }
    if (p_scalar) {
        p_bn = scalar_to_secure_bn(ctx, p_scalar);
        if (!p_bn) {
            BN_clear_free(g_bn);
            return P521_ERR_ALLOC;
        }
    }

    BN_CTX *bn_ctx = BN_CTX_secure_new();
    if (!bn_ctx) {
        BN_clear_free(g_bn);
        BN_clear_free(p_bn);
        return P521_ERR_ALLOC;
    }

    ERR_set_mark();
    int ok = EC_POINT_mul(ctx->group, r->pt,
                          g_bn,
                          p ? p->pt : NULL,
                          p_bn,
                          bn_ctx);
    ERR_pop_to_mark();
    BN_CTX_free(bn_ctx);
    BN_clear_free(g_bn);
    BN_clear_free(p_bn);
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul_u32(p521_ctx_t *ctx, p521_point_t *r,
                                 uint32_t scalar_u32, const p521_point_t *p) {
    if (!ctx || !r || !p) return P521_ERR_INVALID_ARG;
    if (scalar_u32 == 0U || EC_POINT_is_at_infinity(ctx->group, p->pt) == 1) {
        return p521_point_set_infinity(ctx, r);
    }
    if (scalar_u32 == 1U) {
        return (r == p) ? P521_OK : p521_point_copy(r, p);
    }

    BN_CTX *bn_ctx = BN_CTX_secure_new();
    EC_POINT *acc = EC_POINT_new(ctx->group);
    if (!bn_ctx || !acc) {
        BN_CTX_free(bn_ctx);
        EC_POINT_free(acc);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = P521_OK;
    ERR_set_mark();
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

    unsigned int w = 3U;
    if (n_terms >= 768U) {
        w = 7U;
    } else if (n_terms >= 192U) {
        w = 6U;
    } else if (n_terms >= 48U) {
        w = 5U;
    } else if (n_terms >= 12U) {
        w = 4U;
    }

    size_t n_buckets = ((size_t)1U << w) - 1U;
    size_t n_windows = (max_bits + w - 1U) / w;

    BN_CTX *bn_ctx = BN_CTX_secure_new();
    EC_POINT **buckets = calloc(n_buckets, sizeof(*buckets));
    EC_POINT *acc = EC_POINT_new(ctx->group);
    EC_POINT *running = EC_POINT_new(ctx->group);
    EC_POINT *win_sum = EC_POINT_new(ctx->group);
    EC_POINT *g_term = NULL;
    BIGNUM *g_bn = NULL;

    p521_status_t st = P521_ERR_ALLOC;
    if (!bn_ctx || !buckets || !acc || !running || !win_sum) {
        goto cleanup;
    }
    for (size_t b = 0; b < n_buckets; ++b) {
        buckets[b] = EC_POINT_new(ctx->group);
        if (!buckets[b]) goto cleanup;
    }
    if (g_scalar && !p521_scalar_is_zero(g_scalar)) {
        g_term = EC_POINT_new(ctx->group);
        g_bn = scalar_to_secure_bn(ctx, g_scalar);
        if (!g_term || !g_bn) goto cleanup;
    }

    st = P521_ERR_BACKEND;
    ERR_set_mark();
    if (EC_POINT_set_to_infinity(ctx->group, acc) != 1) {
        ERR_pop_to_mark();
        goto cleanup;
    }

    for (size_t win_rev = 0; win_rev < n_windows; ++win_rev) {
        size_t win = n_windows - 1U - win_rev;
        if (win_rev > 0) {
            for (unsigned int d = 0; d < w; ++d) {
                if (EC_POINT_dbl(ctx->group, acc, acc, bn_ctx) != 1) {
                    ERR_pop_to_mark();
                    goto cleanup;
                }
            }
        }

        for (size_t b = 0; b < n_buckets; ++b) {
            if (EC_POINT_set_to_infinity(ctx->group, buckets[b]) != 1) {
                ERR_pop_to_mark();
                goto cleanup;
            }
        }

        size_t bit_pos = win * w;
        for (size_t i = 0; i < n_terms; ++i) {
            uint32_t digit = scalar_extract_window(&scalars[i], bit_pos, w);
            if (digit != 0U) {
                if (EC_POINT_add(ctx->group, buckets[digit - 1U],
                                 buckets[digit - 1U], points[i]->pt, bn_ctx) != 1) {
                    ERR_pop_to_mark();
                    goto cleanup;
                }
            }
        }

        if (EC_POINT_set_to_infinity(ctx->group, running) != 1 ||
            EC_POINT_set_to_infinity(ctx->group, win_sum) != 1) {
            ERR_pop_to_mark();
            goto cleanup;
        }
        int running_inf = 1;
        for (size_t b_rev = 0; b_rev < n_buckets; ++b_rev) {
            EC_POINT *bpt = buckets[n_buckets - 1U - b_rev];
            if (EC_POINT_is_at_infinity(ctx->group, bpt) != 1) {
                if (EC_POINT_add(ctx->group, running, running, bpt, bn_ctx) != 1) {
                    ERR_pop_to_mark();
                    goto cleanup;
                }
                running_inf = 0;
            }
            if (!running_inf) {
                if (EC_POINT_add(ctx->group, win_sum, win_sum, running, bn_ctx) != 1) {
                    ERR_pop_to_mark();
                    goto cleanup;
                }
            }
        }

        if (EC_POINT_add(ctx->group, acc, acc, win_sum, bn_ctx) != 1) {
            ERR_pop_to_mark();
            goto cleanup;
        }
    }

    if (g_bn) {
        if (EC_POINT_mul(ctx->group, g_term, g_bn, NULL, NULL, bn_ctx) != 1 ||
            EC_POINT_add(ctx->group, acc, acc, g_term, bn_ctx) != 1) {
            ERR_pop_to_mark();
            goto cleanup;
        }
    }

    if (EC_POINT_copy(r->pt, acc) == 1) {
        st = P521_OK;
    }
    ERR_pop_to_mark();

cleanup:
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
    return st;
}
