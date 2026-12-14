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
