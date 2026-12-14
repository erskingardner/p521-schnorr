#include "backend.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

struct p521_ctx {
    EC_GROUP *group;
    BN_CTX   *bn_ctx;
    BIGNUM   *p;
    const BIGNUM *n;
};

struct p521_scalar {
    BIGNUM *bn;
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

    ctx->group = EC_GROUP_new_by_curve_name(NID_secp521r1);
    ctx->bn_ctx = BN_CTX_new();
    ctx->p = BN_new();
    if (!ctx->group || !ctx->bn_ctx || !ctx->p) {
        p521_backend_ctx_destroy(ctx);
        return NULL;
    }

    if (EC_GROUP_get_curve(ctx->group, ctx->p, NULL, NULL, ctx->bn_ctx) != 1) {
        p521_backend_ctx_destroy(ctx);
        return NULL;
    }

    ctx->n = EC_GROUP_get0_order(ctx->group);
    if (!ctx->n) {
        p521_backend_ctx_destroy(ctx);
        return NULL;
    }

    return ctx;
}

void p521_backend_ctx_destroy(p521_ctx_t *ctx) {
    if (!ctx) return;
    BN_free(ctx->p);
    BN_CTX_free(ctx->bn_ctx);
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
    return RAND_bytes(out, (int)len) == 1 ? P521_OK : P521_ERR_BACKEND;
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
    s->md_ctx = EVP_MD_CTX_new();
    if (!s->md_ctx) {
        free(s);
        return NULL;
    }
    if (EVP_DigestInit_ex(s->md_ctx, EVP_shake256(), NULL) != 1) {
        EVP_MD_CTX_free(s->md_ctx);
        free(s);
        return NULL;
    }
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
    return EVP_DigestUpdate(s->md_ctx, data, len) == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_backend_shake256_final(p521_shake_ctx_t *s, uint8_t *out, size_t out_len) {
    if (!s || (!out && out_len > 0)) return P521_ERR_INVALID_ARG;
    return EVP_DigestFinalXOF(s->md_ctx, out, out_len) == 1 ? P521_OK : P521_ERR_BACKEND;
}

/* ============================================================================
 * Scalar Operations (mod n)
 * ============================================================================ */

p521_scalar_t *p521_scalar_new(void) {
    p521_scalar_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->bn = BN_new();
    if (!s->bn) {
        free(s);
        return NULL;
    }
    BN_set_flags(s->bn, BN_FLG_CONSTTIME);
    return s;
}

void p521_scalar_free(p521_scalar_t *s) {
    if (!s) return;
    BN_clear_free(s->bn);
    free(s);
}

p521_status_t p521_scalar_from_bytes(p521_ctx_t *ctx, p521_scalar_t *out,
                                     const uint8_t in[P521_SCALAR_SIZE]) {
    if (!ctx || !out || !in) return P521_ERR_INVALID_ARG;
    if (!BN_bin2bn(in, P521_SCALAR_SIZE, out->bn)) return P521_ERR_BACKEND;
    BN_set_flags(out->bn, BN_FLG_CONSTTIME);
    if (BN_cmp(out->bn, ctx->n) >= 0) {
        BN_zero(out->bn);
        return P521_ERR_INVALID_SCALAR;
    }
    return P521_OK;
}

p521_status_t p521_scalar_from_wide_bytes(p521_ctx_t *ctx, p521_scalar_t *out,
                                          const uint8_t *in, size_t in_len) {
    if (!ctx || !out || (!in && in_len > 0) || in_len > (size_t)INT32_MAX) {
        return P521_ERR_INVALID_ARG;
    }
    BIGNUM *tmp = BN_bin2bn(in, (int)in_len, NULL);
    if (!tmp) return P521_ERR_BACKEND;
    BN_set_flags(tmp, BN_FLG_CONSTTIME);
    int ok = BN_nnmod(out->bn, tmp, ctx->n, ctx->bn_ctx);
    BN_clear_free(tmp);
    BN_set_flags(out->bn, BN_FLG_CONSTTIME);
    return ok == 1 ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_scalar_from_u64(p521_scalar_t *out, uint64_t v) {
    if (!out) return P521_ERR_INVALID_ARG;
    if (BN_set_word(out->bn, (BN_ULONG)v) != 1) return P521_ERR_BACKEND;
    BN_set_flags(out->bn, BN_FLG_CONSTTIME);
    return P521_OK;
}

p521_status_t p521_scalar_to_bytes(p521_ctx_t *ctx, uint8_t out[P521_SCALAR_SIZE],
                                   const p521_scalar_t *s) {
    (void)ctx;
    if (!out || !s) return P521_ERR_INVALID_ARG;
    if (BN_bn2binpad(s->bn, out, P521_SCALAR_SIZE) != P521_SCALAR_SIZE) {
        return P521_ERR_BACKEND;
    }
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

int p521_scalar_is_zero(const p521_scalar_t *s) {
    return s && BN_is_zero(s->bn);
}

int p521_scalar_is_one(const p521_scalar_t *s) {
    return s && BN_is_one(s->bn);
}

p521_status_t p521_scalar_copy(p521_scalar_t *dst, const p521_scalar_t *src) {
    if (!dst || !src) return P521_ERR_INVALID_ARG;
    if (!BN_copy(dst->bn, src->bn)) return P521_ERR_BACKEND;
    BN_set_flags(dst->bn, BN_FLG_CONSTTIME);
    return P521_OK;
}

p521_status_t p521_scalar_add(p521_ctx_t *ctx, p521_scalar_t *r,
                              const p521_scalar_t *a, const p521_scalar_t *b) {
    if (!ctx || !r || !a || !b) return P521_ERR_INVALID_ARG;
    if (BN_mod_add(r->bn, a->bn, b->bn, ctx->n, ctx->bn_ctx) != 1) return P521_ERR_BACKEND;
    BN_set_flags(r->bn, BN_FLG_CONSTTIME);
    return P521_OK;
}

p521_status_t p521_scalar_sub(p521_ctx_t *ctx, p521_scalar_t *r,
                              const p521_scalar_t *a, const p521_scalar_t *b) {
    if (!ctx || !r || !a || !b) return P521_ERR_INVALID_ARG;
    if (BN_mod_sub(r->bn, a->bn, b->bn, ctx->n, ctx->bn_ctx) != 1) return P521_ERR_BACKEND;
    BN_set_flags(r->bn, BN_FLG_CONSTTIME);
    return P521_OK;
}

p521_status_t p521_scalar_mul(p521_ctx_t *ctx, p521_scalar_t *r,
                              const p521_scalar_t *a, const p521_scalar_t *b) {
    if (!ctx || !r || !a || !b) return P521_ERR_INVALID_ARG;
    if (BN_mod_mul(r->bn, a->bn, b->bn, ctx->n, ctx->bn_ctx) != 1) return P521_ERR_BACKEND;
    BN_set_flags(r->bn, BN_FLG_CONSTTIME);
    return P521_OK;
}

p521_status_t p521_scalar_neg(p521_ctx_t *ctx, p521_scalar_t *r, const p521_scalar_t *a) {
    if (!ctx || !r || !a) return P521_ERR_INVALID_ARG;
    if (BN_is_zero(a->bn)) {
        BN_zero(r->bn);
        return P521_OK;
    }
    if (BN_sub(r->bn, ctx->n, a->bn) != 1) return P521_ERR_BACKEND;
    BN_set_flags(r->bn, BN_FLG_CONSTTIME);
    return P521_OK;
}

p521_status_t p521_scalar_inv(p521_ctx_t *ctx, p521_scalar_t *r, const p521_scalar_t *a) {
    if (!ctx || !r || !a) return P521_ERR_INVALID_ARG;
    if (BN_is_zero(a->bn)) return P521_ERR_INVALID_SCALAR;
    if (!BN_mod_inverse(r->bn, a->bn, ctx->n, ctx->bn_ctx)) return P521_ERR_BACKEND;
    BN_set_flags(r->bn, BN_FLG_CONSTTIME);
    return P521_OK;
}

/* ============================================================================
 * Point Operations (NIST P-521)
 * ============================================================================ */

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
    return EC_POINT_cmp(ctx->group, a->pt, b->pt, ctx->bn_ctx) == 0;
}

int p521_fe_is_canonical(p521_ctx_t *ctx, const uint8_t x[P521_XONLY_PUBKEY_SIZE]) {
    if (!ctx || !x) return 0;
    /* P-521 prime p = 2^521 - 1: top 7 bits of x[0] must be 0, and x != 2^521 - 1 */
    if ((x[0] & 0xFEU) != 0) return 0;
    BIGNUM *bx = BN_bin2bn(x, P521_XONLY_PUBKEY_SIZE, NULL);
    if (!bx) return 0;
    int ok = (BN_cmp(bx, ctx->p) < 0);
    BN_free(bx);
    return ok;
}

p521_status_t p521_point_from_compressed(p521_ctx_t *ctx, p521_point_t *out,
                                         const uint8_t in[P521_PUBKEY_SIZE]) {
    if (!ctx || !out || !in) return P521_ERR_INVALID_ARG;
    if (in[0] != 0x02U && in[0] != 0x03U) return P521_ERR_INVALID_POINT;
    if (!p521_fe_is_canonical(ctx, in + 1)) return P521_ERR_INVALID_POINT;

    if (EC_POINT_oct2point(ctx->group, out->pt, in, P521_PUBKEY_SIZE, ctx->bn_ctx) != 1) {
        return P521_ERR_INVALID_POINT;
    }
    if (EC_POINT_is_at_infinity(ctx->group, out->pt) == 1 ||
        EC_POINT_is_on_curve(ctx->group, out->pt, ctx->bn_ctx) != 1) {
        return P521_ERR_INVALID_POINT;
    }
    return P521_OK;
}

p521_status_t p521_point_to_compressed(p521_ctx_t *ctx, uint8_t out[P521_PUBKEY_SIZE],
                                       const p521_point_t *p) {
    if (!ctx || !out || !p) return P521_ERR_INVALID_ARG;
    if (EC_POINT_is_at_infinity(ctx->group, p->pt) == 1) return P521_ERR_INVALID_POINT;
    size_t n = EC_POINT_point2oct(ctx->group, p->pt, POINT_CONVERSION_COMPRESSED,
                                  out, P521_PUBKEY_SIZE, ctx->bn_ctx);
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
    return EC_POINT_add(ctx->group, r->pt, a->pt, b->pt, ctx->bn_ctx) == 1
        ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_neg(p521_ctx_t *ctx, p521_point_t *r, const p521_point_t *a) {
    if (!ctx || !r || !a) return P521_ERR_INVALID_ARG;
    if (r != a && EC_POINT_copy(r->pt, a->pt) != 1) return P521_ERR_BACKEND;
    return EC_POINT_invert(ctx->group, r->pt, ctx->bn_ctx) == 1
        ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul_gen(p521_ctx_t *ctx, p521_point_t *r, const p521_scalar_t *k) {
    if (!ctx || !r || !k) return P521_ERR_INVALID_ARG;
    return EC_POINT_mul(ctx->group, r->pt, k->bn, NULL, NULL, ctx->bn_ctx) == 1
        ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul(p521_ctx_t *ctx, p521_point_t *r,
                             const p521_scalar_t *k, const p521_point_t *p) {
    if (!ctx || !r || !k || !p) return P521_ERR_INVALID_ARG;
    return EC_POINT_mul(ctx->group, r->pt, NULL, p->pt, k->bn, ctx->bn_ctx) == 1
        ? P521_OK : P521_ERR_BACKEND;
}

p521_status_t p521_point_mul_add(p521_ctx_t *ctx, p521_point_t *r,
                                 const p521_scalar_t *g_scalar,
                                 const p521_scalar_t *p_scalar,
                                 const p521_point_t *p) {
    if (!ctx || !r) return P521_ERR_INVALID_ARG;
    if (p_scalar && !p) return P521_ERR_INVALID_ARG;
    return EC_POINT_mul(ctx->group, r->pt,
                        g_scalar ? g_scalar->bn : NULL,
                        p ? p->pt : NULL,
                        p_scalar ? p_scalar->bn : NULL,
                        ctx->bn_ctx) == 1
        ? P521_OK : P521_ERR_BACKEND;
}
