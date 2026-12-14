#include "backend.h"

p521_status_t p521_seckey_tweak_add(p521_ctx_t *ctx,
                                    uint8_t seckey_out[P521_SCALAR_SIZE],
                                    const uint8_t seckey[P521_SCALAR_SIZE],
                                    const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!ctx || !seckey_out || !seckey || !tweak) return P521_ERR_INVALID_ARG;

    p521_scalar_t *d = p521_scalar_new();
    p521_scalar_t *t = p521_scalar_new();
    p521_scalar_t *r = p521_scalar_new();
    if (!d || !t || !r) {
        p521_scalar_free(d);
        p521_scalar_free(t);
        p521_scalar_free(r);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_scalar_from_bytes(ctx, d, seckey);
    if (st != P521_OK || p521_scalar_is_zero(d)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_from_bytes(ctx, t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }
    st = p521_scalar_add(ctx, r, d, t);
    if (st != P521_OK) goto cleanup;
    if (p521_scalar_is_zero(r)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_to_bytes(ctx, seckey_out, r);

cleanup:
    p521_scalar_free(d);
    p521_scalar_free(t);
    p521_scalar_free(r);
    return st;
}

p521_status_t p521_pubkey_tweak_add(p521_ctx_t *ctx,
                                    uint8_t pubkey_out[P521_PUBKEY_SIZE],
                                    const uint8_t pubkey[P521_PUBKEY_SIZE],
                                    const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!ctx || !pubkey_out || !pubkey || !tweak) return P521_ERR_INVALID_ARG;

    p521_point_t  *P = p521_point_new(ctx);
    p521_point_t  *T = p521_point_new(ctx);
    p521_point_t  *Q = p521_point_new(ctx);
    p521_scalar_t *t = p521_scalar_new();
    if (!P || !T || !Q || !t) {
        p521_point_free(P);
        p521_point_free(T);
        p521_point_free(Q);
        p521_scalar_free(t);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_point_from_compressed(ctx, P, pubkey);
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_from_bytes(ctx, t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    st = p521_point_mul_gen(ctx, T, t);
    if (st != P521_OK) goto cleanup;

    st = p521_point_add(ctx, Q, P, T);
    if (st != P521_OK) goto cleanup;

    if (p521_point_is_infinity(ctx, Q)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }
    st = p521_point_to_compressed(ctx, pubkey_out, Q);

cleanup:
    p521_point_free(P);
    p521_point_free(T);
    p521_point_free(Q);
    p521_scalar_free(t);
    return st;
}

p521_status_t p521_xonly_seckey_tweak_add(p521_ctx_t *ctx,
                                          uint8_t seckey_out[P521_SCALAR_SIZE],
                                          const uint8_t seckey[P521_SCALAR_SIZE],
                                          const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!ctx || !seckey_out || !seckey || !tweak) return P521_ERR_INVALID_ARG;

    p521_scalar_t *d = p521_scalar_new();
    p521_scalar_t *t = p521_scalar_new();
    p521_scalar_t *r = p521_scalar_new();
    p521_point_t  *P = p521_point_new(ctx);
    if (!d || !t || !r || !P) {
        p521_scalar_free(d);
        p521_scalar_free(t);
        p521_scalar_free(r);
        p521_point_free(P);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_scalar_from_bytes(ctx, d, seckey);
    if (st != P521_OK || p521_scalar_is_zero(d)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_from_bytes(ctx, t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    /* Negate d if y(d*G) is odd so it corresponds to the lifted even-y x-only key */
    st = p521_point_mul_gen(ctx, P, d);
    if (st != P521_OK) goto cleanup;
    int odd = p521_point_has_odd_y(ctx, P);
    if (odd < 0) { st = P521_ERR_BACKEND; goto cleanup; }
    if (odd) {
        st = p521_scalar_neg(ctx, d, d);
        if (st != P521_OK) goto cleanup;
    }

    st = p521_scalar_add(ctx, r, d, t);
    if (st != P521_OK) goto cleanup;
    if (p521_scalar_is_zero(r)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_to_bytes(ctx, seckey_out, r);

cleanup:
    p521_scalar_free(d);
    p521_scalar_free(t);
    p521_scalar_free(r);
    p521_point_free(P);
    return st;
}

p521_status_t p521_xonly_pubkey_tweak_add(p521_ctx_t *ctx,
                                          uint8_t xonly_out[P521_XONLY_PUBKEY_SIZE],
                                          int *y_parity,
                                          const uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                          const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!ctx || !xonly_out || !xonly_pk || !tweak) return P521_ERR_INVALID_ARG;

    p521_point_t  *P = p521_point_new(ctx);
    p521_point_t  *T = p521_point_new(ctx);
    p521_point_t  *Q = p521_point_new(ctx);
    p521_scalar_t *t = p521_scalar_new();
    if (!P || !T || !Q || !t) {
        p521_point_free(P);
        p521_point_free(T);
        p521_point_free(Q);
        p521_scalar_free(t);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_point_from_xonly(ctx, P, xonly_pk);
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_from_bytes(ctx, t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    st = p521_point_mul_gen(ctx, T, t);
    if (st != P521_OK) goto cleanup;

    st = p521_point_add(ctx, Q, P, T);
    if (st != P521_OK) goto cleanup;

    if (p521_point_is_infinity(ctx, Q)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }
    st = p521_point_to_xonly(ctx, xonly_out, y_parity, Q);

cleanup:
    p521_point_free(P);
    p521_point_free(T);
    p521_point_free(Q);
    p521_scalar_free(t);
    return st;
}
