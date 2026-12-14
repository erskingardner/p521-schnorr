#include "backend.h"

#include <string.h>

p521_status_t p521_seckey_tweak_add(p521_ctx_t *ctx,
                                    uint8_t seckey_out[P521_SCALAR_SIZE],
                                    const uint8_t seckey[P521_SCALAR_SIZE],
                                    const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!ctx || !seckey_out || !seckey || !tweak) return P521_ERR_INVALID_ARG;

    p521_scalar_t d, t, r;
    p521_status_t st = p521_scalar_from_bytes(ctx, &d, seckey);
    if (st != P521_OK || p521_scalar_is_zero(&d)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_from_bytes(ctx, &t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }
    st = p521_scalar_add(ctx, &r, &d, &t);
    if (st != P521_OK) goto cleanup;
    if (p521_scalar_is_zero(&r)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_to_bytes(ctx, seckey_out, &r);

cleanup:
    p521_scalar_clear(&d);
    p521_scalar_clear(&t);
    p521_scalar_clear(&r);
    return st;
}

p521_status_t p521_pubkey_tweak_add(p521_ctx_t *ctx,
                                    uint8_t pubkey_out[P521_PUBKEY_SIZE],
                                    const uint8_t pubkey[P521_PUBKEY_SIZE],
                                    const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!ctx || !pubkey_out || !pubkey || !tweak) return P521_ERR_INVALID_ARG;

    p521_point_t *P = p521_point_new(ctx);
    p521_point_t *T = p521_point_new(ctx);
    p521_point_t *Q = p521_point_new(ctx);
    p521_scalar_t t;
    memset(&t, 0, sizeof(t));
    if (!P || !T || !Q) {
        p521_point_free(P);
        p521_point_free(T);
        p521_point_free(Q);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_point_from_compressed(ctx, P, pubkey);
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_from_bytes(ctx, &t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    st = p521_point_mul_gen(ctx, T, &t);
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
    p521_scalar_clear(&t);
    return st;
}

p521_status_t p521_xonly_seckey_tweak_add(p521_ctx_t *ctx,
                                          uint8_t seckey_out[P521_SCALAR_SIZE],
                                          const uint8_t seckey[P521_SCALAR_SIZE],
                                          const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!ctx || !seckey_out || !seckey || !tweak) return P521_ERR_INVALID_ARG;

    p521_scalar_t d, t, r;
    memset(&d, 0, sizeof(d));
    memset(&t, 0, sizeof(t));
    memset(&r, 0, sizeof(r));
    p521_point_t *P = p521_point_new(ctx);
    if (!P) {
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_scalar_from_bytes(ctx, &d, seckey);
    if (st != P521_OK || p521_scalar_is_zero(&d)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_from_bytes(ctx, &t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    /* Negate d if y(d*G) is odd so it corresponds to the lifted even-y x-only key */
    st = p521_point_mul_gen(ctx, P, &d);
    if (st != P521_OK) goto cleanup;
    int odd = p521_point_has_odd_y(ctx, P);
    if (odd < 0) { st = P521_ERR_BACKEND; goto cleanup; }
    if (odd) {
        st = p521_scalar_neg(ctx, &d, &d);
        if (st != P521_OK) goto cleanup;
    }

    st = p521_scalar_add(ctx, &r, &d, &t);
    if (st != P521_OK) goto cleanup;
    if (p521_scalar_is_zero(&r)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_to_bytes(ctx, seckey_out, &r);

cleanup:
    p521_scalar_clear(&d);
    p521_scalar_clear(&t);
    p521_scalar_clear(&r);
    p521_point_free(P);
    return st;
}

p521_status_t p521_xonly_pubkey_tweak_add(p521_ctx_t *ctx,
                                          uint8_t xonly_out[P521_XONLY_PUBKEY_SIZE],
                                          int *y_parity,
                                          const uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                          const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!ctx || !xonly_out || !xonly_pk || !tweak) return P521_ERR_INVALID_ARG;

    p521_point_t *P = p521_point_new(ctx);
    p521_point_t *T = p521_point_new(ctx);
    p521_point_t *Q = p521_point_new(ctx);
    p521_scalar_t t;
    memset(&t, 0, sizeof(t));
    if (!P || !T || !Q) {
        p521_point_free(P);
        p521_point_free(T);
        p521_point_free(Q);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_point_from_xonly(ctx, P, xonly_pk);
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_from_bytes(ctx, &t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    st = p521_point_mul_gen(ctx, T, &t);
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
    p521_scalar_clear(&t);
    return st;
}

p521_status_t p521_keypair_xonly_tweak_add(p521_ctx_t *ctx,
                                           p521_keypair_t *keypair,
                                           const uint8_t tweak[P521_SCALAR_SIZE]) {
    if (!keypair) return P521_ERR_INVALID_ARG;
    if (!ctx || !tweak) {
        p521_backend_memzero(keypair, sizeof(*keypair));
        return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_ALLOC;
    p521_scalar_t d, t, r;
    memset(&d, 0, sizeof(d));
    memset(&t, 0, sizeof(t));
    memset(&r, 0, sizeof(r));
    p521_point_t *P = p521_point_new(ctx);
    p521_point_t *T = p521_point_new(ctx);
    p521_point_t *Q = p521_point_new(ctx);
    if (!P || !T || !Q) {
        goto cleanup;
    }

    st = p521_scalar_from_bytes(ctx, &d, keypair->seckey);
    if (st != P521_OK || p521_scalar_is_zero(&d)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    if (p521_point_from_compressed(ctx, P, keypair->pubkey) != P521_OK ||
        p521_point_mul_gen(ctx, T, &d) != P521_OK ||
        !p521_point_equal(ctx, T, P)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_from_bytes(ctx, &t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    if (keypair->pubkey[0] == 0x03U) {
        if ((st = p521_scalar_neg(ctx, &d, &d)) != P521_OK ||
            (st = p521_point_neg(ctx, P, P)) != P521_OK) {
            goto cleanup;
        }
    }

    if ((st = p521_scalar_add(ctx, &r, &d, &t)) != P521_OK) goto cleanup;
    if (p521_scalar_is_zero(&r)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    if ((st = p521_point_mul_gen(ctx, T, &t)) != P521_OK ||
        (st = p521_point_add(ctx, Q, P, T)) != P521_OK) {
        goto cleanup;
    }
    if (p521_point_is_infinity(ctx, Q)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }

    st = p521_point_to_compressed(ctx, keypair->pubkey, Q);
    if (st == P521_OK) {
        st = p521_scalar_to_bytes(ctx, keypair->seckey, &r);
    }

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(keypair, sizeof(*keypair));
    }
    p521_scalar_clear(&d);
    p521_scalar_clear(&t);
    p521_scalar_clear(&r);
    p521_point_free(P);
    p521_point_free(T);
    p521_point_free(Q);
    return st;
}
