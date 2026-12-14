#include "backend.h"

#include <string.h>

/* ============================================================================
 * Key & Point Utilities
 * ============================================================================ */

p521_status_t p521_seckey_generate(p521_ctx_t *ctx, uint8_t seckey[P521_SCALAR_SIZE]) {
    if (!ctx || !seckey) return P521_ERR_INVALID_ARG;
    p521_scalar_t *sk = p521_scalar_new();
    if (!sk) return P521_ERR_ALLOC;

    p521_status_t st = p521_scalar_random(ctx, sk);
    if (st == P521_OK) {
        st = p521_scalar_to_bytes(ctx, seckey, sk);
    }
    p521_scalar_free(sk);
    return st;
}

p521_status_t p521_seckey_verify(p521_ctx_t *ctx, const uint8_t seckey[P521_SCALAR_SIZE]) {
    if (!ctx || !seckey) return P521_ERR_INVALID_ARG;
    p521_scalar_t *sk = p521_scalar_new();
    if (!sk) return P521_ERR_ALLOC;

    p521_status_t st = p521_scalar_from_bytes(ctx, sk, seckey);
    if (st == P521_OK && p521_scalar_is_zero(sk)) {
        st = P521_ERR_INVALID_KEY;
    } else if (st != P521_OK) {
        st = P521_ERR_INVALID_KEY;
    }
    p521_scalar_free(sk);
    return st;
}

p521_status_t p521_pubkey_create(p521_ctx_t *ctx,
                                 uint8_t pubkey[P521_PUBKEY_SIZE],
                                 const uint8_t seckey[P521_SCALAR_SIZE]) {
    if (!ctx || !pubkey || !seckey) return P521_ERR_INVALID_ARG;
    p521_scalar_t *sk = p521_scalar_new();
    p521_point_t *P = p521_point_new(ctx);
    if (!sk || !P) {
        p521_scalar_free(sk);
        p521_point_free(P);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_scalar_from_bytes(ctx, sk, seckey);
    if (st != P521_OK || p521_scalar_is_zero(sk)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_point_mul_gen(ctx, P, sk);
    if (st != P521_OK) goto cleanup;
    st = p521_point_to_compressed(ctx, pubkey, P);

cleanup:
    p521_scalar_free(sk);
    p521_point_free(P);
    return st;
}

p521_status_t p521_xonly_pubkey_create(p521_ctx_t *ctx,
                                       uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                       int *y_parity,
                                       const uint8_t seckey[P521_SCALAR_SIZE]) {
    if (!ctx || !xonly_pk || !seckey) return P521_ERR_INVALID_ARG;
    uint8_t comp[P521_PUBKEY_SIZE];
    p521_status_t st = p521_pubkey_create(ctx, comp, seckey);
    if (st != P521_OK) return st;
    memcpy(xonly_pk, comp + 1, P521_XONLY_PUBKEY_SIZE);
    if (y_parity) {
        *y_parity = (comp[0] == 0x03U) ? 1 : 0;
    }
    return P521_OK;
}

p521_status_t p521_xonly_pubkey_from_pubkey(p521_ctx_t *ctx,
                                            uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                            int *y_parity,
                                            const uint8_t pubkey[P521_PUBKEY_SIZE]) {
    if (!ctx || !xonly_pk || !pubkey) return P521_ERR_INVALID_ARG;
    p521_status_t st = p521_pubkey_verify(ctx, pubkey);
    if (st != P521_OK) return st;
    memcpy(xonly_pk, pubkey + 1, P521_XONLY_PUBKEY_SIZE);
    if (y_parity) {
        *y_parity = (pubkey[0] == 0x03U) ? 1 : 0;
    }
    return P521_OK;
}

p521_status_t p521_pubkey_verify(p521_ctx_t *ctx, const uint8_t pubkey[P521_PUBKEY_SIZE]) {
    if (!ctx || !pubkey) return P521_ERR_INVALID_ARG;
    p521_point_t *P = p521_point_new(ctx);
    if (!P) return P521_ERR_ALLOC;
    p521_status_t st = p521_point_from_compressed(ctx, P, pubkey);
    p521_point_free(P);
    return st;
}

p521_status_t p521_xonly_pubkey_verify(p521_ctx_t *ctx,
                                       const uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE]) {
    if (!ctx || !xonly_pk) return P521_ERR_INVALID_ARG;
    p521_point_t *P = p521_point_new(ctx);
    if (!P) return P521_ERR_ALLOC;
    p521_status_t st = p521_point_from_xonly(ctx, P, xonly_pk);
    p521_point_free(P);
    return st;
}

/* ============================================================================
 * BIP340-Style Schnorr Signatures
 * ============================================================================ */

p521_status_t p521_schnorr_sign(p521_ctx_t *ctx,
                                uint8_t sig[P521_SIG_SIZE],
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t seckey[P521_SCALAR_SIZE],
                                const uint8_t aux_rand[P521_AUX_RAND_SIZE]) {
    if (!ctx || !sig || (!msg && msg_len > 0) || !seckey) {
        return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_BACKEND;
    uint8_t aux_buf[P521_AUX_RAND_SIZE];
    uint8_t aux_hash[P521_SCALAR_SIZE];
    uint8_t d_bytes[P521_SCALAR_SIZE];
    uint8_t t[P521_SCALAR_SIZE];
    uint8_t pk_x[P521_XONLY_PUBKEY_SIZE];
    uint8_t r_x[P521_XONLY_PUBKEY_SIZE];

    p521_scalar_t *d = p521_scalar_new();
    p521_scalar_t *k = p521_scalar_new();
    p521_scalar_t *e = p521_scalar_new();
    p521_scalar_t *s = p521_scalar_new();
    p521_point_t  *P = p521_point_new(ctx);
    p521_point_t  *R = p521_point_new(ctx);
    p521_tagged_ctx_t *h = NULL;

    if (!d || !k || !e || !s || !P || !R) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    /* 1. Parse d' in [1, n-1], compute P = d'*G, negate d if y(P) is odd */
    st = p521_scalar_from_bytes(ctx, d, seckey);
    if (st != P521_OK || p521_scalar_is_zero(d)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_point_mul_gen(ctx, P, d);
    if (st != P521_OK) goto cleanup;

    int p_odd = 0;
    st = p521_point_to_xonly(ctx, pk_x, &p_odd, P);
    if (st != P521_OK) goto cleanup;
    if (p_odd) {
        st = p521_scalar_neg(ctx, d, d);
        if (st != P521_OK) goto cleanup;
    }

    /* 2. t = bytes(d) XOR tagged_shake256("P521/BIP340/aux", aux_rand, 66) */
    const uint8_t *aux_ptr = aux_rand;
    if (!aux_ptr) {
        st = p521_backend_rand_bytes(aux_buf, sizeof(aux_buf));
        if (st != P521_OK) goto cleanup;
        aux_ptr = aux_buf;
    }
    st = p521_tagged_hash("P521/BIP340/aux", aux_ptr, P521_AUX_RAND_SIZE,
                          aux_hash, sizeof(aux_hash));
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_to_bytes(ctx, d_bytes, d);
    if (st != P521_OK) goto cleanup;
    for (size_t i = 0; i < P521_SCALAR_SIZE; ++i) {
        t[i] = d_bytes[i] ^ aux_hash[i];
    }

    /* 3. k' = tagged_hash_to_scalar("P521/BIP340/nonce", t || pk_x || msg) */
    h = p521_tagged_new("P521/BIP340/nonce");
    if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
    if ((st = p521_tagged_update(h, t, sizeof(t))) != P521_OK ||
        (st = p521_tagged_update(h, pk_x, sizeof(pk_x))) != P521_OK ||
        (st = p521_tagged_update(h, msg, msg_len)) != P521_OK ||
        (st = p521_tagged_final_scalar(ctx, h, k)) != P521_OK) {
        goto cleanup;
    }
    p521_tagged_free(h);
    h = NULL;

    if (p521_scalar_is_zero(k)) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    /* 4. R = k'*G; negate k if y(R) is odd */
    st = p521_point_mul_gen(ctx, R, k);
    if (st != P521_OK) goto cleanup;
    int r_odd = 0;
    st = p521_point_to_xonly(ctx, r_x, &r_odd, R);
    if (st != P521_OK) goto cleanup;
    if (r_odd) {
        st = p521_scalar_neg(ctx, k, k);
        if (st != P521_OK) goto cleanup;
    }

    /* 5. e = tagged_hash_to_scalar("P521/BIP340/challenge", r_x || pk_x || msg) */
    h = p521_tagged_new("P521/BIP340/challenge");
    if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
    if ((st = p521_tagged_update(h, r_x, sizeof(r_x))) != P521_OK ||
        (st = p521_tagged_update(h, pk_x, sizeof(pk_x))) != P521_OK ||
        (st = p521_tagged_update(h, msg, msg_len)) != P521_OK ||
        (st = p521_tagged_final_scalar(ctx, h, e)) != P521_OK) {
        goto cleanup;
    }
    p521_tagged_free(h);
    h = NULL;

    /* 6. s = (k + e * d) mod n */
    st = p521_scalar_mul(ctx, s, e, d);
    if (st != P521_OK) goto cleanup;
    st = p521_scalar_add(ctx, s, k, s);
    if (st != P521_OK) goto cleanup;

    /* 7. sig = r_x || bytes(s) */
    memcpy(sig, r_x, P521_XONLY_PUBKEY_SIZE);
    st = p521_scalar_to_bytes(ctx, sig + P521_XONLY_PUBKEY_SIZE, s);

cleanup:
    p521_tagged_free(h);
    p521_scalar_free(d);
    p521_scalar_free(k);
    p521_scalar_free(e);
    p521_scalar_free(s);
    p521_point_free(P);
    p521_point_free(R);
    p521_backend_memzero(aux_buf, sizeof(aux_buf));
    p521_backend_memzero(aux_hash, sizeof(aux_hash));
    p521_backend_memzero(d_bytes, sizeof(d_bytes));
    p521_backend_memzero(t, sizeof(t));
    return st;
}

p521_status_t p521_schnorr_verify(p521_ctx_t *ctx,
                                  const uint8_t sig[P521_SIG_SIZE],
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE]) {
    if (!ctx || !sig || (!msg && msg_len > 0) || !xonly_pk) {
        return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_VERIFY_FAILED;
    const uint8_t *r_bytes = sig;
    const uint8_t *s_bytes = sig + P521_XONLY_PUBKEY_SIZE;

    if (!p521_fe_is_canonical(ctx, r_bytes)) {
        return P521_ERR_VERIFY_FAILED;
    }

    p521_point_t  *P = p521_point_new(ctx);
    p521_point_t  *R = p521_point_new(ctx);
    p521_scalar_t *s = p521_scalar_new();
    p521_scalar_t *e = p521_scalar_new();
    p521_scalar_t *neg_e = p521_scalar_new();
    p521_tagged_ctx_t *h = NULL;

    if (!P || !R || !s || !e || !neg_e) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if (p521_point_from_xonly(ctx, P, xonly_pk) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }
    if (p521_scalar_from_bytes(ctx, s, s_bytes) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    h = p521_tagged_new("P521/BIP340/challenge");
    if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
    if (p521_tagged_update(h, r_bytes, P521_XONLY_PUBKEY_SIZE) != P521_OK ||
        p521_tagged_update(h, xonly_pk, P521_XONLY_PUBKEY_SIZE) != P521_OK ||
        p521_tagged_update(h, msg, msg_len) != P521_OK ||
        p521_tagged_final_scalar(ctx, h, e) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }
    p521_tagged_free(h);
    h = NULL;

    /* R = s*G + (-e)*P */
    if (p521_scalar_neg(ctx, neg_e, e) != P521_OK ||
        p521_point_mul_add(ctx, R, s, neg_e, P) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    if (p521_point_is_infinity(ctx, R)) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    uint8_t calc_rx[P521_XONLY_PUBKEY_SIZE];
    int r_odd = 0;
    if (p521_point_to_xonly(ctx, calc_rx, &r_odd, R) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    if (!r_odd && p521_backend_ct_memcmp(calc_rx, r_bytes, P521_XONLY_PUBKEY_SIZE) == 0) {
        st = P521_OK;
    } else {
        st = P521_ERR_VERIFY_FAILED;
    }

cleanup:
    p521_tagged_free(h);
    p521_point_free(P);
    p521_point_free(R);
    p521_scalar_free(s);
    p521_scalar_free(e);
    p521_scalar_free(neg_e);
    return st;
}

p521_status_t p521_schnorr_batch_verify(p521_ctx_t *ctx,
                                        size_t count,
                                        const uint8_t *const *sigs,
                                        const uint8_t *const *msgs,
                                        const size_t *msg_lens,
                                        const uint8_t *const *xonly_pks) {
    if (!ctx) return P521_ERR_INVALID_ARG;
    if (count == 0) return P521_OK;
    if (!sigs || !msgs || !msg_lens || !xonly_pks) return P521_ERR_INVALID_ARG;
    if (count == 1) {
        return p521_schnorr_verify(ctx, sigs[0], msgs[0], msg_lens[0], xonly_pks[0]);
    }

    /* Check: (sum a_i * s_i) * G == sum (a_i * R_i + (a_i * e_i) * P_i) */
    p521_status_t st = P521_ERR_VERIFY_FAILED;
    p521_scalar_t *lhs_s = p521_scalar_new();
    p521_scalar_t *a_i = p521_scalar_new();
    p521_scalar_t *s_i = p521_scalar_new();
    p521_scalar_t *e_i = p521_scalar_new();
    p521_scalar_t *tmp_s = p521_scalar_new();
    p521_point_t  *rhs = p521_point_new(ctx);
    p521_point_t  *lhs = p521_point_new(ctx);
    p521_point_t  *R_i = p521_point_new(ctx);
    p521_point_t  *P_i = p521_point_new(ctx);
    p521_point_t  *term = p521_point_new(ctx);

    if (!lhs_s || !a_i || !s_i || !e_i || !tmp_s ||
        !rhs || !lhs || !R_i || !P_i || !term) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if (p521_scalar_from_u64(lhs_s, 0) != P521_OK ||
        p521_point_set_infinity(ctx, rhs) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    for (size_t i = 0; i < count; ++i) {
        if (!sigs[i] || (!msgs[i] && msg_lens[i] > 0) || !xonly_pks[i]) {
            st = P521_ERR_INVALID_ARG;
            goto cleanup;
        }
        const uint8_t *r_bytes = sigs[i];
        const uint8_t *s_bytes = sigs[i] + P521_XONLY_PUBKEY_SIZE;

        if (p521_point_from_xonly(ctx, P_i, xonly_pks[i]) != P521_OK ||
            p521_point_from_xonly(ctx, R_i, r_bytes) != P521_OK ||
            p521_scalar_from_bytes(ctx, s_i, s_bytes) != P521_OK) {
            st = P521_ERR_VERIFY_FAILED;
            goto cleanup;
        }

        p521_tagged_ctx_t *h = p521_tagged_new("P521/BIP340/challenge");
        if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
        p521_status_t hst = p521_tagged_update(h, r_bytes, P521_XONLY_PUBKEY_SIZE);
        if (hst == P521_OK) hst = p521_tagged_update(h, xonly_pks[i], P521_XONLY_PUBKEY_SIZE);
        if (hst == P521_OK) hst = p521_tagged_update(h, msgs[i], msg_lens[i]);
        if (hst == P521_OK) hst = p521_tagged_final_scalar(ctx, h, e_i);
        p521_tagged_free(h);
        if (hst != P521_OK) { st = hst; goto cleanup; }

        if (i == 0) {
            st = p521_scalar_from_u64(a_i, 1);
        } else {
            /* 256-bit random weight in [1, 2^256 - 1] */
            uint8_t wbuf[32];
            st = p521_backend_rand_bytes(wbuf, sizeof(wbuf));
            if (st == P521_OK) {
                st = p521_scalar_from_wide_bytes(ctx, a_i, wbuf, sizeof(wbuf));
                if (st == P521_OK && p521_scalar_is_zero(a_i)) {
                    st = p521_scalar_from_u64(a_i, 1);
                }
            }
        }
        if (st != P521_OK) goto cleanup;

        /* lhs_s += a_i * s_i */
        if (p521_scalar_mul(ctx, tmp_s, a_i, s_i) != P521_OK ||
            p521_scalar_add(ctx, lhs_s, lhs_s, tmp_s) != P521_OK) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }

        /* rhs += a_i * R_i */
        if (p521_point_mul(ctx, term, a_i, R_i) != P521_OK ||
            p521_point_add(ctx, rhs, rhs, term) != P521_OK) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }

        /* rhs += (a_i * e_i) * P_i */
        if (p521_scalar_mul(ctx, tmp_s, a_i, e_i) != P521_OK ||
            p521_point_mul(ctx, term, tmp_s, P_i) != P521_OK ||
            p521_point_add(ctx, rhs, rhs, term) != P521_OK) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }
    }

    if (p521_point_mul_gen(ctx, lhs, lhs_s) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    st = p521_point_equal(ctx, lhs, rhs) ? P521_OK : P521_ERR_VERIFY_FAILED;

cleanup:
    p521_scalar_free(lhs_s);
    p521_scalar_free(a_i);
    p521_scalar_free(s_i);
    p521_scalar_free(e_i);
    p521_scalar_free(tmp_s);
    p521_point_free(rhs);
    p521_point_free(lhs);
    p521_point_free(R_i);
    p521_point_free(P_i);
    p521_point_free(term);
    return st;
}
