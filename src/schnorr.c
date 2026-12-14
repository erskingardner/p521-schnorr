#include "backend.h"

#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * Key & Point Utilities
 * ============================================================================ */

p521_status_t p521_seckey_generate(p521_ctx_t *ctx, uint8_t seckey[P521_SCALAR_SIZE]) {
    if (!ctx || !seckey) return P521_ERR_INVALID_ARG;
    p521_scalar_t sk;

    p521_status_t st = p521_scalar_random(ctx, &sk);
    if (st == P521_OK) {
        st = p521_scalar_to_bytes(ctx, seckey, &sk);
    }
    p521_scalar_clear(&sk);
    return st;
}

p521_status_t p521_seckey_verify(p521_ctx_t *ctx, const uint8_t seckey[P521_SCALAR_SIZE]) {
    if (!ctx || !seckey) return P521_ERR_INVALID_ARG;
    p521_scalar_t sk;

    p521_status_t st = p521_scalar_from_bytes(ctx, &sk, seckey);
    if (st == P521_OK && p521_scalar_is_zero(&sk)) {
        st = P521_ERR_INVALID_KEY;
    } else if (st != P521_OK) {
        st = P521_ERR_INVALID_KEY;
    }
    p521_scalar_clear(&sk);
    return st;
}

p521_status_t p521_pubkey_create(p521_ctx_t *ctx,
                                 uint8_t pubkey[P521_PUBKEY_SIZE],
                                 const uint8_t seckey[P521_SCALAR_SIZE]) {
    if (!ctx || !pubkey || !seckey) return P521_ERR_INVALID_ARG;
    p521_scalar_t sk;
    memset(&sk, 0, sizeof(sk));
    p521_point_t *P = p521_point_new(ctx);
    if (!P) {
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_scalar_from_bytes(ctx, &sk, seckey);
    if (st != P521_OK || p521_scalar_is_zero(&sk)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_point_mul_gen(ctx, P, &sk);
    if (st != P521_OK) goto cleanup;
    st = p521_point_to_compressed(ctx, pubkey, P);

cleanup:
    p521_scalar_clear(&sk);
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

p521_status_t p521_keypair_create(p521_ctx_t *ctx,
                                  p521_keypair_t *keypair,
                                  const uint8_t seckey[P521_SCALAR_SIZE]) {
    if (!ctx || !keypair || !seckey) return P521_ERR_INVALID_ARG;
    uint8_t pk[P521_PUBKEY_SIZE];
    p521_status_t st = p521_pubkey_create(ctx, pk, seckey);
    if (st != P521_OK) {
        p521_backend_memzero(keypair, sizeof(*keypair));
        return st;
    }
    memcpy(keypair->seckey, seckey, P521_SCALAR_SIZE);
    memcpy(keypair->pubkey, pk, P521_PUBKEY_SIZE);
    return P521_OK;
}

p521_status_t p521_keypair_pub(p521_ctx_t *ctx,
                               uint8_t pubkey[P521_PUBKEY_SIZE],
                               const p521_keypair_t *keypair) {
    if (!ctx || !pubkey || !keypair) return P521_ERR_INVALID_ARG;
    if (p521_seckey_verify(ctx, keypair->seckey) != P521_OK) return P521_ERR_INVALID_KEY;
    p521_status_t st = p521_pubkey_verify(ctx, keypair->pubkey);
    if (st != P521_OK) return st;
    memcpy(pubkey, keypair->pubkey, P521_PUBKEY_SIZE);
    return P521_OK;
}

p521_status_t p521_keypair_xonly_pub(p521_ctx_t *ctx,
                                     uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                     int *y_parity,
                                     const p521_keypair_t *keypair) {
    if (!ctx || !xonly_pk || !keypair) return P521_ERR_INVALID_ARG;
    if (p521_seckey_verify(ctx, keypair->seckey) != P521_OK) return P521_ERR_INVALID_KEY;
    return p521_xonly_pubkey_from_pubkey(ctx, xonly_pk, y_parity, keypair->pubkey);
}

p521_status_t p521_keypair_sec(p521_ctx_t *ctx,
                               uint8_t seckey[P521_SCALAR_SIZE],
                               const p521_keypair_t *keypair) {
    if (!ctx || !seckey || !keypair) return P521_ERR_INVALID_ARG;
    p521_status_t st = p521_seckey_verify(ctx, keypair->seckey);
    if (st != P521_OK) return st;
    memcpy(seckey, keypair->seckey, P521_SCALAR_SIZE);
    return P521_OK;
}

/* ============================================================================
 * BIP340-Style Schnorr Signatures
 * ============================================================================ */

static p521_status_t schnorr_sign_core(p521_ctx_t *ctx,
                                       uint8_t sig[P521_SIG_SIZE],
                                       const uint8_t *msg, size_t msg_len,
                                       const uint8_t seckey[P521_SCALAR_SIZE],
                                       const uint8_t *cached_pk,
                                       const uint8_t aux_rand[P521_AUX_RAND_SIZE],
                                       int verify) {
    if (!ctx || !sig || (!msg && msg_len > 0) || !seckey) {
        return P521_ERR_INVALID_ARG;
    }

    uint8_t derived_pk[P521_PUBKEY_SIZE];
    p521_status_t st;
    if (cached_pk) {
        st = p521_pubkey_verify(ctx, cached_pk);
        if (st == P521_ERR_INVALID_POINT) return P521_ERR_INVALID_KEY;
    } else {
        st = p521_pubkey_create(ctx, derived_pk, seckey);
    }
    if (st != P521_OK) return st;

    uint8_t aux_buf[P521_AUX_RAND_SIZE];
    uint8_t aux_hash[P521_SCALAR_SIZE];
    uint8_t d_bytes[P521_SCALAR_SIZE];
    uint8_t t[P521_SCALAR_SIZE];
    const uint8_t *pk = cached_pk ? cached_pk : derived_pk;
    const uint8_t *pk_x = pk + 1;
    uint8_t candidate[P521_SIG_SIZE];

    p521_scalar_t d, k, e, s;
    memset(&d, 0, sizeof(d));
    memset(&k, 0, sizeof(k));
    memset(&e, 0, sizeof(e));
    memset(&s, 0, sizeof(s));
    p521_point_t *R = p521_point_new(ctx);
    p521_tagged_ctx_t *h = NULL;

    if (!R) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = p521_scalar_from_bytes(ctx, &d, seckey);
    if (st != P521_OK || p521_scalar_is_zero(&d)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    if (pk[0] == 0x03U) {
        st = p521_scalar_neg(ctx, &d, &d);
        if (st != P521_OK) goto cleanup;
    }

    const uint8_t *aux_ptr = aux_rand;
    if (!aux_ptr) {
        st = p521_backend_rand_bytes(aux_buf, sizeof(aux_buf));
        if (st != P521_OK) goto cleanup;
        aux_ptr = aux_buf;
    }
    st = p521_tagged_hash("P521/BIP340/aux", aux_ptr, P521_AUX_RAND_SIZE,
                          aux_hash, sizeof(aux_hash));
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_to_bytes(ctx, d_bytes, &d);
    if (st != P521_OK) goto cleanup;
    for (size_t i = 0; i < P521_SCALAR_SIZE; ++i) {
        t[i] = d_bytes[i] ^ aux_hash[i];
    }

    h = p521_tagged_new("P521/BIP340/nonce");
    if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
    if ((st = p521_tagged_update(h, t, sizeof(t))) != P521_OK ||
        (st = p521_tagged_update(h, pk_x, P521_XONLY_PUBKEY_SIZE)) != P521_OK ||
        (st = p521_tagged_update(h, msg, msg_len)) != P521_OK ||
        (st = p521_tagged_final_scalar(ctx, h, &k)) != P521_OK) {
        goto cleanup;
    }
    p521_tagged_free(h);
    h = NULL;

    if (p521_scalar_is_zero(&k)) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    st = p521_point_mul_gen(ctx, R, &k);
    if (st != P521_OK) goto cleanup;
    int r_odd = 0;
    st = p521_point_to_xonly(ctx, candidate, &r_odd, R);
    if (st != P521_OK) goto cleanup;
    if (r_odd) {
        st = p521_scalar_neg(ctx, &k, &k);
        if (st != P521_OK) goto cleanup;
    }

    h = p521_tagged_new("P521/BIP340/challenge");
    if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
    if ((st = p521_tagged_update(h, candidate, P521_XONLY_PUBKEY_SIZE)) != P521_OK ||
        (st = p521_tagged_update(h, pk_x, P521_XONLY_PUBKEY_SIZE)) != P521_OK ||
        (st = p521_tagged_update(h, msg, msg_len)) != P521_OK ||
        (st = p521_tagged_final_scalar(ctx, h, &e)) != P521_OK) {
        goto cleanup;
    }
    p521_tagged_free(h);
    h = NULL;

    st = p521_scalar_mul(ctx, &s, &e, &d);
    if (st != P521_OK) goto cleanup;
    st = p521_scalar_add(ctx, &s, &k, &s);
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_to_bytes(ctx, candidate + P521_XONLY_PUBKEY_SIZE, &s);
    if (st != P521_OK) goto cleanup;

    if (verify) {
        st = p521_schnorr_verify(ctx, candidate, msg, msg_len, pk_x);
        if (st == P521_ERR_VERIFY_FAILED && cached_pk) {
            /* Distinguish an inconsistent keypair from a failed signature check. */
            st = p521_pubkey_create(ctx, derived_pk, seckey);
            if (st != P521_OK) goto cleanup;
            st = p521_backend_ct_memcmp(derived_pk, cached_pk, P521_PUBKEY_SIZE) == 0
                     ? P521_ERR_VERIFY_FAILED : P521_ERR_INVALID_KEY;
        }
        if (st != P521_OK) goto cleanup;
    }
    /* Finish reading msg before writing sig, including when the buffers overlap. */
    memcpy(sig, candidate, sizeof(candidate));

cleanup:
    p521_backend_memzero(candidate, sizeof(candidate));
    if (st != P521_OK) {
        p521_backend_memzero(sig, P521_SIG_SIZE);
    }
    p521_tagged_free(h);
    p521_scalar_clear(&d);
    p521_scalar_clear(&k);
    p521_scalar_clear(&e);
    p521_scalar_clear(&s);
    p521_point_free(R);
    p521_backend_memzero(aux_buf, sizeof(aux_buf));
    p521_backend_memzero(aux_hash, sizeof(aux_hash));
    p521_backend_memzero(d_bytes, sizeof(d_bytes));
    p521_backend_memzero(t, sizeof(t));
    return st;
}

p521_status_t p521_schnorr_sign(p521_ctx_t *ctx,
                                uint8_t sig[P521_SIG_SIZE],
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t seckey[P521_SCALAR_SIZE],
                                const uint8_t aux_rand[P521_AUX_RAND_SIZE]) {
    return schnorr_sign_core(ctx, sig, msg, msg_len, seckey, NULL, aux_rand, 0);
}

p521_status_t p521_schnorr_sign_and_verify(p521_ctx_t *ctx,
                                           uint8_t sig[P521_SIG_SIZE],
                                           const uint8_t *msg, size_t msg_len,
                                           const uint8_t seckey[P521_SCALAR_SIZE],
                                           const uint8_t aux_rand[P521_AUX_RAND_SIZE]) {
    return schnorr_sign_core(ctx, sig, msg, msg_len, seckey, NULL, aux_rand, 1);
}

p521_status_t p521_schnorr_sign_keypair(p521_ctx_t *ctx,
                                        uint8_t sig[P521_SIG_SIZE],
                                        const uint8_t *msg, size_t msg_len,
                                        const p521_keypair_t *keypair,
                                        const uint8_t aux_rand[P521_AUX_RAND_SIZE]) {
    if (!keypair) return P521_ERR_INVALID_ARG;
    return schnorr_sign_core(ctx, sig, msg, msg_len, keypair->seckey, keypair->pubkey, aux_rand, 0);
}

p521_status_t p521_schnorr_sign_keypair_and_verify(p521_ctx_t *ctx,
                                                   uint8_t sig[P521_SIG_SIZE],
                                                   const uint8_t *msg, size_t msg_len,
                                                   const p521_keypair_t *keypair,
                                                   const uint8_t aux_rand[P521_AUX_RAND_SIZE]) {
    if (!keypair) return P521_ERR_INVALID_ARG;
    return schnorr_sign_core(ctx, sig, msg, msg_len, keypair->seckey, keypair->pubkey, aux_rand, 1);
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
    p521_scalar_t s, e, neg_e;
    memset(&s, 0, sizeof(s));
    memset(&e, 0, sizeof(e));
    memset(&neg_e, 0, sizeof(neg_e));
    p521_tagged_ctx_t *h = NULL;

    if (!P || !R) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if (p521_point_from_xonly(ctx, P, xonly_pk) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }
    if (p521_scalar_from_bytes(ctx, &s, s_bytes) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    h = p521_tagged_new("P521/BIP340/challenge");
    if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
    if (p521_tagged_update(h, r_bytes, P521_XONLY_PUBKEY_SIZE) != P521_OK ||
        p521_tagged_update(h, xonly_pk, P521_XONLY_PUBKEY_SIZE) != P521_OK ||
        p521_tagged_update(h, msg, msg_len) != P521_OK ||
        p521_tagged_final_scalar(ctx, h, &e) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }
    p521_tagged_free(h);
    h = NULL;

    /* R = s*G + (-e)*P */
    if (p521_scalar_neg(ctx, &neg_e, &e) != P521_OK ||
        p521_point_mul_add(ctx, R, &s, &neg_e, P) != P521_OK) {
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
    p521_scalar_clear(&s);
    p521_scalar_clear(&e);
    p521_scalar_clear(&neg_e);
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
    if (count > SIZE_MAX / (2U * sizeof(p521_scalar_t)) ||
        count > SIZE_MAX / 32U) {
        return P521_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < count; ++i) {
        if (!sigs[i] || (!msgs[i] && msg_lens[i] > 0) || !xonly_pks[i]) {
            return P521_ERR_INVALID_ARG;
        }
    }
    if (count == 1) {
        return p521_schnorr_verify(ctx, sigs[0], msgs[0], msg_lens[0], xonly_pks[0]);
    }

    /*
     * Check via a single Pippenger MSM:
     *   (-sum a_i * s_i) * G + sum_{i=0}^{count-1} (a_i * R_i + (a_i * e_i) * P_i) == O
     */
    p521_status_t st = P521_ERR_VERIFY_FAILED;
    size_t n_terms = 2U * count;
    p521_scalar_t *msm_scalars = calloc(n_terms, sizeof(*msm_scalars));
    p521_point_t **msm_points  = calloc(n_terms, sizeof(*msm_points));
    uint8_t *weight_stream     = calloc(count - 1U, 32U);
    p521_point_t *check        = p521_point_new(ctx);
    p521_shake_ctx_t *rng_xof  = NULL;

    p521_scalar_t lhs_s, neg_lhs_s, a_i, s_i, e_i, tmp_s;
    memset(&lhs_s, 0, sizeof(lhs_s));
    memset(&neg_lhs_s, 0, sizeof(neg_lhs_s));
    memset(&a_i, 0, sizeof(a_i));
    memset(&s_i, 0, sizeof(s_i));
    memset(&e_i, 0, sizeof(e_i));
    memset(&tmp_s, 0, sizeof(tmp_s));

    if (!msm_scalars || !msm_points || !weight_stream || !check) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }
    for (size_t k = 0; k < n_terms; ++k) {
        msm_points[k] = p521_point_new(ctx);
        if (!msm_points[k]) {
            st = P521_ERR_ALLOC;
            goto cleanup;
        }
    }

    /* Draw one 32-byte CSPRNG seed and expand all (count - 1) 256-bit weights via SHAKE256 */
    uint8_t seed[32];
    st = p521_backend_rand_bytes(seed, sizeof(seed));
    if (st != P521_OK) goto cleanup;
    rng_xof = p521_backend_shake256_new();
    if (!rng_xof) {
        p521_backend_memzero(seed, sizeof(seed));
        st = P521_ERR_ALLOC;
        goto cleanup;
    }
    st = p521_backend_shake256_update(rng_xof, seed, sizeof(seed));
    p521_backend_memzero(seed, sizeof(seed));
    if (st == P521_OK) {
        st = p521_backend_shake256_final(rng_xof, weight_stream, (count - 1U) * 32U);
    }
    p521_backend_shake256_free(rng_xof);
    rng_xof = NULL;
    if (st != P521_OK) goto cleanup;

    p521_scalar_from_u64(&lhs_s, 0);

    for (size_t i = 0; i < count; ++i) {
        const uint8_t *r_bytes = sigs[i];
        const uint8_t *s_bytes = sigs[i] + P521_XONLY_PUBKEY_SIZE;
        p521_point_t *R_i = msm_points[2U * i];
        p521_point_t *P_i = msm_points[2U * i + 1U];

        if (p521_point_from_xonly(ctx, P_i, xonly_pks[i]) != P521_OK ||
            p521_point_from_xonly(ctx, R_i, r_bytes) != P521_OK ||
            p521_scalar_from_bytes(ctx, &s_i, s_bytes) != P521_OK) {
            st = P521_ERR_VERIFY_FAILED;
            goto cleanup;
        }

        p521_tagged_ctx_t *h = p521_tagged_new("P521/BIP340/challenge");
        if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
        p521_status_t hst = p521_tagged_update(h, r_bytes, P521_XONLY_PUBKEY_SIZE);
        if (hst == P521_OK) hst = p521_tagged_update(h, xonly_pks[i], P521_XONLY_PUBKEY_SIZE);
        if (hst == P521_OK) hst = p521_tagged_update(h, msgs[i], msg_lens[i]);
        if (hst == P521_OK) hst = p521_tagged_final_scalar(ctx, h, &e_i);
        p521_tagged_free(h);
        if (hst != P521_OK) { st = hst; goto cleanup; }

        if (i == 0) {
            p521_scalar_from_u64(&a_i, 1);
        } else {
            const uint8_t *wptr = weight_stream + (i - 1U) * 32U;
            st = p521_scalar_from_wide_bytes(ctx, &a_i, wptr, 32U);
            if (st != P521_OK) goto cleanup;
            if (p521_scalar_is_zero(&a_i)) {
                p521_scalar_from_u64(&a_i, 1);
            }
        }

        /* lhs_s += a_i * s_i */
        p521_scalar_mul(ctx, &tmp_s, &a_i, &s_i);
        p521_scalar_add(ctx, &lhs_s, &lhs_s, &tmp_s);

        /* MSM term 2*i: a_i * R_i (256-bit short weight!) */
        msm_scalars[2U * i] = a_i;
        /* MSM term 2*i + 1: (a_i * e_i) * P_i */
        p521_scalar_mul(ctx, &msm_scalars[2U * i + 1U], &a_i, &e_i);
    }

    p521_scalar_neg(ctx, &neg_lhs_s, &lhs_s);
    st = p521_point_msm(ctx, check, &neg_lhs_s, n_terms, msm_scalars, msm_points);
    if (st != P521_OK) goto cleanup;

    st = p521_point_is_infinity(ctx, check) ? P521_OK : P521_ERR_VERIFY_FAILED;

cleanup:
    p521_backend_shake256_free(rng_xof);
    if (weight_stream) {
        p521_backend_memzero(weight_stream, (count - 1U) * 32U);
        free(weight_stream);
    }
    if (msm_scalars) {
        p521_backend_memzero(msm_scalars, n_terms * sizeof(*msm_scalars));
        free(msm_scalars);
    }
    if (msm_points) {
        for (size_t k = 0; k < n_terms; ++k) {
            p521_point_free(msm_points[k]);
        }
        free(msm_points);
    }
    p521_point_free(check);
    p521_scalar_clear(&lhs_s);
    p521_scalar_clear(&neg_lhs_s);
    p521_scalar_clear(&a_i);
    p521_scalar_clear(&s_i);
    p521_scalar_clear(&e_i);
    p521_scalar_clear(&tmp_s);
    return st;
}
