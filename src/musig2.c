#include "backend.h"

#include <stdlib.h>
#include <string.h>

#define P521_MUSIG_SECNONCE_MAGIC 0x4D555332U /* "MUS2" */

static int is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; ++i) {
        acc |= buf[i];
    }
    return acc == 0;
}

static p521_status_t musig_keyagg_coef(p521_ctx_t *ctx,
                                       p521_scalar_t *a_out,
                                       const uint8_t keyagg_list_hash[P521_HASH_SIZE],
                                       const uint8_t pk2[P521_PUBKEY_SIZE],
                                       int has_pk2,
                                       const uint8_t pk[P521_PUBKEY_SIZE]) {
    if (has_pk2 && memcmp(pk, pk2, P521_PUBKEY_SIZE) == 0) {
        return p521_scalar_from_u64(a_out, 1);
    }
    p521_tagged_ctx_t *h = p521_tagged_new("P521/KeyAgg coefficient");
    if (!h) return P521_ERR_ALLOC;
    p521_status_t st = p521_tagged_update(h, keyagg_list_hash, P521_HASH_SIZE);
    if (st == P521_OK) st = p521_tagged_update(h, pk, P521_PUBKEY_SIZE);
    if (st == P521_OK) st = p521_tagged_final_scalar(ctx, h, a_out);
    p521_tagged_free(h);
    return st;
}

p521_status_t p521_musig_keyagg(p521_ctx_t *ctx,
                                p521_musig_keyagg_t *keyagg,
                                uint8_t xonly_agg_pk[P521_XONLY_PUBKEY_SIZE],
                                const uint8_t *const *pubkeys,
                                size_t n_pubkeys) {
    if (!ctx || !keyagg || !pubkeys || n_pubkeys == 0 ||
        n_pubkeys > SIZE_MAX / sizeof(p521_scalar_t)) {
        return P521_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < n_pubkeys; ++i) {
        if (!pubkeys[i]) return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_BACKEND;
    p521_tagged_ctx_t *hl = NULL;
    p521_point_t *Q = p521_point_new(ctx);
    p521_point_t **pts = calloc(n_pubkeys, sizeof(*pts));
    p521_scalar_t *coefs = calloc(n_pubkeys, sizeof(*coefs));
    p521_scalar_t one, zero;
    memset(&one, 0, sizeof(one));
    memset(&zero, 0, sizeof(zero));

    if (!Q || !pts || !coefs) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }
    for (size_t i = 0; i < n_pubkeys; ++i) {
        pts[i] = p521_point_new(ctx);
        if (!pts[i]) {
            st = P521_ERR_ALLOC;
            goto cleanup;
        }
    }

    memset(keyagg, 0, sizeof(*keyagg));

    /* Decompress every pubkey once, compute L = H("P521/KeyAgg list", pks), and find pk2 */
    hl = p521_tagged_new("P521/KeyAgg list");
    if (!hl) { st = P521_ERR_ALLOC; goto cleanup; }

    for (size_t i = 0; i < n_pubkeys; ++i) {
        if (p521_point_from_compressed(ctx, pts[i], pubkeys[i]) != P521_OK) {
            st = P521_ERR_INVALID_POINT;
            goto cleanup;
        }
        if (i > 0 && !keyagg->has_pk2 &&
            memcmp(pubkeys[i], pubkeys[0], P521_PUBKEY_SIZE) != 0) {
            memcpy(keyagg->pk2, pubkeys[i], P521_PUBKEY_SIZE);
            keyagg->has_pk2 = 1;
        }
        st = p521_tagged_update(hl, pubkeys[i], P521_PUBKEY_SIZE);
        if (st != P521_OK) goto cleanup;
    }
    st = p521_tagged_final(hl, keyagg->keyagg_list_hash, P521_HASH_SIZE);
    p521_tagged_free(hl);
    hl = NULL;
    if (st != P521_OK) goto cleanup;

    /* Aggregate Q = sum a_i * P_i via MSM */
    for (size_t i = 0; i < n_pubkeys; ++i) {
        st = musig_keyagg_coef(ctx, &coefs[i], keyagg->keyagg_list_hash,
                               keyagg->pk2, keyagg->has_pk2, pubkeys[i]);
        if (st != P521_OK) goto cleanup;
    }
    st = p521_point_msm(ctx, Q, NULL, n_pubkeys, coefs, pts);
    if (st != P521_OK) goto cleanup;

    if (p521_point_is_infinity(ctx, Q)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }

    st = p521_point_to_compressed(ctx, keyagg->Q, Q);
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_from_u64(&one, 1);
    if (st == P521_OK) st = p521_scalar_from_u64(&zero, 0);
    if (st == P521_OK) st = p521_scalar_to_bytes(ctx, keyagg->gacc, &one);
    if (st == P521_OK) st = p521_scalar_to_bytes(ctx, keyagg->tacc, &zero);
    if (st != P521_OK) goto cleanup;

    if (xonly_agg_pk) {
        memcpy(xonly_agg_pk, keyagg->Q + 1, P521_XONLY_PUBKEY_SIZE);
    }
    st = P521_OK;

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(keyagg, sizeof(*keyagg));
    }
    p521_tagged_free(hl);
    p521_point_free(Q);
    if (pts) {
        for (size_t i = 0; i < n_pubkeys; ++i) {
            p521_point_free(pts[i]);
        }
        free(pts);
    }
    if (coefs) {
        p521_backend_memzero(coefs, n_pubkeys * sizeof(*coefs));
        free(coefs);
    }
    return st;
}

p521_status_t p521_musig_keyagg_tweak(p521_ctx_t *ctx,
                                      p521_musig_keyagg_t *keyagg,
                                      uint8_t xonly_out[P521_XONLY_PUBKEY_SIZE],
                                      int *y_parity,
                                      const uint8_t tweak[P521_SCALAR_SIZE],
                                      int is_xonly) {
    if (!ctx || !keyagg || !tweak) return P521_ERR_INVALID_ARG;

    p521_status_t st = P521_ERR_BACKEND;
    p521_point_t *Q = p521_point_new(ctx);
    p521_point_t *T = p521_point_new(ctx);
    p521_scalar_t t, gacc, tacc;
    memset(&t, 0, sizeof(t));
    memset(&gacc, 0, sizeof(gacc));
    memset(&tacc, 0, sizeof(tacc));

    if (!Q || !T) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = p521_point_from_compressed(ctx, Q, keyagg->Q);
    if (st != P521_OK) goto cleanup;
    st = p521_scalar_from_bytes(ctx, &t, tweak);
    if (st != P521_OK) goto cleanup;
    st = p521_scalar_from_bytes(ctx, &gacc, keyagg->gacc);
    if (st != P521_OK) goto cleanup;
    st = p521_scalar_from_bytes(ctx, &tacc, keyagg->tacc);
    if (st != P521_OK) goto cleanup;

    if (is_xonly) {
        /* Q was just decompressed from keyagg->Q, so byte 0 directly gives y parity. */
        if (keyagg->Q[0] == 0x03U) {
            if ((st = p521_point_neg(ctx, Q, Q)) != P521_OK ||
                (st = p521_scalar_neg(ctx, &gacc, &gacc)) != P521_OK ||
                (st = p521_scalar_neg(ctx, &tacc, &tacc)) != P521_OK) {
                goto cleanup;
            }
        }
    }

    /* Q' = Q + t*G; tacc' = tacc + t mod n */
    if ((st = p521_point_mul_gen(ctx, T, &t)) != P521_OK ||
        (st = p521_point_add(ctx, Q, Q, T)) != P521_OK) {
        goto cleanup;
    }
    if (p521_point_is_infinity(ctx, Q)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }
    st = p521_scalar_add(ctx, &tacc, &tacc, &t);
    if (st != P521_OK) goto cleanup;

    if ((st = p521_point_to_compressed(ctx, keyagg->Q, Q)) != P521_OK ||
        (st = p521_scalar_to_bytes(ctx, keyagg->gacc, &gacc)) != P521_OK ||
        (st = p521_scalar_to_bytes(ctx, keyagg->tacc, &tacc)) != P521_OK) {
        goto cleanup;
    }

    if (xonly_out) {
        memcpy(xonly_out, keyagg->Q + 1, P521_XONLY_PUBKEY_SIZE);
    }
    if (y_parity) {
        *y_parity = (keyagg->Q[0] == 0x03U) ? 1 : 0;
    }
    st = P521_OK;

cleanup:
    p521_point_free(Q);
    p521_point_free(T);
    p521_scalar_clear(&t);
    p521_scalar_clear(&gacc);
    p521_scalar_clear(&tacc);
    return st;
}

static int musig_keyagg_matches_session(const p521_musig_keyagg_t *keyagg,
                                        const p521_musig_session_t *session) {
    if (keyagg->has_pk2 != session->has_pk2) return 0;
    if (p521_backend_ct_memcmp(keyagg->Q, session->Q, P521_PUBKEY_SIZE) != 0) return 0;
    if (p521_backend_ct_memcmp(keyagg->keyagg_list_hash, session->keyagg_list_hash,
                               P521_HASH_SIZE) != 0) return 0;
    if (keyagg->has_pk2 &&
        p521_backend_ct_memcmp(keyagg->pk2, session->pk2, P521_PUBKEY_SIZE) != 0) return 0;
    if (p521_backend_ct_memcmp(keyagg->gacc, session->gacc, P521_SCALAR_SIZE) != 0) return 0;
    if (p521_backend_ct_memcmp(keyagg->tacc, session->tacc, P521_SCALAR_SIZE) != 0) return 0;
    return 1;
}

static p521_status_t musig_nonce_gen_core(
    p521_ctx_t *ctx,
    p521_musig_secnonce_t *secnonce,
    uint8_t pubnonce[P521_MUSIG_PUBNONCE_SIZE],
    const uint8_t rand64[P521_AUX_RAND_SIZE],
    const uint8_t seckey[P521_SCALAR_SIZE],
    const uint8_t pubkey[P521_PUBKEY_SIZE],
    const uint8_t agg_pk[P521_XONLY_PUBKEY_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t *extra_in, size_t extra_in_len) {
    if (!ctx || !secnonce || !pubnonce || !rand64 || !pubkey) return P521_ERR_INVALID_ARG;
    if (!msg && msg_len > 0) return P521_ERR_INVALID_ARG;
    if (!extra_in && extra_in_len > 0) return P521_ERR_INVALID_ARG;
    if (extra_in_len > UINT32_MAX) return P521_ERR_INVALID_ARG;

    p521_status_t st = P521_ERR_BACKEND;
    uint8_t rand_prime[P521_SCALAR_SIZE];
    uint8_t aux_hash[P521_SCALAR_SIZE];
    uint8_t derived_pk[P521_PUBKEY_SIZE];

    p521_scalar_t k[2];
    memset(k, 0, sizeof(k));
    p521_point_t *R[2] = { p521_point_new(ctx), p521_point_new(ctx) };

    memset(secnonce, 0, sizeof(*secnonce));
    if (!R[0] || !R[1]) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = p521_pubkey_verify(ctx, pubkey);
    if (st != P521_OK) goto cleanup;
    if (agg_pk && !p521_fe_is_canonical(ctx, agg_pk)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }

    if (seckey) {
        st = p521_pubkey_create(ctx, derived_pk, seckey);
        if (st != P521_OK) goto cleanup;
        if (p521_backend_ct_memcmp(derived_pk, pubkey, P521_PUBKEY_SIZE) != 0) {
            st = P521_ERR_INVALID_KEY;
            goto cleanup;
        }
        st = p521_tagged_hash("P521/MuSig/aux", rand64, P521_AUX_RAND_SIZE,
                              aux_hash, sizeof(aux_hash));
        if (st != P521_OK) goto cleanup;
        for (size_t i = 0; i < P521_SCALAR_SIZE; ++i) {
            rand_prime[i] = seckey[i] ^ aux_hash[i];
        }
    } else {
        rand_prime[0] = 0;
        rand_prime[1] = 0;
        memcpy(rand_prime + 2, rand64, P521_AUX_RAND_SIZE);
    }

    for (uint8_t idx = 0; idx < 2; ++idx) {
        p521_tagged_ctx_t *h = p521_tagged_new("P521/MuSig/nonce");
        if (!h) { st = P521_ERR_ALLOC; goto cleanup; }

        uint8_t pk_len_byte = P521_PUBKEY_SIZE;
        uint8_t agg_len_byte = agg_pk ? P521_XONLY_PUBKEY_SIZE : 0;
        uint8_t msg_flag = msg ? 1 : 0;

        st = p521_tagged_update(h, rand_prime, sizeof(rand_prime));
        if (st == P521_OK) st = p521_tagged_update(h, &pk_len_byte, 1);
        if (st == P521_OK) st = p521_tagged_update(h, pubkey, P521_PUBKEY_SIZE);
        if (st == P521_OK) st = p521_tagged_update(h, &agg_len_byte, 1);
        if (st == P521_OK && agg_pk) st = p521_tagged_update(h, agg_pk, P521_XONLY_PUBKEY_SIZE);
        if (st == P521_OK) st = p521_tagged_update(h, &msg_flag, 1);
        if (st == P521_OK && msg) {
            st = p521_tagged_update_u64_be(h, (uint64_t)msg_len);
            if (st == P521_OK) st = p521_tagged_update(h, msg, msg_len);
        }
        if (st == P521_OK) st = p521_tagged_update_u32_be(h, (uint32_t)extra_in_len);
        if (st == P521_OK && extra_in_len > 0) {
            st = p521_tagged_update(h, extra_in, extra_in_len);
        }
        if (st == P521_OK) st = p521_tagged_update(h, &idx, 1);
        if (st == P521_OK) st = p521_tagged_final_scalar(ctx, h, &k[idx]);
        p521_tagged_free(h);
        if (st != P521_OK) goto cleanup;

        if (p521_scalar_is_zero(&k[idx])) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }
        st = p521_point_mul_gen(ctx, R[idx], &k[idx]);
        if (st != P521_OK) goto cleanup;
    }

    {
        uint8_t *pn_outs[2] = { pubnonce, pubnonce + P521_PUBKEY_SIZE };
        st = p521_points_to_compressed_batch(ctx, pn_outs, R, 2U);
        if (st != P521_OK) goto cleanup;
    }

    st = p521_scalar_to_bytes(ctx, secnonce->k1, &k[0]);
    if (st == P521_OK) st = p521_scalar_to_bytes(ctx, secnonce->k2, &k[1]);
    if (st != P521_OK) goto cleanup;

    memcpy(secnonce->pubkey, pubkey, P521_PUBKEY_SIZE);
    memcpy(secnonce->pubnonce, pubnonce, P521_MUSIG_PUBNONCE_SIZE);
    secnonce->magic = P521_MUSIG_SECNONCE_MAGIC;
    st = P521_OK;

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(secnonce, sizeof(*secnonce));
        p521_backend_memzero(pubnonce, P521_MUSIG_PUBNONCE_SIZE);
    }
    p521_scalar_clear(&k[0]);
    p521_scalar_clear(&k[1]);
    p521_point_free(R[0]);
    p521_point_free(R[1]);
    p521_backend_memzero(rand_prime, sizeof(rand_prime));
    p521_backend_memzero(aux_hash, sizeof(aux_hash));
    return st;
}

#if defined(P521_INTERNAL_TESTING)
p521_status_t p521_musig_nonce_gen_internal_det(
    p521_ctx_t *ctx,
    p521_musig_secnonce_t *secnonce,
    uint8_t pubnonce[P521_MUSIG_PUBNONCE_SIZE],
    const uint8_t rand64[P521_AUX_RAND_SIZE],
    const uint8_t seckey[P521_SCALAR_SIZE],
    const uint8_t pubkey[P521_PUBKEY_SIZE],
    const uint8_t agg_pk[P521_XONLY_PUBKEY_SIZE],
    const uint8_t *msg, size_t msg_len,
    const uint8_t *extra_in, size_t extra_in_len) {
    return musig_nonce_gen_core(ctx, secnonce, pubnonce, rand64,
                                seckey, pubkey, agg_pk,
                                msg, msg_len, extra_in, extra_in_len);
}
#endif

p521_status_t p521_musig_nonce_gen(p521_ctx_t *ctx,
                                   p521_musig_secnonce_t *secnonce,
                                   uint8_t pubnonce[P521_MUSIG_PUBNONCE_SIZE],
                                   const uint8_t session_rand[P521_AUX_RAND_SIZE],
                                   const uint8_t seckey[P521_SCALAR_SIZE],
                                   const uint8_t pubkey[P521_PUBKEY_SIZE],
                                   const uint8_t agg_pk[P521_XONLY_PUBKEY_SIZE],
                                   const uint8_t *msg, size_t msg_len,
                                   const uint8_t *extra_in, size_t extra_in_len) {
    if (!ctx || !secnonce || !pubnonce || !pubkey) return P521_ERR_INVALID_ARG;

    uint8_t rand_buf[P521_AUX_RAND_SIZE];
    p521_status_t st = p521_backend_rand_bytes(rand_buf, sizeof(rand_buf));
    if (st != P521_OK) {
        p521_backend_memzero(secnonce, sizeof(*secnonce));
        p521_backend_memzero(pubnonce, P521_MUSIG_PUBNONCE_SIZE);
        return st;
    }
    if (session_rand) {
        for (size_t i = 0; i < P521_AUX_RAND_SIZE; ++i) {
            rand_buf[i] ^= session_rand[i];
        }
    }

    st = musig_nonce_gen_core(ctx, secnonce, pubnonce, rand_buf,
                              seckey, pubkey, agg_pk,
                              msg, msg_len, extra_in, extra_in_len);
    p521_backend_memzero(rand_buf, sizeof(rand_buf));
    return st;
}

p521_status_t p521_musig_nonce_agg(p521_ctx_t *ctx,
                                   uint8_t aggnonce[P521_MUSIG_AGGNONCE_SIZE],
                                   const uint8_t *const *pubnonces,
                                   size_t n_nonces) {
    if (!ctx || !aggnonce || !pubnonces || n_nonces == 0) {
        return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_BACKEND;
    p521_point_t *acc[2] = { p521_point_new(ctx), p521_point_new(ctx) };
    p521_point_t *pt = p521_point_new(ctx);
    if (!acc[0] || !acc[1] || !pt) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if ((st = p521_point_set_infinity(ctx, acc[0])) != P521_OK ||
        (st = p521_point_set_infinity(ctx, acc[1])) != P521_OK) {
        goto cleanup;
    }

    for (size_t i = 0; i < n_nonces; ++i) {
        if (!pubnonces[i]) { st = P521_ERR_INVALID_ARG; goto cleanup; }
        for (size_t j = 0; j < 2; ++j) {
            const uint8_t *pbytes = pubnonces[i] + j * P521_PUBKEY_SIZE;
            st = p521_point_from_compressed(ctx, pt, pbytes);
            if (st != P521_OK) goto cleanup;
            st = p521_point_add(ctx, acc[j], acc[j], pt);
            if (st != P521_OK) goto cleanup;
        }
    }

    {
        uint8_t *batch_outs[2];
        p521_point_t *batch_pts[2];
        size_t n_batch = 0;
        for (size_t j = 0; j < 2; ++j) {
            uint8_t *out = aggnonce + j * P521_PUBKEY_SIZE;
            if (p521_point_is_infinity(ctx, acc[j])) {
                memset(out, 0, P521_PUBKEY_SIZE);
            } else {
                batch_outs[n_batch] = out;
                batch_pts[n_batch] = acc[j];
                ++n_batch;
            }
        }
        if (n_batch > 0) {
            st = p521_points_to_compressed_batch(ctx, batch_outs, batch_pts, n_batch);
            if (st != P521_OK) goto cleanup;
        }
    }
    st = P521_OK;

cleanup:
    p521_point_free(acc[0]);
    p521_point_free(acc[1]);
    p521_point_free(pt);
    return st;
}

p521_status_t p521_musig_nonce_process(p521_ctx_t *ctx,
                                       p521_musig_session_t *session,
                                       const uint8_t aggnonce[P521_MUSIG_AGGNONCE_SIZE],
                                       const uint8_t *msg, size_t msg_len,
                                       const p521_musig_keyagg_t *keyagg) {
    if (!ctx || !session || !aggnonce || (!msg && msg_len > 0) || !keyagg) {
        return P521_ERR_INVALID_ARG;
    }

    memset(session, 0, sizeof(*session));

    p521_status_t st = P521_ERR_BACKEND;
    p521_point_t *R1 = p521_point_new(ctx);
    p521_point_t *R2 = p521_point_new(ctx);
    p521_point_t *R = p521_point_new(ctx);
    p521_point_t *bR2 = p521_point_new(ctx);
    p521_scalar_t b, e, gacc_chk, tacc_chk;
    memset(&b, 0, sizeof(b));
    memset(&e, 0, sizeof(e));
    memset(&gacc_chk, 0, sizeof(gacc_chk));
    memset(&tacc_chk, 0, sizeof(tacc_chk));
    p521_tagged_ctx_t *h = NULL;

    if (!R1 || !R2 || !R || !bR2) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    /* Validate keyagg invariants */
    st = p521_pubkey_verify(ctx, keyagg->Q);
    if (st != P521_OK) goto cleanup;
    if (p521_scalar_from_bytes(ctx, &gacc_chk, keyagg->gacc) != P521_OK ||
        p521_scalar_is_zero(&gacc_chk) ||
        p521_scalar_from_bytes(ctx, &tacc_chk, keyagg->tacc) != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    /* Parse R1 and R2 (all-zero represents point at infinity per BIP327) */
    if (is_all_zero(aggnonce, P521_PUBKEY_SIZE)) {
        st = p521_point_set_infinity(ctx, R1);
    } else {
        st = p521_point_from_compressed(ctx, R1, aggnonce);
    }
    if (st != P521_OK) goto cleanup;

    if (is_all_zero(aggnonce + P521_PUBKEY_SIZE, P521_PUBKEY_SIZE)) {
        st = p521_point_set_infinity(ctx, R2);
    } else {
        st = p521_point_from_compressed(ctx, R2, aggnonce + P521_PUBKEY_SIZE);
    }
    if (st != P521_OK) goto cleanup;

    const uint8_t *Q_x = keyagg->Q + 1;

    /* b = H("P521/MuSig/noncecoef", aggnonce || Q_x || msg) */
    h = p521_tagged_new("P521/MuSig/noncecoef");
    if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
    if ((st = p521_tagged_update(h, aggnonce, P521_MUSIG_AGGNONCE_SIZE)) != P521_OK ||
        (st = p521_tagged_update(h, Q_x, P521_XONLY_PUBKEY_SIZE)) != P521_OK ||
        (st = p521_tagged_update(h, msg, msg_len)) != P521_OK ||
        (st = p521_tagged_final_scalar(ctx, h, &b)) != P521_OK) {
        goto cleanup;
    }
    p521_tagged_free(h);
    h = NULL;

    /* R = R1 + b * R2 (public transcript inputs); if R is infinity, R = G */
    if (p521_point_is_infinity(ctx, R2)) {
        st = p521_point_copy(R, R1);
    } else {
        st = p521_point_mul_add(ctx, bR2, NULL, &b, R2);
        if (st == P521_OK) st = p521_point_add(ctx, R, R1, bR2);
    }
    if (st != P521_OK) goto cleanup;

    if (p521_point_is_infinity(ctx, R)) {
        st = p521_point_set_generator(ctx, R);
        if (st != P521_OK) goto cleanup;
    }

    int r_odd = 0;
    st = p521_point_to_xonly(ctx, session->R_x, &r_odd, R);
    if (st != P521_OK) goto cleanup;
    session->r_negated = r_odd;

    /* e = H("P521/BIP340/challenge", R_x || Q_x || msg) */
    h = p521_tagged_new("P521/BIP340/challenge");
    if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
    if ((st = p521_tagged_update(h, session->R_x, P521_XONLY_PUBKEY_SIZE)) != P521_OK ||
        (st = p521_tagged_update(h, Q_x, P521_XONLY_PUBKEY_SIZE)) != P521_OK ||
        (st = p521_tagged_update(h, msg, msg_len)) != P521_OK ||
        (st = p521_tagged_final_scalar(ctx, h, &e)) != P521_OK) {
        goto cleanup;
    }
    p521_tagged_free(h);
    h = NULL;

    if ((st = p521_scalar_to_bytes(ctx, session->b, &b)) != P521_OK ||
        (st = p521_scalar_to_bytes(ctx, session->e, &e)) != P521_OK) {
        goto cleanup;
    }

    memcpy(session->Q, keyagg->Q, P521_PUBKEY_SIZE);
    memcpy(session->keyagg_list_hash, keyagg->keyagg_list_hash, P521_HASH_SIZE);
    memcpy(session->pk2, keyagg->pk2, P521_PUBKEY_SIZE);
    session->has_pk2 = keyagg->has_pk2;
    memcpy(session->gacc, keyagg->gacc, P521_SCALAR_SIZE);
    memcpy(session->tacc, keyagg->tacc, P521_SCALAR_SIZE);
    st = P521_OK;

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(session, sizeof(*session));
    }
    p521_tagged_free(h);
    p521_point_free(R1);
    p521_point_free(R2);
    p521_point_free(R);
    p521_point_free(bR2);
    p521_scalar_clear(&b);
    p521_scalar_clear(&e);
    p521_scalar_clear(&gacc_chk);
    p521_scalar_clear(&tacc_chk);
    return st;
}

static p521_status_t musig_partial_sign_core(p521_ctx_t *ctx,
                                             uint8_t partial_sig[P521_MUSIG_PARTIAL_SIZE],
                                             p521_musig_secnonce_t *secnonce,
                                             const uint8_t seckey[P521_SCALAR_SIZE],
                                             const p521_musig_keyagg_t *keyagg,
                                             const p521_musig_session_t *session,
                                             int verify) {
    if (!secnonce) {
        return P521_ERR_INVALID_ARG;
    }
    if (secnonce->magic != P521_MUSIG_SECNONCE_MAGIC) {
        p521_backend_memzero(secnonce, sizeof(*secnonce));
        return P521_ERR_NONCE_REUSED;
    }

    /* Copy secnonce locally and IMMEDIATELY wipe caller's copy unconditionally */
    p521_musig_secnonce_t local_sn;
    memcpy(&local_sn, secnonce, sizeof(local_sn));
    p521_backend_memzero(secnonce, sizeof(*secnonce));

    if (!ctx || !partial_sig || !seckey || !keyagg || !session ||
        !musig_keyagg_matches_session(keyagg, session)) {
        p521_backend_memzero(&local_sn, sizeof(local_sn));
        return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_BACKEND;
    uint8_t derived_pk[P521_PUBKEY_SIZE];
    p521_scalar_t k1, k2, d, b, e, a, gacc, tmp, s;
    memset(&k1, 0, sizeof(k1));
    memset(&k2, 0, sizeof(k2));
    memset(&d, 0, sizeof(d));
    memset(&b, 0, sizeof(b));
    memset(&e, 0, sizeof(e));
    memset(&a, 0, sizeof(a));
    memset(&gacc, 0, sizeof(gacc));
    memset(&tmp, 0, sizeof(tmp));
    memset(&s, 0, sizeof(s));

    st = p521_pubkey_create(ctx, derived_pk, seckey);
    if (st != P521_OK) goto cleanup;
    if (p521_backend_ct_memcmp(derived_pk, local_sn.pubkey, P521_PUBKEY_SIZE) != 0) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }

    if ((st = p521_scalar_from_bytes(ctx, &k1, local_sn.k1)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &k2, local_sn.k2)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &d, seckey)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &b, session->b)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &e, session->e)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &gacc, session->gacc)) != P521_OK) {
        goto cleanup;
    }

    if (p521_scalar_is_zero(&k1) || p521_scalar_is_zero(&k2) || p521_scalar_is_zero(&d)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    if (p521_scalar_is_zero(&gacc)) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    /* Negate k1, k2 if aggregate R had odd y */
    if (session->r_negated) {
        if ((st = p521_scalar_neg(ctx, &k1, &k1)) != P521_OK ||
            (st = p521_scalar_neg(ctx, &k2, &k2)) != P521_OK) {
            goto cleanup;
        }
    }

    /* d_eff = g * gacc * d where g = -1 if y(Q) is odd else 1 */
    if (session->Q[0] == 0x03U) {
        st = p521_scalar_neg(ctx, &d, &d);
        if (st != P521_OK) goto cleanup;
    }
    st = p521_scalar_mul(ctx, &d, &d, &gacc);
    if (st != P521_OK) goto cleanup;

    /* KeyAgg coefficient a for this signer */
    st = musig_keyagg_coef(ctx, &a, keyagg->keyagg_list_hash,
                           keyagg->pk2, keyagg->has_pk2, derived_pk);
    if (st != P521_OK) goto cleanup;

    /* s = k1 + b*k2 + e*a*d_eff mod n */
    if ((st = p521_scalar_mul(ctx, &tmp, &b, &k2)) != P521_OK ||
        (st = p521_scalar_add(ctx, &s, &k1, &tmp)) != P521_OK ||
        (st = p521_scalar_mul(ctx, &tmp, &e, &a)) != P521_OK ||
        (st = p521_scalar_mul(ctx, &tmp, &tmp, &d)) != P521_OK ||
        (st = p521_scalar_add(ctx, &s, &s, &tmp)) != P521_OK) {
        goto cleanup;
    }

    st = p521_scalar_to_bytes(ctx, partial_sig, &s);
    if (st != P521_OK) goto cleanup;

    if (verify) {
        st = p521_musig_partial_sig_verify(ctx, partial_sig, local_sn.pubnonce,
                                           derived_pk, keyagg, session);
        if (st != P521_OK) {
            p521_backend_memzero(partial_sig, P521_MUSIG_PARTIAL_SIZE);
        }
    }

cleanup:
    p521_backend_memzero(&local_sn, sizeof(local_sn));
    p521_scalar_clear(&k1);
    p521_scalar_clear(&k2);
    p521_scalar_clear(&d);
    p521_scalar_clear(&b);
    p521_scalar_clear(&e);
    p521_scalar_clear(&a);
    p521_scalar_clear(&gacc);
    p521_scalar_clear(&tmp);
    p521_scalar_clear(&s);
    return st;
}

p521_status_t p521_musig_partial_sign(p521_ctx_t *ctx,
                                      uint8_t partial_sig[P521_MUSIG_PARTIAL_SIZE],
                                      p521_musig_secnonce_t *secnonce,
                                      const uint8_t seckey[P521_SCALAR_SIZE],
                                      const p521_musig_keyagg_t *keyagg,
                                      const p521_musig_session_t *session) {
    return musig_partial_sign_core(ctx, partial_sig, secnonce, seckey, keyagg, session, 0);
}

p521_status_t p521_musig_partial_sign_and_verify(p521_ctx_t *ctx,
                                                 uint8_t partial_sig[P521_MUSIG_PARTIAL_SIZE],
                                                 p521_musig_secnonce_t *secnonce,
                                                 const uint8_t seckey[P521_SCALAR_SIZE],
                                                 const p521_musig_keyagg_t *keyagg,
                                                 const p521_musig_session_t *session) {
    return musig_partial_sign_core(ctx, partial_sig, secnonce, seckey, keyagg, session, 1);
}

p521_status_t p521_musig_partial_sig_verify(p521_ctx_t *ctx,
                                            const uint8_t partial_sig[P521_MUSIG_PARTIAL_SIZE],
                                            const uint8_t pubnonce[P521_MUSIG_PUBNONCE_SIZE],
                                            const uint8_t pubkey[P521_PUBKEY_SIZE],
                                            const p521_musig_keyagg_t *keyagg,
                                            const p521_musig_session_t *session) {
    if (!ctx || !partial_sig || !pubnonce || !pubkey || !keyagg || !session) {
        return P521_ERR_INVALID_ARG;
    }
    if (!musig_keyagg_matches_session(keyagg, session)) {
        return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_VERIFY_FAILED;
    p521_scalar_t s, b, e, a, gacc, coef, one;
    memset(&s, 0, sizeof(s));
    memset(&b, 0, sizeof(b));
    memset(&e, 0, sizeof(e));
    memset(&a, 0, sizeof(a));
    memset(&gacc, 0, sizeof(gacc));
    memset(&coef, 0, sizeof(coef));
    memset(&one, 0, sizeof(one));
    p521_point_t *R1  = p521_point_new(ctx);
    p521_point_t *R2  = p521_point_new(ctx);
    p521_point_t *Pi  = p521_point_new(ctx);
    p521_point_t *chk = p521_point_new(ctx);

    if (!R1 || !R2 || !Pi || !chk) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = p521_pubkey_verify(ctx, session->Q);
    if (st != P521_OK) {
        if (st == P521_ERR_INVALID_POINT) st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }
    if (p521_scalar_from_bytes(ctx, &s, partial_sig) != P521_OK ||
        p521_scalar_from_bytes(ctx, &b, session->b) != P521_OK ||
        p521_scalar_from_bytes(ctx, &e, session->e) != P521_OK ||
        p521_scalar_from_bytes(ctx, &gacc, session->gacc) != P521_OK ||
        p521_scalar_is_zero(&gacc) ||
        p521_point_from_compressed(ctx, R1, pubnonce) != P521_OK ||
        p521_point_from_compressed(ctx, R2, pubnonce + P521_PUBKEY_SIZE) != P521_OK ||
        p521_point_from_compressed(ctx, Pi, pubkey) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    if (musig_keyagg_coef(ctx, &a, keyagg->keyagg_list_hash,
                          keyagg->pk2, keyagg->has_pk2, pubkey) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    /* coef = -(e * a * g * gacc) mod n where g = -1 if y(Q) odd else +1 */
    if (p521_scalar_mul(ctx, &coef, &e, &a) != P521_OK ||
        p521_scalar_mul(ctx, &coef, &coef, &gacc) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }
    if (session->Q[0] != 0x03U && p521_scalar_neg(ctx, &coef, &coef) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    /*
     * Single combined check:
     *   s*G + (-e*a*g*gacc)*Pi + (-g_R*b)*R2 + (-g_R)*R1 == O
     * where g_R = -1 if session->r_negated else +1.
     */
    if (!session->r_negated) {
        if (p521_point_neg(ctx, R1, R1) != P521_OK ||
            p521_scalar_neg(ctx, &b, &b) != P521_OK) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }
    }
    p521_scalar_from_u64(&one, 1);

    p521_scalar_t msm_s[3] = { coef, b, one };
    p521_point_t *msm_p[3] = { Pi, R2, R1 };
    st = p521_point_msm(ctx, chk, &s, 3U, msm_s, msm_p);
    if (st != P521_OK) goto cleanup;

    st = p521_point_is_infinity(ctx, chk) ? P521_OK : P521_ERR_VERIFY_FAILED;

cleanup:
    p521_scalar_clear(&s);
    p521_scalar_clear(&b);
    p521_scalar_clear(&e);
    p521_scalar_clear(&a);
    p521_scalar_clear(&gacc);
    p521_scalar_clear(&coef);
    p521_scalar_clear(&one);
    p521_point_free(R1);
    p521_point_free(R2);
    p521_point_free(Pi);
    p521_point_free(chk);
    return st;
}

p521_status_t p521_musig_partial_sig_agg(p521_ctx_t *ctx,
                                         uint8_t sig[P521_SIG_SIZE],
                                         const p521_musig_session_t *session,
                                         const uint8_t *const *partial_sigs,
                                         size_t n_sigs) {
    if (!ctx || !sig || !session || !partial_sigs || n_sigs == 0) {
        return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_BACKEND;
    p521_scalar_t acc, si, e, tacc, tmp;
    memset(&acc, 0, sizeof(acc));
    memset(&si, 0, sizeof(si));
    memset(&e, 0, sizeof(e));
    memset(&tacc, 0, sizeof(tacc));
    memset(&tmp, 0, sizeof(tmp));
    p521_point_t *Q_even = p521_point_new(ctx);
    p521_point_t *R_chk  = p521_point_new(ctx);

    if (!Q_even || !R_chk) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    /* Decompress and validate session->Q once; flip to even-y for final verify */
    st = p521_point_from_compressed(ctx, Q_even, session->Q);
    if (st != P521_OK) goto cleanup;
    if (session->Q[0] == 0x03U) {
        st = p521_point_neg(ctx, Q_even, Q_even);
        if (st != P521_OK) goto cleanup;
    }
    if (!p521_fe_is_canonical(ctx, session->R_x)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }

    if ((st = p521_scalar_from_u64(&acc, 0)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &e, session->e)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &tacc, session->tacc)) != P521_OK) {
        goto cleanup;
    }

    for (size_t i = 0; i < n_sigs; ++i) {
        if (!partial_sigs[i]) { st = P521_ERR_INVALID_ARG; goto cleanup; }
        st = p521_scalar_from_bytes(ctx, &si, partial_sigs[i]);
        if (st != P521_OK) goto cleanup;
        st = p521_scalar_add(ctx, &acc, &acc, &si);
        if (st != P521_OK) goto cleanup;
    }

    /* Add tweak contribution: g * e * tacc mod n */
    st = p521_scalar_mul(ctx, &tmp, &e, &tacc);
    if (st != P521_OK) goto cleanup;
    if (session->Q[0] == 0x03U) {
        st = p521_scalar_neg(ctx, &tmp, &tmp);
        if (st != P521_OK) goto cleanup;
    }
    st = p521_scalar_add(ctx, &acc, &acc, &tmp);
    if (st != P521_OK) goto cleanup;

    /* Verify final signature against session->Q_x and session->e via Antipa Half-GCD */
    if (p521_point_from_xonly(ctx, R_chk, session->R_x) != P521_OK ||
        !p521_point_verify_schnorr_eq(ctx, &acc, &e, Q_even, R_chk)) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    memcpy(sig, session->R_x, P521_XONLY_PUBKEY_SIZE);
    st = p521_scalar_to_bytes(ctx, sig + P521_XONLY_PUBKEY_SIZE, &acc);

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(sig, P521_SIG_SIZE);
    }
    p521_point_free(Q_even);
    p521_point_free(R_chk);
    p521_scalar_clear(&acc);
    p521_scalar_clear(&si);
    p521_scalar_clear(&e);
    p521_scalar_clear(&tacc);
    p521_scalar_clear(&tmp);
    return st;
}
