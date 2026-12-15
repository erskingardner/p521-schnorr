#include "backend.h"

#include <stdlib.h>
#include <string.h>

#define P521_FROST_SECNONCE_MAGIC 0x46525354U /* "FRST" */

/* ============================================================================
 * Internal Helpers
 * ============================================================================ */

static int cmp_commitment_by_id(const void *a, const void *b) {
    const p521_frost_commitment_t *ca = (const p521_frost_commitment_t *)a;
    const p521_frost_commitment_t *cb = (const p521_frost_commitment_t *)b;
    if (ca->id < cb->id) return -1;
    if (ca->id > cb->id) return 1;
    return 0;
}

typedef struct {
    uint32_t id;
    size_t idx;
} id_idx_pair_t;

static int cmp_id_idx_pair(const void *a, const void *b) {
    const id_idx_pair_t *pa = (const id_idx_pair_t *)a;
    const id_idx_pair_t *pb = (const id_idx_pair_t *)b;
    if (pa->id < pb->id) return -1;
    if (pa->id > pb->id) return 1;
    return 0;
}

static int find_id_idx_sorted(const id_idx_pair_t *pairs, size_t n,
                              uint32_t target_id, size_t *idx_out) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (pairs[mid].id == target_id) {
            *idx_out = pairs[mid].idx;
            return 1;
        }
        if (pairs[mid].id < target_id) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return 0;
}

static int find_commitment_sorted(const p521_frost_commitment_t *sorted, size_t n,
                                  uint32_t target_id, size_t *pos_out) {
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (sorted[mid].id == target_id) {
            *pos_out = mid;
            return 1;
        }
        if (sorted[mid].id < target_id) {
            lo = mid + 1U;
        } else {
            hi = mid;
        }
    }
    return 0;
}

/* Evaluate polynomial f(x) = sum_{k=0}^{t-1} coeffs[k] * x^k mod n (Horner) */
static p521_status_t eval_poly(p521_ctx_t *ctx,
                               p521_scalar_t *out,
                               const uint8_t *coeffs,
                               uint32_t threshold,
                               uint32_t x_id) {
    p521_scalar_t x, c;
    p521_status_t st = p521_scalar_from_u64(&x, x_id);
    if (st == P521_OK) st = p521_scalar_from_u64(out, 0);

    for (uint32_t k = threshold; st == P521_OK && k > 0; --k) {
        st = p521_scalar_mul(ctx, out, out, &x);
        if (st == P521_OK) {
            st = p521_scalar_from_bytes(ctx, &c, coeffs + (size_t)(k - 1) * P521_SCALAR_SIZE);
        }
        if (st == P521_OK) {
            st = p521_scalar_add(ctx, out, out, &c);
        }
    }

    p521_scalar_clear(&x);
    p521_scalar_clear(&c);
    return st;
}

/* Compute Feldman VSS evaluation on decompressed points: sum_{k=0}^{t-1} x^k * pts[k] */
static p521_status_t eval_vss_points(p521_ctx_t *ctx,
                                     p521_point_t *out,
                                     p521_point_t *const *c_sum,
                                     uint32_t threshold,
                                     uint32_t x_id) {
    return p521_point_eval_poly_u32(ctx, out, c_sum, (size_t)threshold, x_id);
}

/* Compute Lagrange coefficient lambda_i for sorted participant IDs */
static p521_status_t compute_lagrange(p521_ctx_t *ctx,
                                      p521_scalar_t *lambda_out,
                                      uint32_t target_id,
                                      const p521_frost_commitment_t *sorted,
                                      size_t n) {
    p521_scalar_t num, den, si, sj, diff, den_inv;
    p521_status_t st = p521_scalar_from_u64(&num, 1);
    if (st == P521_OK) st = p521_scalar_from_u64(&den, 1);
    if (st == P521_OK) st = p521_scalar_from_u64(&si, target_id);

    int found = 0;
    for (size_t k = 0; st == P521_OK && k < n; ++k) {
        if (sorted[k].id == target_id) {
            found = 1;
            continue;
        }
        st = p521_scalar_from_u64(&sj, sorted[k].id);
        if (st == P521_OK) st = p521_scalar_mul(ctx, &num, &num, &sj);
        if (st == P521_OK) st = p521_scalar_sub(ctx, &diff, &sj, &si);
        if (st == P521_OK) st = p521_scalar_mul(ctx, &den, &den, &diff);
    }

    if (st == P521_OK && !found) {
        st = P521_ERR_INVALID_ARG;
    }
    if (st == P521_OK) st = p521_scalar_inv(ctx, &den_inv, &den);
    if (st == P521_OK) st = p521_scalar_mul(ctx, lambda_out, &num, &den_inv);

    p521_scalar_clear(&num);
    p521_scalar_clear(&den);
    p521_scalar_clear(&si);
    p521_scalar_clear(&sj);
    p521_scalar_clear(&diff);
    p521_scalar_clear(&den_inv);
    return st;
}

/*
 * Batch-compute all n Lagrange coefficients lambda_0 .. lambda_{n-1} for strictly
 * sorted participant IDs sorted[0].id < ... < sorted[n-1].id using Montgomery's
 * batch inversion trick (1 modular inversion total instead of n inversions).
 */
static p521_status_t compute_all_lagrange(p521_ctx_t *ctx,
                                          p521_scalar_t *lambdas_out,
                                          const p521_frost_commitment_t *sorted,
                                          size_t n) {
    if (n == 0) return P521_ERR_INVALID_ARG;
    if (n == 1) {
        return p521_scalar_from_u64(&lambdas_out[0], 1);
    }

    p521_scalar_t *den = calloc(n, sizeof(*den));
    p521_scalar_t *pref = calloc(n, sizeof(*pref));
    if (!den || !pref) {
        free(den);
        free(pref);
        return P521_ERR_ALLOC;
    }

    p521_scalar_t total_prod, term, inv_acc, inv_den;
    memset(&total_prod, 0, sizeof(total_prod));
    memset(&term, 0, sizeof(term));
    memset(&inv_acc, 0, sizeof(inv_acc));
    memset(&inv_den, 0, sizeof(inv_den));

    p521_status_t st = p521_scalar_from_u64(&total_prod, 1);
    for (size_t j = 0; st == P521_OK && j < n; ++j) {
        st = p521_scalar_from_u64(&term, sorted[j].id);
        if (st == P521_OK) st = p521_scalar_mul(ctx, &total_prod, &total_prod, &term);
    }

    for (size_t i = 0; st == P521_OK && i < n; ++i) {
        uint32_t xi = sorted[i].id;
        st = p521_scalar_from_u64(&den[i], xi);
        for (size_t j = 0; st == P521_OK && j < i; ++j) {
            st = p521_scalar_from_u64(&term, (uint64_t)(xi - sorted[j].id));
            if (st == P521_OK) st = p521_scalar_mul(ctx, &den[i], &den[i], &term);
        }
        for (size_t j = i + 1U; st == P521_OK && j < n; ++j) {
            st = p521_scalar_from_u64(&term, (uint64_t)(sorted[j].id - xi));
            if (st == P521_OK) st = p521_scalar_mul(ctx, &den[i], &den[i], &term);
        }
        if (st == P521_OK && ((i & 1U) != 0U)) {
            st = p521_scalar_neg(ctx, &den[i], &den[i]);
        }
    }

    if (st == P521_OK) {
        pref[0] = den[0];
        for (size_t i = 1; st == P521_OK && i < n; ++i) {
            st = p521_scalar_mul(ctx, &pref[i], &pref[i - 1U], &den[i]);
        }
    }
    if (st == P521_OK) {
        st = p521_scalar_inv(ctx, &inv_acc, &pref[n - 1U]);
    }
    for (size_t i = n - 1U; st == P521_OK && i > 0; --i) {
        st = p521_scalar_mul(ctx, &inv_den, &inv_acc, &pref[i - 1U]);
        if (st == P521_OK) st = p521_scalar_mul(ctx, &inv_acc, &inv_acc, &den[i]);
        if (st == P521_OK) st = p521_scalar_mul(ctx, &lambdas_out[i], &total_prod, &inv_den);
    }
    if (st == P521_OK) {
        st = p521_scalar_mul(ctx, &lambdas_out[0], &total_prod, &inv_acc);
    }

    p521_scalar_clear(&total_prod);
    p521_scalar_clear(&term);
    p521_scalar_clear(&inv_acc);
    p521_scalar_clear(&inv_den);
    free(den);
    free(pref);
    return st;
}

/* Both inputs are canonical by this point. Use the Round 1 announcements or
 * the Round 2 commitments to hash exactly the same ordered set of IDs. */
static p521_status_t frost_roster_hash(uint8_t out[P521_HASH_SIZE],
                                       const uint8_t group_pk[P521_PUBKEY_SIZE],
                                       const p521_frost_signer_t *signers,
                                       const p521_frost_commitment_t *commitments,
                                       size_t n) {
    p521_tagged_ctx_t h;
    p521_tagged_init(&h, "P521Schnorr/FROST/roster");
    p521_tagged_update_u32_be(&h, P521_FROST_PROFILE_ID);
    p521_tagged_update(&h, group_pk, P521_PUBKEY_SIZE);
    p521_tagged_update_u32_be(&h, (uint32_t)n);
    for (size_t i = 0; i < n; ++i) {
        p521_tagged_update_u32_be(&h, signers ? signers[i].id : commitments[i].id);
    }
    p521_tagged_final(&h, out);
    return P521_OK;
}

typedef struct {
    size_t n;
    p521_frost_commitment_t *sorted;
    p521_point_t *group_pt;
    p521_point_t *R;
    p521_point_t **Di;
    p521_point_t **Ei;
    p521_scalar_t *rhos;
    uint8_t R_x[P521_XONLY_PUBKEY_SIZE];
    int r_odd;
    p521_scalar_t c;
} frost_prepared_session_t;

static void frost_session_cleanup(frost_prepared_session_t *sess) {
    if (!sess) return;
    free(sess->sorted);
    p521_point_free(sess->group_pt);
    p521_point_free(sess->R);
    if (sess->Di) {
        for (size_t i = 0; i < sess->n; ++i) p521_point_free(sess->Di[i]);
        free(sess->Di);
    }
    if (sess->Ei) {
        for (size_t i = 0; i < sess->n; ++i) p521_point_free(sess->Ei[i]);
        free(sess->Ei);
    }
    if (sess->rhos) {
        p521_backend_memzero(sess->rhos, sess->n * sizeof(*sess->rhos));
        free(sess->rhos);
    }
    p521_scalar_clear(&sess->c);
    memset(sess, 0, sizeof(*sess));
}

/*
 * Sort and validate commitments, pre-absorb the common binding-factor prefix once,
 * compute all rho_i via sponge cloning, and compute R = sum D_i + MSM(rho_i, E_i)
 * and challenge c in O(n) total operations.
 */
static p521_status_t frost_prepare_session(p521_ctx_t *ctx,
                                           const p521_frost_commitment_t *commitments,
                                           size_t n_commitments,
                                           const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                           const uint8_t *msg, size_t msg_len,
                                           const uint8_t *expected_roster_hash,
                                           frost_prepared_session_t *sess_out) {
    memset(sess_out, 0, sizeof(*sess_out));
    if (n_commitments == 0 || n_commitments > P521_FROST_MAX_PARTICIPANTS ||
        n_commitments > SIZE_MAX / sizeof(p521_frost_commitment_t)) {
        return P521_ERR_INVALID_ARG;
    }
    for (size_t i = 0; i < n_commitments; ++i) {
        if (commitments[i].profile != P521_FROST_PROFILE_ID) return P521_ERR_PROFILE_MISMATCH;
    }
    sess_out->group_pt = p521_point_new(ctx);
    if (!sess_out->group_pt) return P521_ERR_ALLOC;
    p521_status_t st = p521_point_from_compressed(ctx, sess_out->group_pt, group_pubkey);
    if (st != P521_OK) {
        frost_session_cleanup(sess_out);
        return st;
    }

    sess_out->n = n_commitments;
    sess_out->sorted = calloc(n_commitments, sizeof(*sess_out->sorted));
    sess_out->Di     = calloc(n_commitments, sizeof(*sess_out->Di));
    sess_out->Ei     = calloc(n_commitments, sizeof(*sess_out->Ei));
    sess_out->rhos   = calloc(n_commitments, sizeof(*sess_out->rhos));

    st = P521_ERR_ALLOC;
    p521_point_t *D_sum = p521_point_new(ctx);
    p521_point_t *E_msm = p521_point_new(ctx);
    p521_point_t *R     = p521_point_new(ctx);

    if (!sess_out->sorted || !sess_out->Di || !sess_out->Ei || !sess_out->rhos ||
        !D_sum || !E_msm || !R) {
        goto cleanup;
    }
    for (size_t i = 0; i < n_commitments; ++i) {
        sess_out->Di[i] = p521_point_new(ctx);
        sess_out->Ei[i] = p521_point_new(ctx);
        if (!sess_out->Di[i] || !sess_out->Ei[i]) goto cleanup;
    }

    memcpy(sess_out->sorted, commitments, n_commitments * sizeof(*sess_out->sorted));
    qsort(sess_out->sorted, n_commitments, sizeof(*sess_out->sorted), cmp_commitment_by_id);

    for (size_t i = 0; i < n_commitments; ++i) {
        if (sess_out->sorted[i].id == 0) {
            st = P521_ERR_INVALID_ARG;
            goto cleanup;
        }
        if (i > 0 && sess_out->sorted[i].id == sess_out->sorted[i - 1].id) {
            st = P521_ERR_DUPLICATE_ID;
            goto cleanup;
        }
    }

    if (expected_roster_hash) {
        uint8_t actual[P521_HASH_SIZE];
        st = frost_roster_hash(actual, group_pubkey, NULL, sess_out->sorted, n_commitments);
        if (st != P521_OK) goto cleanup;
        if (p521_backend_ct_memcmp(expected_roster_hash, actual, sizeof(actual)) != 0) {
            st = P521_ERR_ROSTER_MISMATCH;
            goto cleanup;
        }
    }

    /* Absorb common prefix group_pubkey || be64(msg_len) || msg || B ONCE */
    p521_tagged_wide_ctx_t rho_base;
    p521_tagged_wide_init(&rho_base, "P521Schnorr/FROST/rho");
    p521_tagged_wide_update(&rho_base, group_pubkey, P521_PUBKEY_SIZE);
    p521_tagged_wide_update_u64_be(&rho_base, (uint64_t)msg_len);
    if (msg_len > 0) p521_tagged_wide_update(&rho_base, msg, msg_len);
    for (size_t i = 0; i < n_commitments; ++i) {
        p521_tagged_wide_update_u32_be(&rho_base, sess_out->sorted[i].id);
        p521_tagged_wide_update(&rho_base, sess_out->sorted[i].hiding, P521_PUBKEY_SIZE);
        p521_tagged_wide_update(&rho_base, sess_out->sorted[i].binding, P521_PUBKEY_SIZE);
    }

    st = p521_point_set_infinity(ctx, D_sum);
    if (st != P521_OK) {
        p521_backend_memzero(&rho_base, sizeof(rho_base));
        goto cleanup;
    }

    for (size_t i = 0; i < n_commitments; ++i) {
        if ((st = p521_point_from_compressed(ctx, sess_out->Di[i], sess_out->sorted[i].hiding)) != P521_OK ||
            (st = p521_point_from_compressed(ctx, sess_out->Ei[i], sess_out->sorted[i].binding)) != P521_OK ||
            (st = p521_point_add(ctx, D_sum, D_sum, sess_out->Di[i])) != P521_OK) {
            p521_backend_memzero(&rho_base, sizeof(rho_base));
            goto cleanup;
        }
        p521_tagged_wide_ctx_t rho_i = rho_base;
        p521_tagged_wide_update_u32_be(&rho_i, sess_out->sorted[i].id);
        st = p521_tagged_wide_final_scalar(ctx, &rho_i, &sess_out->rhos[i]);
        if (st != P521_OK) {
            p521_backend_memzero(&rho_base, sizeof(rho_base));
            goto cleanup;
        }
    }
    p521_backend_memzero(&rho_base, sizeof(rho_base));

    if ((st = p521_point_msm(ctx, E_msm, NULL, n_commitments, sess_out->rhos, sess_out->Ei)) != P521_OK ||
        (st = p521_point_add(ctx, R, D_sum, E_msm)) != P521_OK) {
        goto cleanup;
    }

    if (p521_point_is_infinity(ctx, R)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }

    st = p521_point_to_xonly(ctx, sess_out->R_x, &sess_out->r_odd, R);
    if (st != P521_OK) goto cleanup;

    {
        p521_tagged_ctx_t hc;
        p521_tagged_init(&hc, "P521Schnorr/challenge");
        p521_tagged_update(&hc, sess_out->R_x, P521_XONLY_PUBKEY_SIZE);
        p521_tagged_update(&hc, group_pubkey + 1, P521_XONLY_PUBKEY_SIZE);
        p521_tagged_update(&hc, msg, msg_len);
        st = p521_tagged_final_challenge(ctx, &hc, &sess_out->c);
        if (st != P521_OK) goto cleanup;
    }

    sess_out->R = R;
    R = NULL;
    st = P521_OK;

cleanup:
    if (st != P521_OK) {
        frost_session_cleanup(sess_out);
    }
    p521_point_free(D_sum);
    p521_point_free(E_msm);
    p521_point_free(R);
    return st;
}

/* ============================================================================
 * Trusted Dealer Keygen
 * ============================================================================ */

p521_status_t p521_frost_keygen_dealer(p521_ctx_t *ctx,
                                       uint32_t threshold,
                                       uint32_t max_signers,
                                       const uint8_t group_secret[P521_SCALAR_SIZE],
                                       p521_frost_key_share_t *shares_out,
                                       uint8_t (*vss_commitments_out)[P521_PUBKEY_SIZE]) {
    if (!ctx || !shares_out || threshold == 0 || threshold > max_signers ||
        max_signers > P521_FROST_MAX_PARTICIPANTS) {
        return P521_ERR_INVALID_ARG;
    }

    memset(shares_out, 0, (size_t)max_signers * sizeof(*shares_out));
    uint8_t *coeffs = calloc(threshold, P521_SCALAR_SIZE);
    if (!coeffs) return P521_ERR_ALLOC;

    p521_status_t st = P521_ERR_BACKEND;
    p521_scalar_t s;
    memset(&s, 0, sizeof(s));
    size_t n_vss = vss_commitments_out ? (size_t)threshold : 1U;
    size_t n_batch = n_vss + (size_t)max_signers;
    p521_point_t **batch_pts = calloc(n_batch, sizeof(*batch_pts));
    uint8_t **batch_outs = calloc(n_batch, sizeof(*batch_outs));
    uint8_t group_pk[P521_PUBKEY_SIZE];

    if (!batch_pts || !batch_outs) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }
    for (size_t i = 0; i < n_batch; ++i) {
        batch_pts[i] = p521_point_new(ctx);
        if (!batch_pts[i]) {
            st = P521_ERR_ALLOC;
            goto cleanup;
        }
    }

    /* Constant term a_0 */
    if (group_secret) {
        st = p521_scalar_from_bytes(ctx, &s, group_secret);
        if (st != P521_OK || p521_scalar_is_zero(&s)) {
            st = P521_ERR_INVALID_KEY;
            goto cleanup;
        }
    } else {
        st = p521_scalar_random(ctx, &s);
        if (st != P521_OK) goto cleanup;
    }
    st = p521_scalar_to_bytes(ctx, coeffs, &s);
    if (st != P521_OK) goto cleanup;

    st = p521_point_mul_gen(ctx, batch_pts[0], &s);
    if (st != P521_OK) goto cleanup;
    batch_outs[0] = group_pk;

    /* Random higher coefficients a_1 .. a_{t-1} */
    for (uint32_t k = 1; k < threshold; ++k) {
        st = p521_scalar_random(ctx, &s);
        if (st != P521_OK) goto cleanup;
        st = p521_scalar_to_bytes(ctx, coeffs + (size_t)k * P521_SCALAR_SIZE, &s);
        if (st != P521_OK) goto cleanup;
        if (vss_commitments_out) {
            st = p521_point_mul_gen(ctx, batch_pts[k], &s);
            if (st != P521_OK) goto cleanup;
            batch_outs[k] = vss_commitments_out[k];
        }
    }

    /* Evaluate shares for id = 1 .. max_signers */
    for (uint32_t idx = 0; idx < max_signers; ++idx) {
        uint32_t i = idx + 1;
        p521_frost_key_share_t *sh = &shares_out[idx];
        memset(sh, 0, sizeof(*sh));
        sh->id = i;
        sh->threshold = threshold;
        sh->max_signers = max_signers;

        st = eval_poly(ctx, &s, coeffs, threshold, i);
        if (st != P521_OK) goto cleanup;
        if (p521_scalar_is_zero(&s)) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }
        st = p521_scalar_to_bytes(ctx, sh->secret_share, &s);
        if (st != P521_OK) goto cleanup;
        st = p521_point_mul_gen(ctx, batch_pts[n_vss + idx], &s);
        if (st != P521_OK) goto cleanup;
        batch_outs[n_vss + idx] = sh->public_share;
    }

    /* Serialize group_pk, VSS commitments, and all public shares with ONE inversion */
    st = p521_points_to_compressed_batch(ctx, batch_outs, batch_pts, n_batch);
    if (st != P521_OK) goto cleanup;

    if (vss_commitments_out) {
        memcpy(vss_commitments_out[0], group_pk, P521_PUBKEY_SIZE);
    }
    for (uint32_t idx = 0; idx < max_signers; ++idx) {
        memcpy(shares_out[idx].group_pubkey, group_pk, P521_PUBKEY_SIZE);
    }

    st = P521_OK;

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(shares_out, (size_t)max_signers * sizeof(*shares_out));
        if (vss_commitments_out) {
            p521_backend_memzero(vss_commitments_out, (size_t)threshold * P521_PUBKEY_SIZE);
        }
    }
    p521_backend_memzero(coeffs, (size_t)threshold * P521_SCALAR_SIZE);
    free(coeffs);
    p521_scalar_clear(&s);
    if (batch_pts) {
        for (size_t i = 0; i < n_batch; ++i) p521_point_free(batch_pts[i]);
        free(batch_pts);
    }
    free(batch_outs);
    return st;
}

/* ============================================================================
 * Pedersen DKG (2-Round Distributed Key Generation)
 * ============================================================================ */

static p521_status_t dkg_pop_challenge(p521_ctx_t *ctx,
                                       p521_scalar_t *c_out,
                                       uint32_t id,
                                       const uint8_t C0[P521_PUBKEY_SIZE],
                                       const uint8_t R[P521_PUBKEY_SIZE]) {
    p521_tagged_wide_ctx_t h;
    p521_tagged_wide_init(&h, "P521Schnorr/FROST/dkg_pop");
    p521_tagged_wide_update_u32_be(&h, id);
    p521_tagged_wide_update(&h, C0, P521_PUBKEY_SIZE);
    p521_tagged_wide_update(&h, R, P521_PUBKEY_SIZE);
    return p521_tagged_wide_final_scalar(ctx, &h, c_out);
}

static p521_status_t dkg_verify_pop(p521_ctx_t *ctx,
                                    const p521_frost_dkg_r1_pkg_t *pkg,
                                    p521_point_t *c0_out) {
    if (!pkg || pkg->id == 0 || pkg->threshold == 0 || !pkg->commitments) {
        return P521_ERR_INVALID_ARG;
    }
    p521_status_t st = P521_ERR_VERIFY_FAILED;
    p521_point_t *C0 = p521_point_new(ctx);
    p521_point_t *R  = p521_point_new(ctx);
    p521_scalar_t z, c;
    memset(&z, 0, sizeof(z));
    memset(&c, 0, sizeof(c));

    if (!C0 || !R) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if (p521_point_from_compressed(ctx, C0, pkg->commitments[0]) != P521_OK ||
        p521_point_from_compressed(ctx, R, pkg->pop_R) != P521_OK ||
        p521_scalar_from_bytes(ctx, &z, pkg->pop_z) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    if (dkg_pop_challenge(ctx, &c, pkg->id, pkg->commitments[0], pkg->pop_R) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    /* Check z*G - c*C0 == R via Antipa Half-GCD (261 doublings, 0 final inv) */
    st = p521_point_verify_schnorr_eq(ctx, &z, &c, C0, R) ? P521_OK : P521_ERR_VERIFY_FAILED;
    if (st == P521_OK && c0_out) {
        st = p521_point_copy(c0_out, C0);
    }

cleanup:
    p521_point_free(C0);
    p521_point_free(R);
    p521_scalar_clear(&z);
    p521_scalar_clear(&c);
    return st;
}

p521_status_t p521_frost_dkg_round1(p521_ctx_t *ctx,
                                    uint32_t id,
                                    uint32_t threshold,
                                    uint32_t max_signers,
                                    p521_frost_dkg_secret_t *secret_out,
                                    p521_frost_dkg_r1_pkg_t *r1_out) {
    if (!ctx || !secret_out || !r1_out || id == 0 || threshold == 0 ||
        threshold > max_signers || max_signers > P521_FROST_MAX_PARTICIPANTS) {
        return P521_ERR_INVALID_ARG;
    }

    memset(secret_out, 0, sizeof(*secret_out));
    memset(r1_out, 0, sizeof(*r1_out));

    uint8_t *coeffs = calloc(threshold, P521_SCALAR_SIZE);
    uint8_t (*commits)[P521_PUBKEY_SIZE] = calloc(threshold, P521_PUBKEY_SIZE);
    size_t n_pts = (size_t)threshold + 1U;
    p521_point_t **batch_pts = calloc(n_pts, sizeof(*batch_pts));
    uint8_t **batch_outs = calloc(n_pts, sizeof(*batch_outs));
    if (!coeffs || !commits || !batch_pts || !batch_outs) {
        free(coeffs);
        free(commits);
        free(batch_pts);
        free(batch_outs);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = P521_ERR_BACKEND;
    p521_scalar_t a0, ak, k_pop, c_pop, z_pop;
    memset(&a0, 0, sizeof(a0));
    memset(&ak, 0, sizeof(ak));
    memset(&k_pop, 0, sizeof(k_pop));
    memset(&c_pop, 0, sizeof(c_pop));
    memset(&z_pop, 0, sizeof(z_pop));

    for (size_t i = 0; i < n_pts; ++i) {
        batch_pts[i] = p521_point_new(ctx);
        if (!batch_pts[i]) {
            st = P521_ERR_ALLOC;
            goto cleanup;
        }
    }

    for (uint32_t k = 0; k < threshold; ++k) {
        st = p521_scalar_random(ctx, &ak);
        if (st != P521_OK) goto cleanup;
        if (k == 0) {
            st = p521_scalar_copy(&a0, &ak);
            if (st != P521_OK) goto cleanup;
        }
        st = p521_scalar_to_bytes(ctx, coeffs + (size_t)k * P521_SCALAR_SIZE, &ak);
        if (st != P521_OK) goto cleanup;
        st = p521_point_mul_gen(ctx, batch_pts[k], &ak);
        if (st != P521_OK) goto cleanup;
        batch_outs[k] = commits[k];
    }

    /* Proof of knowledge of a0: batch-compress commits[0..t-1] and pop_R with ONE inversion */
    st = p521_scalar_random(ctx, &k_pop);
    if (st == P521_OK) st = p521_point_mul_gen(ctx, batch_pts[threshold], &k_pop);
    if (st != P521_OK) goto cleanup;
    batch_outs[threshold] = r1_out->pop_R;

    if ((st = p521_points_to_compressed_batch(ctx, batch_outs, batch_pts, n_pts)) != P521_OK ||
        (st = dkg_pop_challenge(ctx, &c_pop, id, commits[0], r1_out->pop_R)) != P521_OK ||
        (st = p521_scalar_mul(ctx, &z_pop, &c_pop, &a0)) != P521_OK ||
        (st = p521_scalar_add(ctx, &z_pop, &k_pop, &z_pop)) != P521_OK ||
        (st = p521_scalar_to_bytes(ctx, r1_out->pop_z, &z_pop)) != P521_OK) {
        goto cleanup;
    }

    secret_out->id = id;
    secret_out->threshold = threshold;
    secret_out->max_signers = max_signers;
    secret_out->coeffs = coeffs;
    coeffs = NULL;

    r1_out->id = id;
    r1_out->threshold = threshold;
    r1_out->commitments = commits;
    commits = NULL;
    st = P521_OK;

cleanup:
    if (coeffs) {
        p521_backend_memzero(coeffs, (size_t)threshold * P521_SCALAR_SIZE);
        free(coeffs);
    }
    free(commits);
    p521_scalar_clear(&a0);
    p521_scalar_clear(&ak);
    p521_scalar_clear(&k_pop);
    p521_scalar_clear(&c_pop);
    p521_scalar_clear(&z_pop);
    for (size_t i = 0; i < n_pts; ++i) p521_point_free(batch_pts[i]);
    free(batch_pts);
    free(batch_outs);
    return st;
}

void p521_frost_dkg_secret_free(p521_frost_dkg_secret_t *secret) {
    if (!secret) return;
    if (secret->coeffs) {
        p521_backend_memzero(secret->coeffs, (size_t)secret->threshold * P521_SCALAR_SIZE);
        free(secret->coeffs);
    }
    memset(secret, 0, sizeof(*secret));
}

void p521_frost_dkg_r1_pkg_free(p521_frost_dkg_r1_pkg_t *pkg) {
    if (!pkg) return;
    free(pkg->commitments);
    memset(pkg, 0, sizeof(*pkg));
}

/*
 * Validate the full Round 1 package set for DKG Round 2 and Finalize:
 *  1. Validates `secret` fields and `n_r1 == secret->max_signers`.
 *  2. Checks unique non-zero IDs, matching thresholds, PoKs, and VSS points.
 *  3. Verifies that `secret->id` is present in `r1_pkgs` AND that its commitments
 *     match `secret->coeffs * G` bit-for-bit (preventing MitM self-package replacement).
 */
static void dkg_free_pts(p521_point_t **pts, size_t count) {
    if (!pts) return;
    for (size_t i = 0; i < count; ++i) {
        p521_point_free(pts[i]);
    }
    free(pts);
}

static p521_status_t dkg_validate_r1_set(p521_ctx_t *ctx,
                                         const p521_frost_dkg_secret_t *secret,
                                         const p521_frost_dkg_r1_pkg_t *r1_pkgs,
                                         size_t n_r1,
                                         p521_point_t ***c_sum_out,
                                         p521_point_t ***vss_eval_out) {
    if (c_sum_out) *c_sum_out = NULL;
    if (vss_eval_out) *vss_eval_out = NULL;
    if (!ctx || !secret || !secret->coeffs || !r1_pkgs ||
        secret->id == 0 || secret->threshold == 0 ||
        secret->threshold > secret->max_signers ||
        secret->max_signers > P521_FROST_MAX_PARTICIPANTS ||
        n_r1 != secret->max_signers) {
        return P521_ERR_INVALID_ARG;
    }

    id_idx_pair_t *r1_ids = calloc(n_r1, sizeof(*r1_ids));
    if (!r1_ids) return P521_ERR_ALLOC;

    size_t self_idx = n_r1;
    for (size_t i = 0; i < n_r1; ++i) {
        if (r1_pkgs[i].threshold != secret->threshold || r1_pkgs[i].id == 0 ||
            !r1_pkgs[i].commitments) {
            free(r1_ids);
            return P521_ERR_INVALID_ARG;
        }
        r1_ids[i].id = r1_pkgs[i].id;
        r1_ids[i].idx = i;
        if (r1_pkgs[i].id == secret->id) {
            self_idx = i;
        }
    }
    qsort(r1_ids, n_r1, sizeof(*r1_ids), cmp_id_idx_pair);
    for (size_t i = 1; i < n_r1; ++i) {
        if (r1_ids[i].id == r1_ids[i - 1U].id) {
            free(r1_ids);
            return P521_ERR_DUPLICATE_ID;
        }
    }
    free(r1_ids);

    int collect = (c_sum_out != NULL && vss_eval_out != NULL);
    p521_point_t **row_pts = NULL;
    p521_point_t **c_sum = NULL;
    p521_point_t **vss_eval = NULL;
    p521_point_t *Ck = NULL;
    p521_scalar_t ak;
    memset(&ak, 0, sizeof(ak));
    p521_status_t st = P521_OK;

    if (collect) {
        /* Stream commitments with O(n + t) memory: reuse row_pts[t] across all n participants. */
        row_pts = calloc(secret->threshold, sizeof(*row_pts));
        c_sum = calloc(secret->threshold, sizeof(*c_sum));
        vss_eval = calloc(n_r1, sizeof(*vss_eval));
        if (!row_pts || !c_sum || !vss_eval) {
            st = P521_ERR_ALLOC;
            goto cleanup;
        }
        for (uint32_t k = 0; k < secret->threshold; ++k) {
            row_pts[k] = p521_point_new(ctx);
            c_sum[k] = p521_point_new(ctx);
            if (!row_pts[k] || !c_sum[k] || p521_point_set_infinity(ctx, c_sum[k]) != P521_OK) {
                st = P521_ERR_ALLOC;
                goto cleanup;
            }
        }
        for (size_t i = 0; i < n_r1; ++i) {
            vss_eval[i] = p521_point_new(ctx);
            if (!vss_eval[i]) {
                st = P521_ERR_ALLOC;
                goto cleanup;
            }
        }
    }

    for (size_t i = 0; i < n_r1; ++i) {
        p521_point_t *c0_dst = collect ? row_pts[0] : NULL;
        st = dkg_verify_pop(ctx, &r1_pkgs[i], c0_dst);
        if (st != P521_OK) goto cleanup;

        /* k = 0 was validated in dkg_verify_pop; validate k = 1 .. threshold - 1 */
        for (uint32_t k = 1; k < r1_pkgs[i].threshold; ++k) {
            if (collect) {
                st = p521_point_from_compressed(ctx, row_pts[k], r1_pkgs[i].commitments[k]);
            } else {
                st = p521_pubkey_verify(ctx, r1_pkgs[i].commitments[k]);
            }
            if (st != P521_OK) goto cleanup;
        }

        if (collect) {
            for (uint32_t k = 0; k < secret->threshold; ++k) {
                st = p521_point_add(ctx, c_sum[k], c_sum[k], row_pts[k]);
                if (st != P521_OK) goto cleanup;
            }
            if (r1_pkgs[i].id != secret->id) {
                st = eval_vss_points(ctx, vss_eval[i], row_pts,
                                     r1_pkgs[i].threshold, secret->id);
                if (st != P521_OK) goto cleanup;
            }
        }
    }

    if (self_idx == n_r1) {
        st = P521_ERR_INVALID_ARG;
        goto cleanup;
    }

    /* Verify our own Round 1 package commitments match secret->coeffs */
    Ck = p521_point_new(ctx);
    if (!Ck) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    uint8_t expected_comp[P521_PUBKEY_SIZE];
    for (uint32_t k = 0; k < secret->threshold; ++k) {
        const uint8_t *cbytes = secret->coeffs + (size_t)k * P521_SCALAR_SIZE;
        st = p521_scalar_from_bytes(ctx, &ak, cbytes);
        if (st != P521_OK || p521_scalar_is_zero(&ak)) {
            st = P521_ERR_INVALID_KEY;
            break;
        }
        st = p521_point_mul_gen(ctx, Ck, &ak);
        if (st != P521_OK) break;
        st = p521_point_to_compressed(ctx, expected_comp, Ck);
        if (st != P521_OK) break;
        if (p521_backend_ct_memcmp(expected_comp,
                                   r1_pkgs[self_idx].commitments[k],
                                   P521_PUBKEY_SIZE) != 0) {
            st = P521_ERR_VERIFY_FAILED;
            break;
        }
    }

cleanup:
    p521_scalar_clear(&ak);
    p521_point_free(Ck);
    dkg_free_pts(row_pts, secret->threshold);
    if (st == P521_OK && collect) {
        *c_sum_out = c_sum;
        *vss_eval_out = vss_eval;
    } else {
        dkg_free_pts(c_sum, secret->threshold);
        dkg_free_pts(vss_eval, n_r1);
    }
    return st;
}

p521_status_t p521_frost_dkg_round2(p521_ctx_t *ctx,
                                    const p521_frost_dkg_secret_t *secret,
                                    const p521_frost_dkg_r1_pkg_t *r1_pkgs,
                                    size_t n_r1,
                                    p521_frost_dkg_r2_pkg_t *r2_out) {
    if (!r2_out) return P521_ERR_INVALID_ARG;

    p521_status_t st = dkg_validate_r1_set(ctx, secret, r1_pkgs, n_r1, NULL, NULL);
    if (st != P521_OK) return st;

    memset(r2_out, 0, n_r1 * sizeof(*r2_out));

    p521_scalar_t val;
    memset(&val, 0, sizeof(val));

    for (size_t i = 0; i < n_r1; ++i) {
        /* Evaluate f_self(peer_id) only after all R1 packages passed verification */
        st = eval_poly(ctx, &val, secret->coeffs, secret->threshold, r1_pkgs[i].id);
        if (st != P521_OK) break;
        r2_out[i].sender_id = secret->id;
        r2_out[i].receiver_id = r1_pkgs[i].id;
        st = p521_scalar_to_bytes(ctx, r2_out[i].share, &val);
        if (st != P521_OK) break;
    }

    if (st != P521_OK) {
        p521_backend_memzero(r2_out, n_r1 * sizeof(*r2_out));
    }
    p521_scalar_clear(&val);
    return st;
}

p521_status_t p521_frost_dkg_finalize(p521_ctx_t *ctx,
                                      const p521_frost_dkg_secret_t *secret,
                                      const p521_frost_dkg_r1_pkg_t *r1_pkgs,
                                      size_t n_r1,
                                      const p521_frost_dkg_r2_pkg_t *r2_received,
                                      size_t n_r2,
                                      p521_frost_key_share_t *key_share_out,
                                      p521_frost_pub_share_t *pub_shares_out) {
    if (!r2_received || !key_share_out) return P521_ERR_INVALID_ARG;

    p521_point_t **c_sum = NULL;
    p521_point_t **vss_eval = NULL;
    p521_status_t st = dkg_validate_r1_set(ctx, secret, r1_pkgs, n_r1, &c_sum, &vss_eval);
    if (st != P521_OK) return st;
    if (n_r2 != secret->max_signers) {
        dkg_free_pts(c_sum, secret->threshold);
        dkg_free_pts(vss_eval, n_r1);
        return P521_ERR_INVALID_ARG;
    }

    /* Reject malformed or duplicate sender_ids in r2_received in O(n log n) */
    id_idx_pair_t *r2_map = calloc(n_r2, sizeof(*r2_map));
    if (!r2_map) {
        dkg_free_pts(c_sum, secret->threshold);
        dkg_free_pts(vss_eval, n_r1);
        return P521_ERR_ALLOC;
    }
    for (size_t j = 0; j < n_r2; ++j) {
        if (r2_received[j].sender_id == 0 || r2_received[j].receiver_id != secret->id) {
            free(r2_map);
            dkg_free_pts(c_sum, secret->threshold);
            dkg_free_pts(vss_eval, n_r1);
            return P521_ERR_INVALID_ARG;
        }
        r2_map[j].id = r2_received[j].sender_id;
        r2_map[j].idx = j;
    }
    qsort(r2_map, n_r2, sizeof(*r2_map), cmp_id_idx_pair);
    for (size_t j = 1; j < n_r2; ++j) {
        if (r2_map[j].id == r2_map[j - 1U].id) {
            free(r2_map);
            dkg_free_pts(c_sum, secret->threshold);
            dkg_free_pts(vss_eval, n_r1);
            return P521_ERR_DUPLICATE_ID;
        }
    }

    p521_scalar_t s_acc, s_ij, s_self;
    memset(&s_acc, 0, sizeof(s_acc));
    memset(&s_ij, 0, sizeof(s_ij));
    memset(&s_self, 0, sizeof(s_self));
    p521_point_t *Y   = p521_point_new(ctx);
    p521_point_t *lhs = p521_point_new(ctx);
    p521_point_t *Yi  = p521_point_new(ctx);
    uint8_t self_share_bytes[P521_SCALAR_SIZE];

    if (!Y || !lhs || !Yi) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if ((st = p521_scalar_from_u64(&s_acc, 0)) != P521_OK ||
        (st = p521_point_set_infinity(ctx, Y)) != P521_OK) {
        goto cleanup;
    }

    /* Verify each received Round 2 share against pre-evaluated vss_eval[i] */
    for (size_t i = 0; i < n_r1; ++i) {
        /* Find matching Round 2 share from r1_pkgs[i].id -> secret->id via binary search */
        size_t r2_idx = 0;
        if (!find_id_idx_sorted(r2_map, n_r2, r1_pkgs[i].id, &r2_idx)) {
            st = P521_ERR_INVALID_ARG;
            goto cleanup;
        }
        const p521_frost_dkg_r2_pkg_t *pkg = &r2_received[r2_idx];

        if (r1_pkgs[i].id == secret->id) {
            /* Compute self-share directly from secret->coeffs and verify r2_received matches */
            if ((st = eval_poly(ctx, &s_self, secret->coeffs, secret->threshold, secret->id)) != P521_OK ||
                (st = p521_scalar_to_bytes(ctx, self_share_bytes, &s_self)) != P521_OK) {
                goto cleanup;
            }
            if (p521_backend_ct_memcmp(pkg->share, self_share_bytes, P521_SCALAR_SIZE) != 0) {
                st = P521_ERR_VERIFY_FAILED;
                goto cleanup;
            }
            st = p521_scalar_copy(&s_ij, &s_self);
            if (st != P521_OK) goto cleanup;
        } else {
            if ((st = p521_scalar_from_bytes(ctx, &s_ij, pkg->share)) != P521_OK ||
                (st = p521_point_mul_gen(ctx, lhs, &s_ij)) != P521_OK) {
                goto cleanup;
            }
            if (!p521_point_equal(ctx, lhs, vss_eval[i])) {
                st = P521_ERR_VERIFY_FAILED;
                goto cleanup;
            }
        }

        st = p521_scalar_add(ctx, &s_acc, &s_acc, &s_ij);
        if (st != P521_OK) goto cleanup;
    }

    if ((st = p521_point_copy(Y, c_sum[0])) != P521_OK) goto cleanup;
    if (p521_point_is_infinity(ctx, Y) || p521_scalar_is_zero(&s_acc)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }

    /* Compute and validate every participant's public verifying share in O(n * t) */
    memset(key_share_out, 0, sizeof(*key_share_out));
    key_share_out->id = secret->id;
    key_share_out->threshold = secret->threshold;
    key_share_out->max_signers = secret->max_signers;

    if ((st = p521_scalar_to_bytes(ctx, key_share_out->secret_share, &s_acc)) != P521_OK ||
        (st = p521_point_mul_gen(ctx, lhs, &s_acc)) != P521_OK) {
        p521_backend_memzero(key_share_out, sizeof(*key_share_out));
        goto cleanup;
    }

    if (pub_shares_out) {
        memset(pub_shares_out, 0, n_r1 * sizeof(*pub_shares_out));
        size_t n_batch = n_r1 + 2U;
        p521_point_t **pub_pts = calloc(n_batch, sizeof(*pub_pts));
        uint8_t **pub_outs = calloc(n_batch, sizeof(*pub_outs));
        if (!pub_pts || !pub_outs) {
            free(pub_pts);
            free(pub_outs);
            p521_backend_memzero(key_share_out, sizeof(*key_share_out));
            st = P521_ERR_ALLOC;
            goto cleanup;
        }
        for (size_t m = 0; m < n_r1; ++m) {
            pub_pts[m] = p521_point_new(ctx);
            if (!pub_pts[m]) {
                st = P521_ERR_ALLOC;
                break;
            }
            uint32_t pid = r1_pkgs[m].id;
            st = eval_vss_points(ctx, pub_pts[m], c_sum, secret->threshold, pid);
            if (st != P521_OK) break;
            if (p521_point_is_infinity(ctx, pub_pts[m])) {
                st = P521_ERR_INVALID_KEY;
                break;
            }
            pub_shares_out[m].id = pid;
            pub_outs[m] = pub_shares_out[m].public_share;
        }
        if (st == P521_OK) {
            pub_pts[n_r1] = lhs;
            pub_outs[n_r1] = key_share_out->public_share;
            pub_pts[n_r1 + 1U] = Y;
            pub_outs[n_r1 + 1U] = key_share_out->group_pubkey;
            st = p521_points_to_compressed_batch(ctx, pub_outs, pub_pts, n_batch);
        }
        for (size_t m = 0; m < n_r1; ++m) p521_point_free(pub_pts[m]);
        free(pub_pts);
        free(pub_outs);
        if (st != P521_OK) {
            p521_backend_memzero(key_share_out, sizeof(*key_share_out));
            goto cleanup;
        }
    } else {
        for (size_t m = 0; m < n_r1; ++m) {
            uint32_t pid = r1_pkgs[m].id;
            st = eval_vss_points(ctx, Yi, c_sum, secret->threshold, pid);
            if (st != P521_OK) {
                p521_backend_memzero(key_share_out, sizeof(*key_share_out));
                goto cleanup;
            }
            if (p521_point_is_infinity(ctx, Yi)) {
                p521_backend_memzero(key_share_out, sizeof(*key_share_out));
                st = P521_ERR_INVALID_KEY;
                goto cleanup;
            }
        }
        p521_point_t *fin_pts[2] = { lhs, Y };
        uint8_t *fin_outs[2] = { key_share_out->public_share, key_share_out->group_pubkey };
        st = p521_points_to_compressed_batch(ctx, fin_outs, fin_pts, 2U);
        if (st != P521_OK) {
            p521_backend_memzero(key_share_out, sizeof(*key_share_out));
            goto cleanup;
        }
    }

    st = P521_OK;

cleanup:
    if (st != P521_OK && pub_shares_out) {
        p521_backend_memzero(pub_shares_out, n_r1 * sizeof(*pub_shares_out));
    }
    free(r2_map);
    dkg_free_pts(c_sum, secret->threshold);
    dkg_free_pts(vss_eval, n_r1);
    p521_backend_memzero(self_share_bytes, sizeof(self_share_bytes));
    p521_scalar_clear(&s_acc);
    p521_scalar_clear(&s_ij);
    p521_scalar_clear(&s_self);
    p521_point_free(Y);
    p521_point_free(lhs);
    p521_point_free(Yi);
    return st;
}

/* ============================================================================
 * FROST 2-Round Signing
 * ============================================================================ */

p521_status_t p521_frost_check_roster(const p521_frost_roster_t *roster) {
    if (!roster || !roster->signers || roster->n_signers == 0 ||
        roster->n_signers > P521_FROST_MAX_PARTICIPANTS) {
        return P521_ERR_INVALID_ARG;
    }
    if (roster->coordinator_profile != P521_FROST_PROFILE_ID) return P521_ERR_PROFILE_MISMATCH;
    uint32_t prev = 0;
    for (size_t i = 0; i < roster->n_signers; ++i) {
        const p521_frost_signer_t *signer = &roster->signers[i];
        if (signer->profile != P521_FROST_PROFILE_ID) return P521_ERR_PROFILE_MISMATCH;
        if (signer->id == 0 || signer->id < prev) return P521_ERR_INVALID_ARG;
        if (signer->id == prev) return P521_ERR_DUPLICATE_ID;
        prev = signer->id;
    }
    return P521_OK;
}

static p521_status_t frost_nonce_preflight(
    p521_ctx_t *ctx,
    p521_frost_secnonce_t *secnonce_out,
    p521_frost_commitment_t *commitment_out,
    const p521_frost_key_share_t *key_share,
    const p521_frost_roster_t *roster) {
    if (secnonce_out) p521_backend_memzero(secnonce_out, sizeof(*secnonce_out));
    if (commitment_out) memset(commitment_out, 0, sizeof(*commitment_out));
    if (!ctx || !secnonce_out || !commitment_out || !key_share ||
        key_share->id == 0 || key_share->threshold == 0 ||
        key_share->threshold > key_share->max_signers ||
        key_share->max_signers > P521_FROST_MAX_PARTICIPANTS) {
        return P521_ERR_INVALID_ARG;
    }
    p521_status_t st = p521_frost_check_roster(roster);
    if (st != P521_OK) return st;
    if (roster->n_signers < key_share->threshold || roster->n_signers > key_share->max_signers) {
        return P521_ERR_THRESHOLD;
    }
    for (size_t i = 0; i < roster->n_signers; ++i) {
        if (roster->signers[i].id == key_share->id) return P521_OK;
    }
    return P521_ERR_ROSTER_MISMATCH;
}

static p521_status_t frost_nonce_gen_core(
    p521_ctx_t *ctx,
    p521_frost_secnonce_t *secnonce_out,
    p521_frost_commitment_t *commitment_out,
    const p521_frost_key_share_t *key_share,
    const p521_frost_roster_t *roster,
    const uint8_t rand32[P521_AUX_RAND_SIZE]) {
    if (p521_seckey_verify(ctx, key_share->secret_share) != P521_OK) {
        return P521_ERR_INVALID_KEY;
    }
    p521_status_t st = p521_pubkey_verify(ctx, key_share->group_pubkey);
    if (st != P521_OK) return st;

    p521_scalar_t k[2];
    memset(k, 0, sizeof(k));
    p521_point_t *P[2] = { p521_point_new(ctx), p521_point_new(ctx) };
    if (!P[0] || !P[1]) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    for (uint8_t idx = 0; idx < 2; ++idx) {
        p521_tagged_wide_ctx_t h;
        p521_tagged_wide_init(&h, "P521Schnorr/FROST/nonce");
        p521_tagged_wide_update(&h, rand32, P521_AUX_RAND_SIZE);
        p521_tagged_wide_update(&h, key_share->secret_share, P521_SCALAR_SIZE);
        p521_tagged_wide_update_u8(&h, idx);
        st = p521_tagged_wide_final_scalar(ctx, &h, &k[idx]);
        if (st != P521_OK) goto cleanup;

        if (p521_scalar_is_zero(&k[idx])) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }
        st = p521_point_mul_gen(ctx, P[idx], &k[idx]);
        if (st != P521_OK) goto cleanup;
    }

    {
        uint8_t *cm_outs[2] = { commitment_out->hiding, commitment_out->binding };
        if ((st = p521_scalar_to_bytes(ctx, secnonce_out->hiding, &k[0])) != P521_OK ||
            (st = p521_scalar_to_bytes(ctx, secnonce_out->binding, &k[1])) != P521_OK ||
            (st = p521_points_to_compressed_batch(ctx, cm_outs, P, 2U)) != P521_OK) {
            goto cleanup;
        }
    }

    st = frost_roster_hash(secnonce_out->roster_hash, key_share->group_pubkey,
                           roster->signers, NULL, roster->n_signers);
    if (st != P521_OK) goto cleanup;
    memcpy(secnonce_out->hiding_pub, commitment_out->hiding, P521_PUBKEY_SIZE);
    memcpy(secnonce_out->binding_pub, commitment_out->binding, P521_PUBKEY_SIZE);
    secnonce_out->id = key_share->id;
    secnonce_out->magic = P521_FROST_SECNONCE_MAGIC;
    commitment_out->profile = P521_FROST_PROFILE_ID;
    commitment_out->id = key_share->id;
    st = P521_OK;

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(secnonce_out, sizeof(*secnonce_out));
        p521_backend_memzero(commitment_out, sizeof(*commitment_out));
    }
    p521_scalar_clear(&k[0]);
    p521_scalar_clear(&k[1]);
    p521_point_free(P[0]);
    p521_point_free(P[1]);
    return st;
}

#if defined(P521_INTERNAL_TESTING)
p521_status_t p521_frost_nonce_gen_internal_det(
    p521_ctx_t *ctx,
    p521_frost_secnonce_t *secnonce_out,
    p521_frost_commitment_t *commitment_out,
    const p521_frost_key_share_t *key_share,
    const p521_frost_roster_t *roster,
    const uint8_t rand32[P521_AUX_RAND_SIZE]) {
    p521_status_t st = frost_nonce_preflight(ctx, secnonce_out, commitment_out, key_share, roster);
    if (st != P521_OK) return st;
    if (!rand32) return P521_ERR_INVALID_ARG;
    return frost_nonce_gen_core(ctx, secnonce_out, commitment_out, key_share, roster, rand32);
}
#endif

p521_status_t p521_frost_nonce_gen(p521_ctx_t *ctx,
                                   p521_frost_secnonce_t *secnonce_out,
                                   p521_frost_commitment_t *commitment_out,
                                   const p521_frost_key_share_t *key_share,
                                   const p521_frost_roster_t *roster,
                                   const uint8_t aux_rand[P521_AUX_RAND_SIZE]) {
    p521_status_t st = frost_nonce_preflight(ctx, secnonce_out, commitment_out, key_share, roster);
    if (st != P521_OK) return st;

    uint8_t rand_buf[P521_AUX_RAND_SIZE];
    st = p521_backend_rand_bytes(rand_buf, sizeof(rand_buf));
    if (st != P521_OK) {
        p521_backend_memzero(rand_buf, sizeof(rand_buf));
        return st;
    }
    if (aux_rand) {
        for (size_t i = 0; i < P521_AUX_RAND_SIZE; ++i) {
            rand_buf[i] ^= aux_rand[i];
        }
    }

    st = frost_nonce_gen_core(ctx, secnonce_out, commitment_out,
                              key_share, roster, rand_buf);
    p521_backend_memzero(rand_buf, sizeof(rand_buf));
    return st;
}

static p521_status_t frost_verify_share_prepared(p521_ctx_t *ctx,
                                                 const p521_frost_sig_share_t *sig_share,
                                                 const p521_frost_pub_share_t *pub_share,
                                                 const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                                 const frost_prepared_session_t *sess) {
    size_t my_idx = sess->n;
    if (!find_commitment_sorted(sess->sorted, sess->n, sig_share->id, &my_idx)) {
        return P521_ERR_VERIFY_FAILED;
    }

    p521_status_t st = P521_ERR_VERIFY_FAILED;
    p521_scalar_t lambda, z_i, lc, rho_eff, one;
    memset(&lambda, 0, sizeof(lambda));
    memset(&z_i, 0, sizeof(z_i));
    memset(&lc, 0, sizeof(lc));
    memset(&rho_eff, 0, sizeof(rho_eff));
    memset(&one, 0, sizeof(one));
    p521_point_t *Di_eff = p521_point_new(ctx);
    p521_point_t *Yi     = p521_point_new(ctx);
    p521_point_t *chk    = p521_point_new(ctx);

    if (!Di_eff || !Yi || !chk) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if (p521_scalar_from_bytes(ctx, &z_i, sig_share->share) != P521_OK ||
        p521_point_from_compressed(ctx, Yi, pub_share->public_share) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    st = compute_lagrange(ctx, &lambda, sig_share->id, sess->sorted, sess->n);
    if (st != P521_OK) goto cleanup;

    /* lc = -(g * lambda_i * c) mod n */
    st = p521_scalar_mul(ctx, &lc, &lambda, &sess->c);
    if (st != P521_OK) goto cleanup;
    if (group_pubkey[0] != 0x03U) {
        st = p521_scalar_neg(ctx, &lc, &lc);
        if (st != P521_OK) goto cleanup;
    }

    /*
     * Single combined check:
     *   z_i*G + lc*Yi + (-g_R*rho_i)*Ei + (-g_R)*Di == O
     * where g_R = -1 if sess->r_odd else +1.
     */
    st = p521_point_copy(Di_eff, sess->Di[my_idx]);
    if (st != P521_OK) goto cleanup;
    rho_eff = sess->rhos[my_idx];
    if (!sess->r_odd) {
        if ((st = p521_point_neg(ctx, Di_eff, Di_eff)) != P521_OK ||
            (st = p521_scalar_neg(ctx, &rho_eff, &rho_eff)) != P521_OK) {
            goto cleanup;
        }
    }
    p521_scalar_from_u64(&one, 1);

    p521_scalar_t msm_s[3] = { lc, rho_eff, one };
    p521_point_t *msm_p[3] = { Yi, sess->Ei[my_idx], Di_eff };
    st = p521_point_msm(ctx, chk, &z_i, 3U, msm_s, msm_p);
    if (st != P521_OK) goto cleanup;

    st = p521_point_is_infinity(ctx, chk) ? P521_OK : P521_ERR_VERIFY_FAILED;

cleanup:
    p521_scalar_clear(&lambda);
    p521_scalar_clear(&z_i);
    p521_scalar_clear(&lc);
    p521_scalar_clear(&rho_eff);
    p521_scalar_clear(&one);
    p521_point_free(Di_eff);
    p521_point_free(Yi);
    p521_point_free(chk);
    return st;
}

static p521_status_t frost_sign_share_core(p521_ctx_t *ctx,
                                           p521_frost_sig_share_t *sig_share_out,
                                           p521_frost_secnonce_t *secnonce,
                                           const p521_frost_key_share_t *key_share,
                                           const p521_frost_commitment_t *commitments,
                                           size_t n_commitments,
                                           const uint8_t *msg, size_t msg_len,
                                           int verify) {
    if (!secnonce) {
        return P521_ERR_INVALID_ARG;
    }
    if (secnonce->magic != P521_FROST_SECNONCE_MAGIC) {
        p521_backend_memzero(secnonce, sizeof(*secnonce));
        return P521_ERR_NONCE_REUSED;
    }

    /* Copy secnonce locally and IMMEDIATELY wipe caller's copy unconditionally */
    p521_frost_secnonce_t local_sn;
    memcpy(&local_sn, secnonce, sizeof(local_sn));
    p521_backend_memzero(secnonce, sizeof(*secnonce));

    if (!ctx || !sig_share_out || !key_share || !commitments ||
        (!msg && msg_len > 0) || key_share->id == 0 ||
        key_share->threshold == 0 ||
        key_share->threshold > key_share->max_signers ||
        key_share->max_signers > P521_FROST_MAX_PARTICIPANTS ||
        local_sn.id != key_share->id) {
        p521_backend_memzero(&local_sn, sizeof(local_sn));
        return P521_ERR_INVALID_ARG;
    }
    if (n_commitments < key_share->threshold || n_commitments > key_share->max_signers) {
        p521_backend_memzero(&local_sn, sizeof(local_sn));
        return P521_ERR_THRESHOLD;
    }

    memset(sig_share_out, 0, sizeof(*sig_share_out));

    p521_status_t st = P521_ERR_BACKEND;
    frost_prepared_session_t sess;
    memset(&sess, 0, sizeof(sess));

    p521_scalar_t lambda, d_i, e_i, s_i, z_i, tmp;
    memset(&lambda, 0, sizeof(lambda));
    memset(&d_i, 0, sizeof(d_i));
    memset(&e_i, 0, sizeof(e_i));
    memset(&s_i, 0, sizeof(s_i));
    memset(&z_i, 0, sizeof(z_i));
    memset(&tmp, 0, sizeof(tmp));

    st = frost_prepare_session(ctx, commitments, n_commitments, key_share->group_pubkey,
                               msg, msg_len, local_sn.roster_hash, &sess);
    if (st != P521_OK) goto cleanup;

    /* RFC 9591 §5.2: verify signer's own (D_i, E_i) appears unmodified in commitments */
    size_t my_idx = n_commitments;
    if (!find_commitment_sorted(sess.sorted, n_commitments, key_share->id, &my_idx) ||
        p521_backend_ct_memcmp(sess.sorted[my_idx].hiding, local_sn.hiding_pub, P521_PUBKEY_SIZE) != 0 ||
        p521_backend_ct_memcmp(sess.sorted[my_idx].binding, local_sn.binding_pub, P521_PUBKEY_SIZE) != 0) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    if ((st = compute_lagrange(ctx, &lambda, key_share->id, sess.sorted, n_commitments)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &d_i, local_sn.hiding)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &e_i, local_sn.binding)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, &s_i, key_share->secret_share)) != P521_OK) {
        goto cleanup;
    }
    if (p521_scalar_is_zero(&d_i) || p521_scalar_is_zero(&e_i) || p521_scalar_is_zero(&s_i)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }

    /* BIP340 parity adjustments */
    if (sess.r_odd) {
        if ((st = p521_scalar_neg(ctx, &d_i, &d_i)) != P521_OK ||
            (st = p521_scalar_neg(ctx, &e_i, &e_i)) != P521_OK) {
            goto cleanup;
        }
    }
    if (key_share->group_pubkey[0] == 0x03U) {
        if ((st = p521_scalar_neg(ctx, &s_i, &s_i)) != P521_OK) goto cleanup;
    }

    /* z_i = d_i + rho_i * e_i + lambda_i * s_i * c mod n */
    if ((st = p521_scalar_mul(ctx, &tmp, &sess.rhos[my_idx], &e_i)) != P521_OK ||
        (st = p521_scalar_add(ctx, &z_i, &d_i, &tmp)) != P521_OK ||
        (st = p521_scalar_mul(ctx, &tmp, &lambda, &s_i)) != P521_OK ||
        (st = p521_scalar_mul(ctx, &tmp, &tmp, &sess.c)) != P521_OK ||
        (st = p521_scalar_add(ctx, &z_i, &z_i, &tmp)) != P521_OK) {
        goto cleanup;
    }

    sig_share_out->profile = P521_FROST_PROFILE_ID;
    sig_share_out->id = key_share->id;
    st = p521_scalar_to_bytes(ctx, sig_share_out->share, &z_i);
    if (st != P521_OK) goto cleanup;

    if (verify) {
        p521_frost_pub_share_t self_ps;
        self_ps.id = key_share->id;
        memcpy(self_ps.public_share, key_share->public_share, P521_PUBKEY_SIZE);
        st = frost_verify_share_prepared(ctx, sig_share_out, &self_ps,
                                         key_share->group_pubkey, &sess);
    }

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(sig_share_out, sizeof(*sig_share_out));
    }
    p521_backend_memzero(&local_sn, sizeof(local_sn));
    frost_session_cleanup(&sess);
    p521_scalar_clear(&lambda);
    p521_scalar_clear(&d_i);
    p521_scalar_clear(&e_i);
    p521_scalar_clear(&s_i);
    p521_scalar_clear(&z_i);
    p521_scalar_clear(&tmp);
    return st;
}

p521_status_t p521_frost_sign_share(p521_ctx_t *ctx,
                                    p521_frost_sig_share_t *sig_share_out,
                                    p521_frost_secnonce_t *secnonce,
                                    const p521_frost_key_share_t *key_share,
                                    const p521_frost_commitment_t *commitments,
                                    size_t n_commitments,
                                    const uint8_t *msg, size_t msg_len) {
    return frost_sign_share_core(ctx, sig_share_out, secnonce, key_share, commitments,
                                 n_commitments, msg, msg_len, 0);
}

p521_status_t p521_frost_sign_share_and_verify(p521_ctx_t *ctx,
                                               p521_frost_sig_share_t *sig_share_out,
                                               p521_frost_secnonce_t *secnonce,
                                               const p521_frost_key_share_t *key_share,
                                               const p521_frost_commitment_t *commitments,
                                               size_t n_commitments,
                                               const uint8_t *msg, size_t msg_len) {
    return frost_sign_share_core(ctx, sig_share_out, secnonce, key_share, commitments,
                                 n_commitments, msg, msg_len, 1);
}

p521_status_t p521_frost_verify_share(p521_ctx_t *ctx,
                                      const p521_frost_sig_share_t *sig_share,
                                      const p521_frost_pub_share_t *pub_share,
                                      const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                      const p521_frost_commitment_t *commitments,
                                      size_t n_commitments,
                                      const uint8_t *msg, size_t msg_len) {
    if (!ctx || !sig_share || !pub_share || !group_pubkey || !commitments ||
        (!msg && msg_len > 0) || sig_share->id != pub_share->id) {
        return P521_ERR_INVALID_ARG;
    }

    if (sig_share->profile != P521_FROST_PROFILE_ID) return P521_ERR_PROFILE_MISMATCH;
    frost_prepared_session_t sess;
    p521_status_t st = frost_prepare_session(ctx, commitments, n_commitments, group_pubkey,
                                             msg, msg_len, NULL, &sess);
    if (st != P521_OK) return st;

    st = frost_verify_share_prepared(ctx, sig_share, pub_share, group_pubkey, &sess);
    frost_session_cleanup(&sess);
    return st;
}

p521_status_t p521_frost_aggregate(p521_ctx_t *ctx,
                                   uint8_t sig_out[P521_SIG_SIZE],
                                   const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                   const p521_frost_commitment_t *commitments,
                                   size_t n_commitments,
                                   const p521_frost_sig_share_t *sig_shares,
                                   size_t n_shares,
                                   const p521_frost_pub_share_t *pub_shares,
                                   const uint8_t *msg, size_t msg_len) {
    if (!ctx || !sig_out || !group_pubkey || !commitments || !sig_shares ||
        n_commitments == 0 || n_shares != n_commitments || (!msg && msg_len > 0)) {
        return P521_ERR_INVALID_ARG;
    }

    p521_status_t st = P521_ERR_BACKEND;
    frost_prepared_session_t sess;
    memset(&sess, 0, sizeof(sess));

    p521_scalar_t z_acc, z_i, g_sum;
    memset(&z_acc, 0, sizeof(z_acc));
    memset(&z_i, 0, sizeof(z_i));
    memset(&g_sum, 0, sizeof(g_sum));

    p521_point_t *Y_even = p521_point_new(ctx);
    p521_point_t *R_chk  = p521_point_new(ctx);

    /* Checked mode folds the final aggregate equation (sess.R, sess.group_pt) into the batch MSM */
    size_t n_msm = 3U * n_shares + 2U;
    p521_scalar_t *msm_s = NULL;
    p521_point_t **msm_p = NULL;
    p521_point_t **Yi_pts = NULL;
    p521_scalar_t *lambdas = NULL;
    id_idx_pair_t *share_ids = NULL;
    id_idx_pair_t *pub_map = NULL;
    uint8_t *w_stream = NULL;

    if (!Y_even || !R_chk) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = frost_prepare_session(ctx, commitments, n_commitments, group_pubkey,
                               msg, msg_len, NULL, &sess);
    if (st != P521_OK) goto cleanup;

    p521_scalar_from_u64(&z_acc, 0);

    share_ids = calloc(n_shares, sizeof(*share_ids));
    if (!share_ids) { st = P521_ERR_ALLOC; goto cleanup; }
    for (size_t i = 0; i < n_shares; ++i) {
        if (sig_shares[i].profile != P521_FROST_PROFILE_ID) {
            st = P521_ERR_PROFILE_MISMATCH;
            goto cleanup;
        }
        share_ids[i].id = sig_shares[i].id;
        share_ids[i].idx = i;
    }
    qsort(share_ids, n_shares, sizeof(*share_ids), cmp_id_idx_pair);
    for (size_t i = 1; i < n_shares; ++i) {
        if (share_ids[i].id == share_ids[i - 1U].id) {
            st = P521_ERR_DUPLICATE_ID;
            goto cleanup;
        }
    }

    if (pub_shares) {
        msm_s = calloc(n_msm, sizeof(*msm_s));
        msm_p = calloc(n_msm, sizeof(*msm_p));
        Yi_pts = calloc(n_shares, sizeof(*Yi_pts));
        lambdas = calloc(n_shares, sizeof(*lambdas));
        pub_map = calloc(n_shares, sizeof(*pub_map));
        /* Draw n_shares 256-bit weights: (n_shares - 1) for shares i>=1, plus 1 for aggregate eq */
        w_stream = calloc(n_shares, 32U);
        if (!msm_s || !msm_p || !Yi_pts || !lambdas || !pub_map || !w_stream) {
            st = P521_ERR_ALLOC;
            goto cleanup;
        }
        for (size_t i = 0; i < n_shares; ++i) {
            Yi_pts[i] = p521_point_new(ctx);
            if (!Yi_pts[i]) { st = P521_ERR_ALLOC; goto cleanup; }
            pub_map[i].id = pub_shares[i].id;
            pub_map[i].idx = i;
        }
        qsort(pub_map, n_shares, sizeof(*pub_map), cmp_id_idx_pair);
        for (size_t i = 1; i < n_shares; ++i) {
            if (pub_map[i].id == pub_map[i - 1U].id) {
                st = P521_ERR_DUPLICATE_ID;
                goto cleanup;
            }
        }
        st = compute_all_lagrange(ctx, lambdas, sess.sorted, sess.n);
        if (st != P521_OK) goto cleanup;

        uint8_t seed[32];
        st = p521_backend_rand_bytes(seed, sizeof(seed));
        if (st != P521_OK) goto cleanup;
        st = p521_sha512_expand(seed, sizeof(seed), w_stream, n_shares * 32U);
        p521_backend_memzero(seed, sizeof(seed));
        if (st != P521_OK) goto cleanup;
    }

    p521_scalar_from_u64(&g_sum, 0);

    /* Ensure every commitment ID has a matching share (O(n log n) via binary search) */
    for (size_t i = 0; i < n_shares; ++i) {
        size_t s_idx = n_commitments;
        if (!find_commitment_sorted(sess.sorted, n_commitments, sig_shares[i].id, &s_idx)) {
            st = P521_ERR_INVALID_ARG;
            goto cleanup;
        }

        st = p521_scalar_from_bytes(ctx, &z_i, sig_shares[i].share);
        if (st != P521_OK) {
            st = P521_ERR_VERIFY_FAILED;
            goto cleanup;
        }
        st = p521_scalar_add(ctx, &z_acc, &z_acc, &z_i);
        if (st != P521_OK) goto cleanup;

        if (pub_shares) {
            size_t pub_idx = 0;
            if (!find_id_idx_sorted(pub_map, n_shares, sig_shares[i].id, &pub_idx)) {
                st = P521_ERR_INVALID_ARG;
                goto cleanup;
            }
            const p521_frost_pub_share_t *ps = &pub_shares[pub_idx];
            if (p521_point_from_compressed(ctx, Yi_pts[i], ps->public_share) != P521_OK) {
                st = P521_ERR_VERIFY_FAILED;
                goto cleanup;
            }

            p521_scalar_t w_i, tmp;
            if (i == 0) {
                p521_scalar_from_u64(&w_i, 1);
            } else {
                st = p521_scalar_from_wide_bytes(ctx, &w_i, w_stream + (i - 1U) * 32U, 32U);
                if (st != P521_OK) goto cleanup;
                if (p521_scalar_is_zero(&w_i)) p521_scalar_from_u64(&w_i, 1);
            }

            /* g_sum += w_i * z_i */
            p521_scalar_mul(ctx, &tmp, &w_i, &z_i);
            p521_scalar_add(ctx, &g_sum, &g_sum, &tmp);

            /* D and E scalars: (+w_i or -w_i) and (+w_i*rho or -w_i*rho) */
            p521_scalar_t w_r = w_i;
            if (sess.r_odd) p521_scalar_neg(ctx, &w_r, &w_r);
            msm_s[3U * i] = w_r;
            msm_p[3U * i] = sess.Di[s_idx];

            p521_scalar_mul(ctx, &msm_s[3U * i + 1U], &w_r, &sess.rhos[s_idx]);
            msm_p[3U * i + 1U] = sess.Ei[s_idx];

            /* Y scalar: (+/- w_i * lambdas[s_idx] * c) */
            p521_scalar_mul(ctx, &tmp, &w_i, &lambdas[s_idx]);
            p521_scalar_mul(ctx, &tmp, &tmp, &sess.c);
            if (group_pubkey[0] == 0x03U) {
                p521_scalar_neg(ctx, &tmp, &tmp);
            }
            msm_s[3U * i + 2U] = tmp;
            msm_p[3U * i + 2U] = Yi_pts[i];
        }
    }

    if (pub_shares) {
        /* Fold final aggregate equation (-w_agg * z_acc)*G + (w_agg * g_R)*R + (w_agg * g * c)*Y == O */
        p521_scalar_t w_agg, tmp, w_r;
        st = p521_scalar_from_wide_bytes(ctx, &w_agg, w_stream + (n_shares - 1U) * 32U, 32U);
        if (st != P521_OK) goto cleanup;
        if (p521_scalar_is_zero(&w_agg)) p521_scalar_from_u64(&w_agg, 1);

        p521_scalar_mul(ctx, &tmp, &w_agg, &z_acc);
        p521_scalar_add(ctx, &g_sum, &g_sum, &tmp);

        w_r = w_agg;
        if (sess.r_odd) p521_scalar_neg(ctx, &w_r, &w_r);
        msm_s[3U * n_shares] = w_r;
        msm_p[3U * n_shares] = sess.R;

        p521_scalar_mul(ctx, &tmp, &w_agg, &sess.c);
        if (group_pubkey[0] == 0x03U) {
            p521_scalar_neg(ctx, &tmp, &tmp);
        }
        msm_s[3U * n_shares + 1U] = tmp;
        msm_p[3U * n_shares + 1U] = sess.group_pt;

        p521_scalar_neg(ctx, &g_sum, &g_sum);
        st = p521_point_msm(ctx, R_chk, &g_sum, n_msm, msm_s, msm_p);
        if (st != P521_OK) goto cleanup;
        if (!p521_point_is_infinity(ctx, R_chk)) {
            st = P521_ERR_VERIFY_FAILED;
            goto cleanup;
        }
    } else {
        /* Unchecked mode: verify aggregate equation reusing sess.group_pt & sess.R via Antipa Half-GCD */
        if (p521_point_copy(Y_even, sess.group_pt) != P521_OK ||
            (group_pubkey[0] == 0x03U && p521_point_neg(ctx, Y_even, Y_even) != P521_OK) ||
            p521_point_copy(R_chk, sess.R) != P521_OK ||
            (sess.r_odd && p521_point_neg(ctx, R_chk, R_chk) != P521_OK) ||
            !p521_point_verify_schnorr_eq(ctx, &z_acc, &sess.c, Y_even, R_chk)) {
            st = P521_ERR_VERIFY_FAILED;
            goto cleanup;
        }
    }

    memcpy(sig_out, sess.R_x, P521_XONLY_PUBKEY_SIZE);
    st = p521_scalar_to_bytes(ctx, sig_out + P521_XONLY_PUBKEY_SIZE, &z_acc);

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(sig_out, P521_SIG_SIZE);
    }
    frost_session_cleanup(&sess);
    p521_point_free(Y_even);
    p521_point_free(R_chk);
    if (Yi_pts) {
        for (size_t i = 0; i < n_shares; ++i) p521_point_free(Yi_pts[i]);
        free(Yi_pts);
    }
    free(msm_s);
    free(msm_p);
    free(lambdas);
    free(share_ids);
    free(pub_map);
    if (w_stream) {
        p521_backend_memzero(w_stream, n_shares * 32U);
        free(w_stream);
    }
    p521_scalar_clear(&z_acc);
    p521_scalar_clear(&z_i);
    p521_scalar_clear(&g_sum);
    return st;
}

/* ============================================================================
 * FROST Key & Public Share Tweaking (Plain & BIP340 X-Only)
 * ============================================================================ */

p521_status_t p521_frost_key_share_tweak_add(p521_ctx_t *ctx,
                                             p521_frost_key_share_t *out,
                                             const p521_frost_key_share_t *key_share,
                                             const uint8_t tweak[P521_SCALAR_SIZE],
                                             int is_xonly) {
    if (!ctx || !out || !key_share || !tweak) return P521_ERR_INVALID_ARG;
    if (key_share->id == 0U || key_share->threshold == 0U ||
        key_share->threshold > key_share->max_signers ||
        key_share->max_signers > P521_FROST_MAX_PARTICIPANTS) {
        return P521_ERR_INVALID_ARG;
    }

    p521_scalar_t s_i, t, s_out;
    memset(&s_i, 0, sizeof(s_i));
    memset(&t, 0, sizeof(t));
    memset(&s_out, 0, sizeof(s_out));

    p521_frost_key_share_t tmp;
    memset(&tmp, 0, sizeof(tmp));

    p521_point_t *Y = p521_point_new(ctx);
    p521_point_t *Yi = p521_point_new(ctx);
    p521_point_t *T = p521_point_new(ctx);
    p521_point_t *Y_out = p521_point_new(ctx);
    p521_point_t *Yi_out = p521_point_new(ctx);
    p521_status_t st = P521_ERR_ALLOC;

    if (!Y || !Yi || !T || !Y_out || !Yi_out) goto cleanup;

    st = p521_scalar_from_bytes(ctx, &s_i, key_share->secret_share);
    if (st != P521_OK || p521_scalar_is_zero(&s_i)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }
    st = p521_scalar_from_bytes(ctx, &t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }

    st = p521_point_from_compressed(ctx, Y, key_share->group_pubkey);
    if (st != P521_OK) goto cleanup;
    st = p521_point_from_compressed(ctx, Yi, key_share->public_share);
    if (st != P521_OK) goto cleanup;

    if (is_xonly && key_share->group_pubkey[0] == 0x03U) {
        if ((st = p521_scalar_neg(ctx, &s_i, &s_i)) != P521_OK ||
            (st = p521_point_neg(ctx, Y, Y)) != P521_OK ||
            (st = p521_point_neg(ctx, Yi, Yi)) != P521_OK) {
            goto cleanup;
        }
    }

    st = p521_scalar_add(ctx, &s_out, &s_i, &t);
    if (st != P521_OK) goto cleanup;
    if (p521_scalar_is_zero(&s_out)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }

    if ((st = p521_point_mul_gen(ctx, T, &t)) != P521_OK ||
        (st = p521_point_add(ctx, Y_out, Y, T)) != P521_OK ||
        (st = p521_point_add(ctx, Yi_out, Yi, T)) != P521_OK) {
        goto cleanup;
    }
    if (p521_point_is_infinity(ctx, Y_out) || p521_point_is_infinity(ctx, Yi_out)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }

    tmp.id = key_share->id;
    tmp.threshold = key_share->threshold;
    tmp.max_signers = key_share->max_signers;
    st = p521_scalar_to_bytes(ctx, tmp.secret_share, &s_out);
    if (st != P521_OK) goto cleanup;

    {
        uint8_t *pk_outs[2] = { tmp.group_pubkey, tmp.public_share };
        p521_point_t *pk_pts[2] = { Y_out, Yi_out };
        st = p521_points_to_compressed_batch(ctx, pk_outs, pk_pts, 2U);
        if (st != P521_OK) goto cleanup;
    }

    *out = tmp;
    st = P521_OK;

cleanup:
    p521_backend_memzero(&tmp, sizeof(tmp));
    p521_scalar_clear(&s_i);
    p521_scalar_clear(&t);
    p521_scalar_clear(&s_out);
    p521_point_free(Y);
    p521_point_free(Yi);
    p521_point_free(T);
    p521_point_free(Y_out);
    p521_point_free(Yi_out);
    return st;
}

p521_status_t p521_frost_pub_share_tweak_add(p521_ctx_t *ctx,
                                             p521_frost_pub_share_t *pub_share_out,
                                             uint8_t group_pubkey_out[P521_PUBKEY_SIZE],
                                             const p521_frost_pub_share_t *pub_share,
                                             const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                             const uint8_t tweak[P521_SCALAR_SIZE],
                                             int is_xonly) {
    if (!ctx || !pub_share_out || !pub_share || !group_pubkey || !tweak) {
        return P521_ERR_INVALID_ARG;
    }
    if (pub_share->id == 0U) return P521_ERR_INVALID_ARG;

    p521_scalar_t t;
    memset(&t, 0, sizeof(t));

    p521_frost_pub_share_t tmp_pub;
    uint8_t tmp_group[P521_PUBKEY_SIZE];
    memset(&tmp_pub, 0, sizeof(tmp_pub));
    memset(tmp_group, 0, sizeof(tmp_group));

    p521_point_t *Y = p521_point_new(ctx);
    p521_point_t *Yi = p521_point_new(ctx);
    p521_point_t *T = p521_point_new(ctx);
    p521_point_t *Y_out = p521_point_new(ctx);
    p521_point_t *Yi_out = p521_point_new(ctx);
    p521_status_t st = P521_ERR_ALLOC;

    if (!Y || !Yi || !T || !Y_out || !Yi_out) goto cleanup;

    st = p521_scalar_from_bytes(ctx, &t, tweak);
    if (st != P521_OK) {
        st = P521_ERR_INVALID_SCALAR;
        goto cleanup;
    }
    st = p521_point_from_compressed(ctx, Y, group_pubkey);
    if (st != P521_OK) goto cleanup;
    st = p521_point_from_compressed(ctx, Yi, pub_share->public_share);
    if (st != P521_OK) goto cleanup;

    if (is_xonly && group_pubkey[0] == 0x03U) {
        if ((st = p521_point_neg(ctx, Y, Y)) != P521_OK ||
            (st = p521_point_neg(ctx, Yi, Yi)) != P521_OK) {
            goto cleanup;
        }
    }

    if ((st = p521_point_mul_gen(ctx, T, &t)) != P521_OK ||
        (st = p521_point_add(ctx, Y_out, Y, T)) != P521_OK ||
        (st = p521_point_add(ctx, Yi_out, Yi, T)) != P521_OK) {
        goto cleanup;
    }
    if (p521_point_is_infinity(ctx, Y_out) || p521_point_is_infinity(ctx, Yi_out)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }

    tmp_pub.id = pub_share->id;
    if (group_pubkey_out) {
        uint8_t *pk_outs[2] = { tmp_group, tmp_pub.public_share };
        p521_point_t *pk_pts[2] = { Y_out, Yi_out };
        st = p521_points_to_compressed_batch(ctx, pk_outs, pk_pts, 2U);
        if (st != P521_OK) goto cleanup;
        memcpy(group_pubkey_out, tmp_group, P521_PUBKEY_SIZE);
    } else {
        st = p521_point_to_compressed(ctx, tmp_pub.public_share, Yi_out);
        if (st != P521_OK) goto cleanup;
    }

    *pub_share_out = tmp_pub;
    st = P521_OK;

cleanup:
    p521_scalar_clear(&t);
    p521_point_free(Y);
    p521_point_free(Yi);
    p521_point_free(T);
    p521_point_free(Y_out);
    p521_point_free(Yi_out);
    return st;
}
