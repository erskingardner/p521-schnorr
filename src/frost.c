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

/* Evaluate polynomial f(x) = sum_{k=0}^{t-1} coeffs[k] * x^k mod n (Horner) */
static p521_status_t eval_poly(p521_ctx_t *ctx,
                               p521_scalar_t *out,
                               const uint8_t *coeffs,
                               uint32_t threshold,
                               uint32_t x_id) {
    p521_scalar_t *x = p521_scalar_new();
    p521_scalar_t *c = p521_scalar_new();
    if (!x || !c) {
        p521_scalar_free(x);
        p521_scalar_free(c);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_scalar_from_u64(x, x_id);
    if (st == P521_OK) st = p521_scalar_from_u64(out, 0);

    for (uint32_t k = threshold; st == P521_OK && k > 0; --k) {
        st = p521_scalar_mul(ctx, out, out, x);
        if (st == P521_OK) {
            st = p521_scalar_from_bytes(ctx, c, coeffs + (size_t)(k - 1) * P521_SCALAR_SIZE);
        }
        if (st == P521_OK) {
            st = p521_scalar_add(ctx, out, out, c);
        }
    }

    p521_scalar_free(x);
    p521_scalar_free(c);
    return st;
}

/* Compute Feldman VSS evaluation: sum_{k=0}^{t-1} x^k * C_k (Horner) */
static p521_status_t eval_vss_commitments(p521_ctx_t *ctx,
                                          p521_point_t *out,
                                          const uint8_t (*commitments)[P521_PUBKEY_SIZE],
                                          uint32_t threshold,
                                          uint32_t x_id) {
    p521_scalar_t *x = p521_scalar_new();
    p521_point_t  *Ck = p521_point_new(ctx);
    if (!x || !Ck) {
        p521_scalar_free(x);
        p521_point_free(Ck);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_scalar_from_u64(x, x_id);
    if (st == P521_OK) st = p521_point_set_infinity(ctx, out);

    for (uint32_t k = threshold; st == P521_OK && k > 0; --k) {
        if (!p521_point_is_infinity(ctx, out)) {
            st = p521_point_mul(ctx, out, x, out);
        }
        if (st == P521_OK) {
            st = p521_point_from_compressed(ctx, Ck, commitments[k - 1]);
        }
        if (st == P521_OK) {
            st = p521_point_add(ctx, out, out, Ck);
        }
    }

    p521_scalar_free(x);
    p521_point_free(Ck);
    return st;
}

/* Compute Lagrange coefficient lambda_i for sorted participant IDs */
static p521_status_t compute_lagrange(p521_ctx_t *ctx,
                                      p521_scalar_t *lambda_out,
                                      uint32_t target_id,
                                      const p521_frost_commitment_t *sorted,
                                      size_t n) {
    p521_scalar_t *num = p521_scalar_new();
    p521_scalar_t *den = p521_scalar_new();
    p521_scalar_t *si  = p521_scalar_new();
    p521_scalar_t *sj  = p521_scalar_new();
    p521_scalar_t *diff = p521_scalar_new();
    p521_scalar_t *den_inv = p521_scalar_new();
    if (!num || !den || !si || !sj || !diff || !den_inv) {
        p521_scalar_free(num);
        p521_scalar_free(den);
        p521_scalar_free(si);
        p521_scalar_free(sj);
        p521_scalar_free(diff);
        p521_scalar_free(den_inv);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = p521_scalar_from_u64(num, 1);
    if (st == P521_OK) st = p521_scalar_from_u64(den, 1);
    if (st == P521_OK) st = p521_scalar_from_u64(si, target_id);

    int found = 0;
    for (size_t k = 0; st == P521_OK && k < n; ++k) {
        if (sorted[k].id == target_id) {
            found = 1;
            continue;
        }
        st = p521_scalar_from_u64(sj, sorted[k].id);
        if (st == P521_OK) st = p521_scalar_mul(ctx, num, num, sj);
        if (st == P521_OK) st = p521_scalar_sub(ctx, diff, sj, si);
        if (st == P521_OK) st = p521_scalar_mul(ctx, den, den, diff);
    }

    if (st == P521_OK && !found) {
        st = P521_ERR_INVALID_ARG;
    }
    if (st == P521_OK) st = p521_scalar_inv(ctx, den_inv, den);
    if (st == P521_OK) st = p521_scalar_mul(ctx, lambda_out, num, den_inv);

    p521_scalar_free(num);
    p521_scalar_free(den);
    p521_scalar_free(si);
    p521_scalar_free(sj);
    p521_scalar_free(diff);
    p521_scalar_free(den_inv);
    return st;
}

/* Compute binding factor rho_j = H("P521/FROST/rho", group_pk || be64(msg_len) || msg || B || be32(j)) */
static p521_status_t compute_binding_factor(p521_ctx_t *ctx,
                                            p521_scalar_t *rho_out,
                                            uint32_t id,
                                            const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                            const p521_frost_commitment_t *sorted,
                                            size_t n,
                                            const uint8_t *msg, size_t msg_len) {
    p521_tagged_ctx_t *h = p521_tagged_new("P521/FROST/rho");
    if (!h) return P521_ERR_ALLOC;

    p521_status_t st = p521_tagged_update(h, group_pubkey, P521_PUBKEY_SIZE);
    if (st == P521_OK) st = p521_tagged_update_u64_be(h, (uint64_t)msg_len);
    if (st == P521_OK && msg_len > 0) st = p521_tagged_update(h, msg, msg_len);
    for (size_t k = 0; st == P521_OK && k < n; ++k) {
        st = p521_tagged_update_u32_be(h, sorted[k].id);
        if (st == P521_OK) st = p521_tagged_update(h, sorted[k].hiding, P521_PUBKEY_SIZE);
        if (st == P521_OK) st = p521_tagged_update(h, sorted[k].binding, P521_PUBKEY_SIZE);
    }
    if (st == P521_OK) st = p521_tagged_update_u32_be(h, id);
    if (st == P521_OK) st = p521_tagged_final_scalar(ctx, h, rho_out);
    p521_tagged_free(h);
    return st;
}

/* Sort and validate commitments, compute group commitment R and challenge c */
static p521_status_t frost_prepare_session(p521_ctx_t *ctx,
                                           const p521_frost_commitment_t *commitments,
                                           size_t n_commitments,
                                           const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                           const uint8_t *msg, size_t msg_len,
                                           p521_frost_commitment_t **sorted_out,
                                           uint8_t R_x_out[P521_XONLY_PUBKEY_SIZE],
                                           int *r_odd_out,
                                           p521_scalar_t *challenge_out) {
    if (n_commitments == 0 || n_commitments > P521_FROST_MAX_PARTICIPANTS ||
        n_commitments > SIZE_MAX / sizeof(p521_frost_commitment_t)) {
        return P521_ERR_INVALID_ARG;
    }
    if (p521_pubkey_verify(ctx, group_pubkey) != P521_OK) return P521_ERR_INVALID_POINT;

    p521_frost_commitment_t *sorted = calloc(n_commitments, sizeof(*sorted));
    if (!sorted) return P521_ERR_ALLOC;
    memcpy(sorted, commitments, n_commitments * sizeof(*sorted));
    qsort(sorted, n_commitments, sizeof(*sorted), cmp_commitment_by_id);

    for (size_t i = 0; i < n_commitments; ++i) {
        if (sorted[i].id == 0) {
            free(sorted);
            return P521_ERR_INVALID_ARG;
        }
        if (i > 0 && sorted[i].id == sorted[i - 1].id) {
            free(sorted);
            return P521_ERR_DUPLICATE_ID;
        }
    }

    p521_status_t st = P521_ERR_BACKEND;
    p521_point_t  *R = p521_point_new(ctx);
    p521_point_t  *Di = p521_point_new(ctx);
    p521_point_t  *Ei = p521_point_new(ctx);
    p521_point_t  *term = p521_point_new(ctx);
    p521_scalar_t *rho = p521_scalar_new();
    p521_tagged_ctx_t *hc = NULL;

    if (!R || !Di || !Ei || !term || !rho) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = p521_point_set_infinity(ctx, R);
    if (st != P521_OK) goto cleanup;

    for (size_t i = 0; i < n_commitments; ++i) {
        if ((st = p521_point_from_compressed(ctx, Di, sorted[i].hiding)) != P521_OK ||
            (st = p521_point_from_compressed(ctx, Ei, sorted[i].binding)) != P521_OK ||
            (st = compute_binding_factor(ctx, rho, sorted[i].id, group_pubkey,
                                         sorted, n_commitments, msg, msg_len)) != P521_OK ||
            (st = p521_point_mul(ctx, term, rho, Ei)) != P521_OK ||
            (st = p521_point_add(ctx, term, Di, term)) != P521_OK ||
            (st = p521_point_add(ctx, R, R, term)) != P521_OK) {
            goto cleanup;
        }
    }

    if (p521_point_is_infinity(ctx, R)) {
        st = P521_ERR_INVALID_POINT;
        goto cleanup;
    }

    st = p521_point_to_xonly(ctx, R_x_out, r_odd_out, R);
    if (st != P521_OK) goto cleanup;

    hc = p521_tagged_new("P521/BIP340/challenge");
    if (!hc) { st = P521_ERR_ALLOC; goto cleanup; }
    if ((st = p521_tagged_update(hc, R_x_out, P521_XONLY_PUBKEY_SIZE)) != P521_OK ||
        (st = p521_tagged_update(hc, group_pubkey + 1, P521_XONLY_PUBKEY_SIZE)) != P521_OK ||
        (st = p521_tagged_update(hc, msg, msg_len)) != P521_OK ||
        (st = p521_tagged_final_scalar(ctx, hc, challenge_out)) != P521_OK) {
        goto cleanup;
    }

    *sorted_out = sorted;
    sorted = NULL;
    st = P521_OK;

cleanup:
    free(sorted);
    p521_tagged_free(hc);
    p521_point_free(R);
    p521_point_free(Di);
    p521_point_free(Ei);
    p521_point_free(term);
    p521_scalar_free(rho);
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
    p521_scalar_t *s = p521_scalar_new();
    p521_point_t  *P = p521_point_new(ctx);
    uint8_t group_pk[P521_PUBKEY_SIZE];

    if (!s || !P) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    /* Constant term a_0 */
    if (group_secret) {
        st = p521_scalar_from_bytes(ctx, s, group_secret);
        if (st != P521_OK || p521_scalar_is_zero(s)) {
            st = P521_ERR_INVALID_KEY;
            goto cleanup;
        }
    } else {
        st = p521_scalar_random(ctx, s);
        if (st != P521_OK) goto cleanup;
    }
    st = p521_scalar_to_bytes(ctx, coeffs, s);
    if (st != P521_OK) goto cleanup;

    st = p521_point_mul_gen(ctx, P, s);
    if (st != P521_OK) goto cleanup;
    st = p521_point_to_compressed(ctx, group_pk, P);
    if (st != P521_OK) goto cleanup;
    if (vss_commitments_out) {
        memcpy(vss_commitments_out[0], group_pk, P521_PUBKEY_SIZE);
    }

    /* Random higher coefficients a_1 .. a_{t-1} */
    for (uint32_t k = 1; k < threshold; ++k) {
        st = p521_scalar_random(ctx, s);
        if (st != P521_OK) goto cleanup;
        st = p521_scalar_to_bytes(ctx, coeffs + (size_t)k * P521_SCALAR_SIZE, s);
        if (st != P521_OK) goto cleanup;
        if (vss_commitments_out) {
            st = p521_point_mul_gen(ctx, P, s);
            if (st == P521_OK) st = p521_point_to_compressed(ctx, vss_commitments_out[k], P);
            if (st != P521_OK) goto cleanup;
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
        memcpy(sh->group_pubkey, group_pk, P521_PUBKEY_SIZE);

        st = eval_poly(ctx, s, coeffs, threshold, i);
        if (st != P521_OK) goto cleanup;
        if (p521_scalar_is_zero(s)) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }
        st = p521_scalar_to_bytes(ctx, sh->secret_share, s);
        if (st != P521_OK) goto cleanup;
        st = p521_point_mul_gen(ctx, P, s);
        if (st != P521_OK) goto cleanup;
        st = p521_point_to_compressed(ctx, sh->public_share, P);
        if (st != P521_OK) goto cleanup;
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
    p521_scalar_free(s);
    p521_point_free(P);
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
    p521_tagged_ctx_t *h = p521_tagged_new("P521/FROST/dkg_pop");
    if (!h) return P521_ERR_ALLOC;
    p521_status_t st = p521_tagged_update_u32_be(h, id);
    if (st == P521_OK) st = p521_tagged_update(h, C0, P521_PUBKEY_SIZE);
    if (st == P521_OK) st = p521_tagged_update(h, R, P521_PUBKEY_SIZE);
    if (st == P521_OK) st = p521_tagged_final_scalar(ctx, h, c_out);
    p521_tagged_free(h);
    return st;
}

static p521_status_t dkg_verify_pop(p521_ctx_t *ctx, const p521_frost_dkg_r1_pkg_t *pkg) {
    if (!pkg || pkg->id == 0 || pkg->threshold == 0 || !pkg->commitments) {
        return P521_ERR_INVALID_ARG;
    }
    p521_status_t st = P521_ERR_VERIFY_FAILED;
    p521_point_t  *C0 = p521_point_new(ctx);
    p521_point_t  *R  = p521_point_new(ctx);
    p521_point_t  *lhs = p521_point_new(ctx);
    p521_point_t  *rhs = p521_point_new(ctx);
    p521_point_t  *term = p521_point_new(ctx);
    p521_scalar_t *z  = p521_scalar_new();
    p521_scalar_t *c  = p521_scalar_new();

    if (!C0 || !R || !lhs || !rhs || !term || !z || !c) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if (p521_point_from_compressed(ctx, C0, pkg->commitments[0]) != P521_OK ||
        p521_point_from_compressed(ctx, R, pkg->pop_R) != P521_OK ||
        p521_scalar_from_bytes(ctx, z, pkg->pop_z) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    if (dkg_pop_challenge(ctx, c, pkg->id, pkg->commitments[0], pkg->pop_R) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    /* Check z*G == R + c*C0 */
    if (p521_point_mul_gen(ctx, lhs, z) != P521_OK ||
        p521_point_mul(ctx, term, c, C0) != P521_OK ||
        p521_point_add(ctx, rhs, R, term) != P521_OK) {
        st = P521_ERR_BACKEND;
        goto cleanup;
    }

    st = p521_point_equal(ctx, lhs, rhs) ? P521_OK : P521_ERR_VERIFY_FAILED;

cleanup:
    p521_point_free(C0);
    p521_point_free(R);
    p521_point_free(lhs);
    p521_point_free(rhs);
    p521_point_free(term);
    p521_scalar_free(z);
    p521_scalar_free(c);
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
    if (!coeffs || !commits) {
        free(coeffs);
        free(commits);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = P521_ERR_BACKEND;
    p521_scalar_t *a0 = p521_scalar_new();
    p521_scalar_t *ak = p521_scalar_new();
    p521_scalar_t *k_pop = p521_scalar_new();
    p521_scalar_t *c_pop = p521_scalar_new();
    p521_scalar_t *z_pop = p521_scalar_new();
    p521_point_t  *P = p521_point_new(ctx);

    if (!a0 || !ak || !k_pop || !c_pop || !z_pop || !P) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    for (uint32_t k = 0; k < threshold; ++k) {
        st = p521_scalar_random(ctx, ak);
        if (st != P521_OK) goto cleanup;
        if (k == 0) {
            st = p521_scalar_copy(a0, ak);
            if (st != P521_OK) goto cleanup;
        }
        st = p521_scalar_to_bytes(ctx, coeffs + (size_t)k * P521_SCALAR_SIZE, ak);
        if (st != P521_OK) goto cleanup;
        st = p521_point_mul_gen(ctx, P, ak);
        if (st != P521_OK) goto cleanup;
        st = p521_point_to_compressed(ctx, commits[k], P);
        if (st != P521_OK) goto cleanup;
    }

    /* Proof of knowledge of a0 */
    if ((st = p521_scalar_random(ctx, k_pop)) != P521_OK ||
        (st = p521_point_mul_gen(ctx, P, k_pop)) != P521_OK ||
        (st = p521_point_to_compressed(ctx, r1_out->pop_R, P)) != P521_OK ||
        (st = dkg_pop_challenge(ctx, c_pop, id, commits[0], r1_out->pop_R)) != P521_OK ||
        (st = p521_scalar_mul(ctx, z_pop, c_pop, a0)) != P521_OK ||
        (st = p521_scalar_add(ctx, z_pop, k_pop, z_pop)) != P521_OK ||
        (st = p521_scalar_to_bytes(ctx, r1_out->pop_z, z_pop)) != P521_OK) {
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
    p521_scalar_free(a0);
    p521_scalar_free(ak);
    p521_scalar_free(k_pop);
    p521_scalar_free(c_pop);
    p521_scalar_free(z_pop);
    p521_point_free(P);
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
static p521_status_t dkg_validate_r1_set(p521_ctx_t *ctx,
                                         const p521_frost_dkg_secret_t *secret,
                                         const p521_frost_dkg_r1_pkg_t *r1_pkgs,
                                         size_t n_r1) {
    if (!ctx || !secret || !secret->coeffs || !r1_pkgs ||
        secret->id == 0 || secret->threshold == 0 ||
        secret->threshold > secret->max_signers ||
        secret->max_signers > P521_FROST_MAX_PARTICIPANTS ||
        n_r1 != secret->max_signers) {
        return P521_ERR_INVALID_ARG;
    }

    size_t self_idx = n_r1;
    for (size_t i = 0; i < n_r1; ++i) {
        if (r1_pkgs[i].threshold != secret->threshold || r1_pkgs[i].id == 0 ||
            !r1_pkgs[i].commitments) {
            return P521_ERR_INVALID_ARG;
        }
        for (size_t j = 0; j < i; ++j) {
            if (r1_pkgs[i].id == r1_pkgs[j].id) {
                return P521_ERR_DUPLICATE_ID;
            }
        }
        if (r1_pkgs[i].id == secret->id) {
            self_idx = i;
        }
        p521_status_t st = dkg_verify_pop(ctx, &r1_pkgs[i]);
        if (st != P521_OK) return st;

        /* k = 0 was validated in dkg_verify_pop; validate k = 1 .. threshold - 1 */
        for (uint32_t k = 1; k < r1_pkgs[i].threshold; ++k) {
            st = p521_pubkey_verify(ctx, r1_pkgs[i].commitments[k]);
            if (st != P521_OK) return st;
        }
    }

    if (self_idx == n_r1) {
        return P521_ERR_INVALID_ARG;
    }

    /* Verify our own Round 1 package commitments match secret->coeffs */
    p521_scalar_t *ak = p521_scalar_new();
    p521_point_t  *Ck = p521_point_new(ctx);
    if (!ak || !Ck) {
        p521_scalar_free(ak);
        p521_point_free(Ck);
        return P521_ERR_ALLOC;
    }

    p521_status_t st = P521_OK;
    uint8_t expected_comp[P521_PUBKEY_SIZE];
    for (uint32_t k = 0; k < secret->threshold; ++k) {
        const uint8_t *cbytes = secret->coeffs + (size_t)k * P521_SCALAR_SIZE;
        st = p521_scalar_from_bytes(ctx, ak, cbytes);
        if (st != P521_OK || p521_scalar_is_zero(ak)) {
            st = P521_ERR_INVALID_KEY;
            break;
        }
        st = p521_point_mul_gen(ctx, Ck, ak);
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

    p521_scalar_free(ak);
    p521_point_free(Ck);
    return st;
}

p521_status_t p521_frost_dkg_round2(p521_ctx_t *ctx,
                                    const p521_frost_dkg_secret_t *secret,
                                    const p521_frost_dkg_r1_pkg_t *r1_pkgs,
                                    size_t n_r1,
                                    p521_frost_dkg_r2_pkg_t *r2_out) {
    if (!r2_out) return P521_ERR_INVALID_ARG;

    p521_status_t st = dkg_validate_r1_set(ctx, secret, r1_pkgs, n_r1);
    if (st != P521_OK) return st;

    memset(r2_out, 0, n_r1 * sizeof(*r2_out));

    p521_scalar_t *val = p521_scalar_new();
    if (!val) return P521_ERR_ALLOC;

    for (size_t i = 0; i < n_r1; ++i) {
        /* Evaluate f_self(peer_id) only after all R1 packages passed verification */
        st = eval_poly(ctx, val, secret->coeffs, secret->threshold, r1_pkgs[i].id);
        if (st != P521_OK) break;
        r2_out[i].sender_id = secret->id;
        r2_out[i].receiver_id = r1_pkgs[i].id;
        st = p521_scalar_to_bytes(ctx, r2_out[i].share, val);
        if (st != P521_OK) break;
    }

    if (st != P521_OK) {
        p521_backend_memzero(r2_out, n_r1 * sizeof(*r2_out));
    }
    p521_scalar_free(val);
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

    p521_status_t st = dkg_validate_r1_set(ctx, secret, r1_pkgs, n_r1);
    if (st != P521_OK) return st;
    if (n_r2 != secret->max_signers) return P521_ERR_INVALID_ARG;

    /* Reject malformed or duplicate sender_ids in r2_received */
    for (size_t j = 0; j < n_r2; ++j) {
        if (r2_received[j].sender_id == 0 || r2_received[j].receiver_id != secret->id) {
            return P521_ERR_INVALID_ARG;
        }
        for (size_t k = 0; k < j; ++k) {
            if (r2_received[j].sender_id == r2_received[k].sender_id) {
                return P521_ERR_DUPLICATE_ID;
            }
        }
    }

    p521_scalar_t *s_acc  = p521_scalar_new();
    p521_scalar_t *s_ij   = p521_scalar_new();
    p521_scalar_t *s_self = p521_scalar_new();
    p521_point_t  *Y      = p521_point_new(ctx);
    p521_point_t  *C0     = p521_point_new(ctx);
    p521_point_t  *lhs    = p521_point_new(ctx);
    p521_point_t  *rhs    = p521_point_new(ctx);
    p521_point_t  *Yi     = p521_point_new(ctx);
    uint8_t self_share_bytes[P521_SCALAR_SIZE];

    if (!s_acc || !s_ij || !s_self || !Y || !C0 || !lhs || !rhs || !Yi) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    if ((st = p521_scalar_from_u64(s_acc, 0)) != P521_OK ||
        (st = p521_point_set_infinity(ctx, Y)) != P521_OK) {
        goto cleanup;
    }

    /* Sum group pubkey Y = sum C_{i,0} and verify each received share against sender's VSS */
    for (size_t i = 0; i < n_r1; ++i) {
        if ((st = p521_point_from_compressed(ctx, C0, r1_pkgs[i].commitments[0])) != P521_OK ||
            (st = p521_point_add(ctx, Y, Y, C0)) != P521_OK) {
            goto cleanup;
        }

        /* Find matching Round 2 share from r1_pkgs[i].id -> secret->id */
        const p521_frost_dkg_r2_pkg_t *pkg = NULL;
        for (size_t j = 0; j < n_r2; ++j) {
            if (r2_received[j].sender_id == r1_pkgs[i].id &&
                r2_received[j].receiver_id == secret->id) {
                pkg = &r2_received[j];
                break;
            }
        }
        if (!pkg) {
            st = P521_ERR_INVALID_ARG;
            goto cleanup;
        }

        if (r1_pkgs[i].id == secret->id) {
            /* Compute self-share directly from secret->coeffs and verify r2_received matches */
            if ((st = eval_poly(ctx, s_self, secret->coeffs, secret->threshold, secret->id)) != P521_OK ||
                (st = p521_scalar_to_bytes(ctx, self_share_bytes, s_self)) != P521_OK) {
                goto cleanup;
            }
            if (p521_backend_ct_memcmp(pkg->share, self_share_bytes, P521_SCALAR_SIZE) != 0) {
                st = P521_ERR_VERIFY_FAILED;
                goto cleanup;
            }
            st = p521_scalar_copy(s_ij, s_self);
            if (st != P521_OK) goto cleanup;
        } else {
            const uint8_t (*vss_c)[P521_PUBKEY_SIZE] =
                (const uint8_t (*)[P521_PUBKEY_SIZE])r1_pkgs[i].commitments;
            if ((st = p521_scalar_from_bytes(ctx, s_ij, pkg->share)) != P521_OK ||
                (st = p521_point_mul_gen(ctx, lhs, s_ij)) != P521_OK ||
                (st = eval_vss_commitments(ctx, rhs, vss_c,
                                           r1_pkgs[i].threshold, secret->id)) != P521_OK) {
                goto cleanup;
            }
            if (!p521_point_equal(ctx, lhs, rhs)) {
                st = P521_ERR_VERIFY_FAILED;
                goto cleanup;
            }
        }

        st = p521_scalar_add(ctx, s_acc, s_acc, s_ij);
        if (st != P521_OK) goto cleanup;
    }

    if (p521_point_is_infinity(ctx, Y) || p521_scalar_is_zero(s_acc)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }

    /* Compute and validate every participant's public verifying share (ensuring non-infinity) */
    if (pub_shares_out) {
        memset(pub_shares_out, 0, n_r1 * sizeof(*pub_shares_out));
    }
    for (size_t m = 0; m < n_r1; ++m) {
        uint32_t pid = r1_pkgs[m].id;
        st = p521_point_set_infinity(ctx, Yi);
        if (st != P521_OK) goto cleanup;
        for (size_t i = 0; i < n_r1; ++i) {
            const uint8_t (*vss_c)[P521_PUBKEY_SIZE] =
                (const uint8_t (*)[P521_PUBKEY_SIZE])r1_pkgs[i].commitments;
            st = eval_vss_commitments(ctx, rhs, vss_c,
                                      r1_pkgs[i].threshold, pid);
            if (st != P521_OK) goto cleanup;
            st = p521_point_add(ctx, Yi, Yi, rhs);
            if (st != P521_OK) goto cleanup;
        }
        if (p521_point_is_infinity(ctx, Yi)) {
            st = P521_ERR_INVALID_KEY;
            goto cleanup;
        }
        if (pub_shares_out) {
            pub_shares_out[m].id = pid;
            st = p521_point_to_compressed(ctx, pub_shares_out[m].public_share, Yi);
            if (st != P521_OK) goto cleanup;
        }
    }

    memset(key_share_out, 0, sizeof(*key_share_out));
    key_share_out->id = secret->id;
    key_share_out->threshold = secret->threshold;
    key_share_out->max_signers = secret->max_signers;

    if ((st = p521_scalar_to_bytes(ctx, key_share_out->secret_share, s_acc)) != P521_OK ||
        (st = p521_point_mul_gen(ctx, Yi, s_acc)) != P521_OK ||
        (st = p521_point_to_compressed(ctx, key_share_out->public_share, Yi)) != P521_OK ||
        (st = p521_point_to_compressed(ctx, key_share_out->group_pubkey, Y)) != P521_OK) {
        p521_backend_memzero(key_share_out, sizeof(*key_share_out));
        goto cleanup;
    }

    st = P521_OK;

cleanup:
    p521_backend_memzero(self_share_bytes, sizeof(self_share_bytes));
    p521_scalar_free(s_acc);
    p521_scalar_free(s_ij);
    p521_scalar_free(s_self);
    p521_point_free(Y);
    p521_point_free(C0);
    p521_point_free(lhs);
    p521_point_free(rhs);
    p521_point_free(Yi);
    return st;
}

/* ============================================================================
 * FROST 2-Round Signing
 * ============================================================================ */

p521_status_t p521_frost_nonce_gen_internal_det(
    p521_ctx_t *ctx,
    p521_frost_secnonce_t *secnonce_out,
    p521_frost_commitment_t *commitment_out,
    const p521_frost_key_share_t *key_share,
    const uint8_t rand64[P521_AUX_RAND_SIZE]) {
    if (!ctx || !secnonce_out || !commitment_out || !key_share || !rand64 ||
        key_share->id == 0 || key_share->threshold == 0 ||
        key_share->threshold > key_share->max_signers ||
        key_share->max_signers > P521_FROST_MAX_PARTICIPANTS) {
        return P521_ERR_INVALID_ARG;
    }

    memset(secnonce_out, 0, sizeof(*secnonce_out));
    memset(commitment_out, 0, sizeof(*commitment_out));

    if (p521_seckey_verify(ctx, key_share->secret_share) != P521_OK) {
        return P521_ERR_INVALID_KEY;
    }
    if (p521_pubkey_verify(ctx, key_share->group_pubkey) != P521_OK) {
        return P521_ERR_INVALID_POINT;
    }

    p521_status_t st = P521_ERR_BACKEND;
    p521_scalar_t *k[2] = { p521_scalar_new(), p521_scalar_new() };
    p521_point_t  *P[2] = { p521_point_new(ctx), p521_point_new(ctx) };
    if (!k[0] || !k[1] || !P[0] || !P[1]) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    for (uint8_t idx = 0; idx < 2; ++idx) {
        p521_tagged_ctx_t *h = p521_tagged_new("P521/FROST/nonce");
        if (!h) { st = P521_ERR_ALLOC; goto cleanup; }
        st = p521_tagged_update(h, rand64, P521_AUX_RAND_SIZE);
        if (st == P521_OK) st = p521_tagged_update(h, key_share->secret_share, P521_SCALAR_SIZE);
        if (st == P521_OK) st = p521_tagged_update(h, &idx, 1);
        if (st == P521_OK) st = p521_tagged_final_scalar(ctx, h, k[idx]);
        p521_tagged_free(h);
        if (st != P521_OK) goto cleanup;

        if (p521_scalar_is_zero(k[idx])) {
            st = P521_ERR_BACKEND;
            goto cleanup;
        }
        st = p521_point_mul_gen(ctx, P[idx], k[idx]);
        if (st != P521_OK) goto cleanup;
    }

    if ((st = p521_scalar_to_bytes(ctx, secnonce_out->hiding, k[0])) != P521_OK ||
        (st = p521_scalar_to_bytes(ctx, secnonce_out->binding, k[1])) != P521_OK ||
        (st = p521_point_to_compressed(ctx, commitment_out->hiding, P[0])) != P521_OK ||
        (st = p521_point_to_compressed(ctx, commitment_out->binding, P[1])) != P521_OK) {
        goto cleanup;
    }

    memcpy(secnonce_out->hiding_pub, commitment_out->hiding, P521_PUBKEY_SIZE);
    memcpy(secnonce_out->binding_pub, commitment_out->binding, P521_PUBKEY_SIZE);
    secnonce_out->id = key_share->id;
    secnonce_out->magic = P521_FROST_SECNONCE_MAGIC;
    commitment_out->id = key_share->id;
    st = P521_OK;

cleanup:
    if (st != P521_OK) {
        p521_backend_memzero(secnonce_out, sizeof(*secnonce_out));
        p521_backend_memzero(commitment_out, sizeof(*commitment_out));
    }
    p521_scalar_free(k[0]);
    p521_scalar_free(k[1]);
    p521_point_free(P[0]);
    p521_point_free(P[1]);
    return st;
}

p521_status_t p521_frost_nonce_gen(p521_ctx_t *ctx,
                                   p521_frost_secnonce_t *secnonce_out,
                                   p521_frost_commitment_t *commitment_out,
                                   const p521_frost_key_share_t *key_share,
                                   const uint8_t aux_rand[P521_AUX_RAND_SIZE]) {
    if (!ctx || !secnonce_out || !commitment_out || !key_share) {
        return P521_ERR_INVALID_ARG;
    }

    uint8_t rand_buf[P521_AUX_RAND_SIZE];
    p521_status_t st = p521_backend_rand_bytes(rand_buf, sizeof(rand_buf));
    if (st != P521_OK) {
        p521_backend_memzero(secnonce_out, sizeof(*secnonce_out));
        return st;
    }
    if (aux_rand) {
        for (size_t i = 0; i < P521_AUX_RAND_SIZE; ++i) {
            rand_buf[i] ^= aux_rand[i];
        }
    }

    st = p521_frost_nonce_gen_internal_det(ctx, secnonce_out, commitment_out,
                                           key_share, rand_buf);
    p521_backend_memzero(rand_buf, sizeof(rand_buf));
    return st;
}

p521_status_t p521_frost_sign_share(p521_ctx_t *ctx,
                                    p521_frost_sig_share_t *sig_share_out,
                                    p521_frost_secnonce_t *secnonce,
                                    const p521_frost_key_share_t *key_share,
                                    const p521_frost_commitment_t *commitments,
                                    size_t n_commitments,
                                    const uint8_t *msg, size_t msg_len) {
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
    p521_frost_commitment_t *sorted = NULL;
    uint8_t R_x[P521_XONLY_PUBKEY_SIZE];
    int r_odd = 0;

    p521_scalar_t *c      = p521_scalar_new();
    p521_scalar_t *rho    = p521_scalar_new();
    p521_scalar_t *lambda = p521_scalar_new();
    p521_scalar_t *d_i    = p521_scalar_new();
    p521_scalar_t *e_i    = p521_scalar_new();
    p521_scalar_t *s_i    = p521_scalar_new();
    p521_scalar_t *z_i    = p521_scalar_new();
    p521_scalar_t *tmp    = p521_scalar_new();

    if (!c || !rho || !lambda || !d_i || !e_i || !s_i || !z_i || !tmp) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = frost_prepare_session(ctx, commitments, n_commitments, key_share->group_pubkey,
                               msg, msg_len, &sorted, R_x, &r_odd, c);
    if (st != P521_OK) goto cleanup;

    /* RFC 9591 §5.2: verify signer's own (D_i, E_i) appears unmodified in commitments */
    const p521_frost_commitment_t *my_comm = NULL;
    for (size_t i = 0; i < n_commitments; ++i) {
        if (sorted[i].id == key_share->id) {
            my_comm = &sorted[i];
            break;
        }
    }
    if (!my_comm ||
        p521_backend_ct_memcmp(my_comm->hiding, local_sn.hiding_pub, P521_PUBKEY_SIZE) != 0 ||
        p521_backend_ct_memcmp(my_comm->binding, local_sn.binding_pub, P521_PUBKEY_SIZE) != 0) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    if ((st = compute_binding_factor(ctx, rho, key_share->id, key_share->group_pubkey,
                                     sorted, n_commitments, msg, msg_len)) != P521_OK ||
        (st = compute_lagrange(ctx, lambda, key_share->id, sorted, n_commitments)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, d_i, local_sn.hiding)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, e_i, local_sn.binding)) != P521_OK ||
        (st = p521_scalar_from_bytes(ctx, s_i, key_share->secret_share)) != P521_OK) {
        goto cleanup;
    }
    if (p521_scalar_is_zero(d_i) || p521_scalar_is_zero(e_i) || p521_scalar_is_zero(s_i)) {
        st = P521_ERR_INVALID_KEY;
        goto cleanup;
    }

    /* BIP340 parity adjustments */
    if (r_odd) {
        if ((st = p521_scalar_neg(ctx, d_i, d_i)) != P521_OK ||
            (st = p521_scalar_neg(ctx, e_i, e_i)) != P521_OK) {
            goto cleanup;
        }
    }
    if (key_share->group_pubkey[0] == 0x03U) {
        if ((st = p521_scalar_neg(ctx, s_i, s_i)) != P521_OK) goto cleanup;
    }

    /* z_i = d_i + rho_i * e_i + lambda_i * s_i * c mod n */
    if ((st = p521_scalar_mul(ctx, tmp, rho, e_i)) != P521_OK ||
        (st = p521_scalar_add(ctx, z_i, d_i, tmp)) != P521_OK ||
        (st = p521_scalar_mul(ctx, tmp, lambda, s_i)) != P521_OK ||
        (st = p521_scalar_mul(ctx, tmp, tmp, c)) != P521_OK ||
        (st = p521_scalar_add(ctx, z_i, z_i, tmp)) != P521_OK) {
        goto cleanup;
    }

    sig_share_out->id = key_share->id;
    st = p521_scalar_to_bytes(ctx, sig_share_out->share, z_i);

cleanup:
    p521_backend_memzero(&local_sn, sizeof(local_sn));
    free(sorted);
    p521_scalar_free(c);
    p521_scalar_free(rho);
    p521_scalar_free(lambda);
    p521_scalar_free(d_i);
    p521_scalar_free(e_i);
    p521_scalar_free(s_i);
    p521_scalar_free(z_i);
    p521_scalar_free(tmp);
    return st;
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

    p521_status_t st = P521_ERR_VERIFY_FAILED;
    p521_frost_commitment_t *sorted = NULL;
    uint8_t R_x[P521_XONLY_PUBKEY_SIZE];
    int r_odd = 0;

    p521_scalar_t *c      = p521_scalar_new();
    p521_scalar_t *rho    = p521_scalar_new();
    p521_scalar_t *lambda = p521_scalar_new();
    p521_scalar_t *z_i    = p521_scalar_new();
    p521_scalar_t *lc     = p521_scalar_new();
    p521_point_t  *Di     = p521_point_new(ctx);
    p521_point_t  *Ei     = p521_point_new(ctx);
    p521_point_t  *Ri     = p521_point_new(ctx);
    p521_point_t  *Yi     = p521_point_new(ctx);
    p521_point_t  *lhs    = p521_point_new(ctx);
    p521_point_t  *rhs    = p521_point_new(ctx);
    p521_point_t  *term   = p521_point_new(ctx);

    if (!c || !rho || !lambda || !z_i || !lc ||
        !Di || !Ei || !Ri || !Yi || !lhs || !rhs || !term) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = frost_prepare_session(ctx, commitments, n_commitments, group_pubkey,
                               msg, msg_len, &sorted, R_x, &r_odd, c);
    if (st != P521_OK) goto cleanup;

    /* Find signer's commitment */
    const p521_frost_commitment_t *my_comm = NULL;
    for (size_t i = 0; i < n_commitments; ++i) {
        if (sorted[i].id == sig_share->id) {
            my_comm = &sorted[i];
            break;
        }
    }
    if (!my_comm) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    if (p521_scalar_from_bytes(ctx, z_i, sig_share->share) != P521_OK ||
        p521_point_from_compressed(ctx, Di, my_comm->hiding) != P521_OK ||
        p521_point_from_compressed(ctx, Ei, my_comm->binding) != P521_OK ||
        p521_point_from_compressed(ctx, Yi, pub_share->public_share) != P521_OK) {
        st = P521_ERR_VERIFY_FAILED;
        goto cleanup;
    }

    if ((st = compute_binding_factor(ctx, rho, sig_share->id, group_pubkey,
                                     sorted, n_commitments, msg, msg_len)) != P521_OK ||
        (st = compute_lagrange(ctx, lambda, sig_share->id, sorted, n_commitments)) != P521_OK) {
        goto cleanup;
    }

    /* Ri = Di + rho * Ei; negate if r_odd */
    if ((st = p521_point_mul(ctx, term, rho, Ei)) != P521_OK ||
        (st = p521_point_add(ctx, Ri, Di, term)) != P521_OK) {
        goto cleanup;
    }
    if (r_odd && (st = p521_point_neg(ctx, Ri, Ri)) != P521_OK) goto cleanup;

    /* Negate Yi if group_pubkey has odd y */
    if (group_pubkey[0] == 0x03U && (st = p521_point_neg(ctx, Yi, Yi)) != P521_OK) {
        goto cleanup;
    }

    /* Check z_i * G == Ri + (lambda_i * c) * Yi */
    if ((st = p521_scalar_mul(ctx, lc, lambda, c)) != P521_OK ||
        (st = p521_point_mul_gen(ctx, lhs, z_i)) != P521_OK ||
        (st = p521_point_mul(ctx, term, lc, Yi)) != P521_OK ||
        (st = p521_point_add(ctx, rhs, Ri, term)) != P521_OK) {
        goto cleanup;
    }

    st = p521_point_equal(ctx, lhs, rhs) ? P521_OK : P521_ERR_VERIFY_FAILED;

cleanup:
    free(sorted);
    p521_scalar_free(c);
    p521_scalar_free(rho);
    p521_scalar_free(lambda);
    p521_scalar_free(z_i);
    p521_scalar_free(lc);
    p521_point_free(Di);
    p521_point_free(Ei);
    p521_point_free(Ri);
    p521_point_free(Yi);
    p521_point_free(lhs);
    p521_point_free(rhs);
    p521_point_free(term);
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
    p521_frost_commitment_t *sorted = NULL;
    uint8_t R_x[P521_XONLY_PUBKEY_SIZE];
    int r_odd = 0;

    p521_scalar_t *c     = p521_scalar_new();
    p521_scalar_t *z_acc = p521_scalar_new();
    p521_scalar_t *z_i   = p521_scalar_new();

    if (!c || !z_acc || !z_i) {
        st = P521_ERR_ALLOC;
        goto cleanup;
    }

    st = frost_prepare_session(ctx, commitments, n_commitments, group_pubkey,
                               msg, msg_len, &sorted, R_x, &r_odd, c);
    if (st != P521_OK) goto cleanup;

    st = p521_scalar_from_u64(z_acc, 0);
    if (st != P521_OK) goto cleanup;

    /* Ensure every commitment ID has a matching share (no duplicates/missing) */
    for (size_t i = 0; i < n_shares; ++i) {
        for (size_t j = 0; j < i; ++j) {
            if (sig_shares[i].id == sig_shares[j].id) {
                st = P521_ERR_DUPLICATE_ID;
                goto cleanup;
            }
        }
        int in_commitments = 0;
        for (size_t j = 0; j < n_commitments; ++j) {
            if (sorted[j].id == sig_shares[i].id) {
                in_commitments = 1;
                break;
            }
        }
        if (!in_commitments) {
            st = P521_ERR_INVALID_ARG;
            goto cleanup;
        }

        if (pub_shares) {
            const p521_frost_pub_share_t *ps = NULL;
            for (size_t j = 0; j < n_shares; ++j) {
                if (pub_shares[j].id == sig_shares[i].id) {
                    ps = &pub_shares[j];
                    break;
                }
            }
            if (!ps) {
                st = P521_ERR_INVALID_ARG;
                goto cleanup;
            }
            st = p521_frost_verify_share(ctx, &sig_shares[i], ps, group_pubkey,
                                         commitments, n_commitments, msg, msg_len);
            if (st != P521_OK) goto cleanup;
        }

        st = p521_scalar_from_bytes(ctx, z_i, sig_shares[i].share);
        if (st != P521_OK) goto cleanup;
        st = p521_scalar_add(ctx, z_acc, z_acc, z_i);
        if (st != P521_OK) goto cleanup;
    }

    memcpy(sig_out, R_x, P521_XONLY_PUBKEY_SIZE);
    st = p521_scalar_to_bytes(ctx, sig_out + P521_XONLY_PUBKEY_SIZE, z_acc);
    if (st != P521_OK) goto cleanup;

    /* Final sanity verification against BIP340 Schnorr verify */
    st = p521_schnorr_verify(ctx, sig_out, msg, msg_len, group_pubkey + 1);

cleanup:
    free(sorted);
    p521_scalar_free(c);
    p521_scalar_free(z_acc);
    p521_scalar_free(z_i);
    return st;
}
