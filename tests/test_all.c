#include "p521_schnorr.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#if defined(P521_HAVE_THREADS) && (defined(__unix__) || defined(__APPLE__))
#include <pthread.h>
#define P521_RUN_PTHREAD_TEST 1
#endif

#define CHECK(cond)                                                              \
    do {                                                                         \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            exit(1);                                                             \
        }                                                                        \
    } while (0)

static void hex_to_bytes(uint8_t *out, size_t out_len, const char *hex) {
    CHECK(strlen(hex) == out_len * 2);
    for (size_t i = 0; i < out_len; ++i) {
        unsigned int v = 0;
        CHECK(sscanf(hex + i * 2, "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* ============================================================================
 * 1. Key & Point Validation Tests
 * ============================================================================ */

static void test_keys_and_points(p521_ctx_t *ctx) {
    printf("[1/6] Testing key and point validation...\n");

    uint8_t zero[P521_SCALAR_SIZE] = {0};
    CHECK(p521_seckey_verify(ctx, zero) == P521_ERR_INVALID_KEY);

    uint8_t all_ff[P521_SCALAR_SIZE];
    memset(all_ff, 0xFF, sizeof(all_ff));
    CHECK(p521_seckey_verify(ctx, all_ff) == P521_ERR_INVALID_KEY);

    /* Exact group order n must be rejected; n - 1 must be accepted and invert/wrap cleanly */
    uint8_t exact_n[P521_SCALAR_SIZE];
    uint8_t n_minus_1[P521_SCALAR_SIZE];
    uint8_t one_s[P521_SCALAR_SIZE] = {0};
    one_s[P521_SCALAR_SIZE - 1] = 1;
    hex_to_bytes(exact_n, sizeof(exact_n),
        "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa"
        "51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409");
    memcpy(n_minus_1, exact_n, sizeof(n_minus_1));
    n_minus_1[P521_SCALAR_SIZE - 1] = 0x08;
    CHECK(p521_seckey_verify(ctx, exact_n) == P521_ERR_INVALID_KEY);
    CHECK(p521_seckey_verify(ctx, n_minus_1) == P521_OK);
    uint8_t wrap_out[P521_SCALAR_SIZE];
    /* (n - 1) + 1 == 0 mod n -> invalid secret key */
    CHECK(p521_seckey_tweak_add(ctx, wrap_out, n_minus_1, one_s) == P521_ERR_INVALID_KEY);
    /* (n - 1) + (n - 1) == n - 2 mod n -> valid secret key */
    CHECK(p521_seckey_tweak_add(ctx, wrap_out, n_minus_1, n_minus_1) == P521_OK);
    CHECK(wrap_out[P521_SCALAR_SIZE - 1] == 0x07);
    CHECK(memcmp(wrap_out, n_minus_1, P521_SCALAR_SIZE - 1) == 0);

    uint8_t sk[P521_SCALAR_SIZE];
    uint8_t pk[P521_PUBKEY_SIZE];
    uint8_t xpk[P521_XONLY_PUBKEY_SIZE];
    int parity = -1;

    CHECK(p521_seckey_generate(ctx, sk) == P521_OK);
    CHECK(p521_seckey_verify(ctx, sk) == P521_OK);
    CHECK(p521_pubkey_create(ctx, pk, sk) == P521_OK);
    CHECK(p521_pubkey_verify(ctx, pk) == P521_OK);
    CHECK(p521_xonly_pubkey_create(ctx, xpk, &parity, sk) == P521_OK);
    CHECK(p521_xonly_pubkey_verify(ctx, xpk) == P521_OK);
    CHECK(parity == (pk[0] == 0x03 ? 1 : 0));
    CHECK(memcmp(xpk, pk + 1, P521_XONLY_PUBKEY_SIZE) == 0);

    /* Invalid compressed prefix */
    uint8_t bad_pk[P521_PUBKEY_SIZE];
    memcpy(bad_pk, pk, sizeof(bad_pk));
    bad_pk[0] = 0x04;
    CHECK(p521_pubkey_verify(ctx, bad_pk) == P521_ERR_INVALID_POINT);

    /* Non-canonical x >= p (p = 2^521 - 1) and x > p */
    uint8_t bad_x[P521_XONLY_PUBKEY_SIZE];
    memset(bad_x, 0xFF, sizeof(bad_x));
    bad_x[0] = 0x01; /* exactly 2^521 - 1 == p */
    CHECK(p521_xonly_pubkey_verify(ctx, bad_x) == P521_ERR_INVALID_POINT);
    bad_x[0] = 0x02; /* top 7 bits non-zero */
    CHECK(p521_xonly_pubkey_verify(ctx, bad_x) == P521_ERR_INVALID_POINT);

    /* p - 1 is canonical (< p); find a canonical x < p that is NOT on the curve
     * and verify OpenSSL's thread-local ERR stack remains completely clean! */
    ERR_clear_error();
    uint8_t non_curve_x[P521_XONLY_PUBKEY_SIZE] = {0};
    int saw_non_residue = 0;
    for (uint8_t cand = 1; cand < 32; ++cand) {
        non_curve_x[P521_XONLY_PUBKEY_SIZE - 1] = cand;
        if (p521_xonly_pubkey_verify(ctx, non_curve_x) == P521_ERR_INVALID_POINT) {
            saw_non_residue = 1;
            break;
        }
    }
    CHECK(saw_non_residue == 1);
    CHECK(ERR_peek_error() == 0);
}

/* ============================================================================
 * 2. Schnorr Signatures (including Python cross-vector & Batch Verify)
 * ============================================================================ */

static void test_schnorr(p521_ctx_t *ctx) {
    printf("[2/6] Testing BIP340-style P-521 Schnorr & batch verify...\n");

    /* Cross-implementation test vector from scripts/ref_p521_schnorr.py */
    uint8_t sk1[P521_SCALAR_SIZE];
    uint8_t expected_pk1[P521_PUBKEY_SIZE];
    uint8_t expected_sig1[P521_SIG_SIZE];
    hex_to_bytes(sk1, sizeof(sk1),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0");
    hex_to_bytes(expected_pk1, sizeof(expected_pk1),
        "0200a830660337cedf2e838340f9eb9ea2432aedae19c20bdd5aec90c87b584e3287"
        "16a73c67f549974a552f44584bc7a2e32d56e31acb94929125afc7a9104db2ebc4");
    hex_to_bytes(expected_sig1, sizeof(expected_sig1),
        "01c9d7f06d37c5511d62723c7ae18b2be34fc2ff044c1bff3b3e4f8fe205c3464bf4"
        "bf6ca855888e17c13488ac385aed61bc227a19c861c30c7d5f45af5676b40d920137"
        "c628fa72ac681d4ff7603d76917e1291fb25391a5040f684c94487bf2e1edfcf8ce7"
        "936e7d9f279f425f1afee634a74b1df67c262fb14d79fffe03b231927765");

    uint8_t pk1[P521_PUBKEY_SIZE];
    CHECK(p521_pubkey_create(ctx, pk1, sk1) == P521_OK);
    CHECK(memcmp(pk1, expected_pk1, P521_PUBKEY_SIZE) == 0);

    uint8_t aux1[P521_AUX_RAND_SIZE];
    for (size_t i = 0; i < sizeof(aux1); ++i) aux1[i] = (uint8_t)i;
    const uint8_t *msg1 = (const uint8_t *)"p521-schnorr test vector 1";
    size_t msg1_len = strlen((const char *)msg1);

    uint8_t sig1[P521_SIG_SIZE];
    CHECK(p521_schnorr_sign(ctx, sig1, msg1, msg1_len, sk1, aux1) == P521_OK);
    CHECK(memcmp(sig1, expected_sig1, P521_SIG_SIZE) == 0);
    CHECK(p521_schnorr_verify(ctx, sig1, msg1, msg1_len, pk1 + 1) == P521_OK);

    /* Bit flips must fail */
    sig1[0] ^= 0x01;
    CHECK(p521_schnorr_verify(ctx, sig1, msg1, msg1_len, pk1 + 1) == P521_ERR_VERIFY_FAILED);
    sig1[0] ^= 0x01;
    sig1[P521_SIG_SIZE - 1] ^= 0x01;
    CHECK(p521_schnorr_verify(ctx, sig1, msg1, msg1_len, pk1 + 1) == P521_ERR_VERIFY_FAILED);
    sig1[P521_SIG_SIZE - 1] ^= 0x01;
    CHECK(p521_schnorr_verify(ctx, sig1, (const uint8_t *)"wrong", 5, pk1 + 1) == P521_ERR_VERIFY_FAILED);

    /* Empty message + NULL aux_rand (CSPRNG) */
    uint8_t empty_sig[P521_SIG_SIZE];
    CHECK(p521_schnorr_sign(ctx, empty_sig, (const uint8_t *)"", 0, sk1, NULL) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, empty_sig, (const uint8_t *)"", 0, pk1 + 1) == P521_OK);

    /* Batch verification (8 signatures, random keys) */
    enum { BATCH_N = 8 };
    uint8_t sks[BATCH_N][P521_SCALAR_SIZE];
    uint8_t xpks[BATCH_N][P521_XONLY_PUBKEY_SIZE];
    uint8_t sigs[BATCH_N][P521_SIG_SIZE];
    uint8_t msgs[BATCH_N][16];
    const uint8_t *sig_ptrs[BATCH_N];
    const uint8_t *msg_ptrs[BATCH_N];
    size_t msg_lens[BATCH_N];
    const uint8_t *pk_ptrs[BATCH_N];

    for (size_t i = 0; i < BATCH_N; ++i) {
        CHECK(p521_seckey_generate(ctx, sks[i]) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ctx, xpks[i], NULL, sks[i]) == P521_OK);
        memset(msgs[i], (int)(i + 1), sizeof(msgs[i]));
        CHECK(p521_schnorr_sign(ctx, sigs[i], msgs[i], sizeof(msgs[i]), sks[i], NULL) == P521_OK);
        sig_ptrs[i] = sigs[i];
        msg_ptrs[i] = msgs[i];
        msg_lens[i] = sizeof(msgs[i]);
        pk_ptrs[i] = xpks[i];
    }
    CHECK(p521_schnorr_batch_verify(ctx, BATCH_N, sig_ptrs, msg_ptrs, msg_lens, pk_ptrs) == P521_OK);

    /* Corrupt one signature in batch -> must fail */
    sigs[5][100] ^= 0x80;
    CHECK(p521_schnorr_batch_verify(ctx, BATCH_N, sig_ptrs, msg_ptrs, msg_lens, pk_ptrs) == P521_ERR_VERIFY_FAILED);
}

/* ============================================================================
 * 3. Key Tweaking (Plain & X-Only)
 * ============================================================================ */

static void test_tweaking(p521_ctx_t *ctx) {
    printf("[3/6] Testing plain and x-only key tweaking...\n");

    for (int trial = 0; trial < 8; ++trial) {
        uint8_t sk[P521_SCALAR_SIZE], tweak[P521_SCALAR_SIZE];
        uint8_t pk[P521_PUBKEY_SIZE], xpk[P521_XONLY_PUBKEY_SIZE];
        CHECK(p521_seckey_generate(ctx, sk) == P521_OK);
        CHECK(p521_seckey_generate(ctx, tweak) == P521_OK);
        CHECK(p521_pubkey_create(ctx, pk, sk) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ctx, xpk, NULL, sk) == P521_OK);

        /* Plain tweak */
        uint8_t sk_tw[P521_SCALAR_SIZE], pk_tw1[P521_PUBKEY_SIZE], pk_tw2[P521_PUBKEY_SIZE];
        CHECK(p521_seckey_tweak_add(ctx, sk_tw, sk, tweak) == P521_OK);
        CHECK(p521_pubkey_tweak_add(ctx, pk_tw1, pk, tweak) == P521_OK);
        CHECK(p521_pubkey_create(ctx, pk_tw2, sk_tw) == P521_OK);
        CHECK(memcmp(pk_tw1, pk_tw2, P521_PUBKEY_SIZE) == 0);

        /* X-only tweak + sign/verify */
        uint8_t xsk_tw[P521_SCALAR_SIZE], xpk_tw1[P521_XONLY_PUBKEY_SIZE], xpk_tw2[P521_XONLY_PUBKEY_SIZE];
        int p1 = -1, p2 = -1;
        CHECK(p521_xonly_seckey_tweak_add(ctx, xsk_tw, sk, tweak) == P521_OK);
        CHECK(p521_xonly_pubkey_tweak_add(ctx, xpk_tw1, &p1, xpk, tweak) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ctx, xpk_tw2, &p2, xsk_tw) == P521_OK);
        CHECK(memcmp(xpk_tw1, xpk_tw2, P521_XONLY_PUBKEY_SIZE) == 0);
        CHECK(p1 == p2);

        const uint8_t msg[] = "tweaked message";
        uint8_t sig[P521_SIG_SIZE];
        CHECK(p521_schnorr_sign(ctx, sig, msg, sizeof(msg) - 1, xsk_tw, NULL) == P521_OK);
        CHECK(p521_schnorr_verify(ctx, sig, msg, sizeof(msg) - 1, xpk_tw1) == P521_OK);
    }
}

/* ============================================================================
 * 4. MuSig2 (BIP327-Adapted)
 * ============================================================================ */

static void test_musig2(p521_ctx_t *ctx) {
    printf("[4/6] Testing MuSig2 (KeyAgg, tweaking, signing, nonce reuse protection)...\n");

    /* Cross-verify KeyAgg against Python reference */
    uint8_t sk1[P521_SCALAR_SIZE], sk2[P521_SCALAR_SIZE];
    uint8_t pk1[P521_PUBKEY_SIZE], pk2[P521_PUBKEY_SIZE];
    uint8_t expected_Q[P521_PUBKEY_SIZE];
    hex_to_bytes(sk1, sizeof(sk1),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0");
    hex_to_bytes(sk2, sizeof(sk2),
        "00000000000000000000000000000000000000000000000000000000000000000000"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210");
    hex_to_bytes(expected_Q, sizeof(expected_Q),
        "030096131ffcfe3ffeaa198d2226a0dd5c86ff31bb28c75710b6574138bc4ad7ba33"
        "837fa4232c225d8f871d11ff4878ba5c5342b9542052ed52c6bfa507a1e137e015");

    CHECK(p521_pubkey_create(ctx, pk1, sk1) == P521_OK);
    CHECK(p521_pubkey_create(ctx, pk2, sk2) == P521_OK);

    const uint8_t *pks2[2] = { pk1, pk2 };
    p521_musig_keyagg_t keyagg;
    uint8_t agg_xpk[P521_XONLY_PUBKEY_SIZE];
    CHECK(p521_musig_keyagg(ctx, &keyagg, agg_xpk, pks2, 2) == P521_OK);
    CHECK(memcmp(keyagg.Q, expected_Q, P521_PUBKEY_SIZE) == 0);

    /* Full 3-of-3 signing with chained plain + x-only tweaks */
    enum { N_SIGNERS = 3 };
    uint8_t sks[N_SIGNERS][P521_SCALAR_SIZE];
    uint8_t pks[N_SIGNERS][P521_PUBKEY_SIZE];
    const uint8_t *pk_ptrs[N_SIGNERS];
    for (size_t i = 0; i < N_SIGNERS; ++i) {
        CHECK(p521_seckey_generate(ctx, sks[i]) == P521_OK);
        CHECK(p521_pubkey_create(ctx, pks[i], sks[i]) == P521_OK);
        pk_ptrs[i] = pks[i];
    }

    CHECK(p521_musig_keyagg(ctx, &keyagg, agg_xpk, pk_ptrs, N_SIGNERS) == P521_OK);

    uint8_t tw1[P521_SCALAR_SIZE], tw2[P521_SCALAR_SIZE];
    CHECK(p521_seckey_generate(ctx, tw1) == P521_OK);
    CHECK(p521_seckey_generate(ctx, tw2) == P521_OK);
    CHECK(p521_musig_keyagg_tweak(ctx, &keyagg, agg_xpk, NULL, tw1, 0) == P521_OK);
    CHECK(p521_musig_keyagg_tweak(ctx, &keyagg, agg_xpk, NULL, tw2, 1) == P521_OK);

    const uint8_t msg[] = "P-521 MuSig2 tweaked aggregate signature";
    p521_musig_secnonce_t secnonces[N_SIGNERS];
    uint8_t pubnonces[N_SIGNERS][P521_MUSIG_PUBNONCE_SIZE];
    const uint8_t *pn_ptrs[N_SIGNERS];

    for (size_t i = 0; i < N_SIGNERS; ++i) {
        CHECK(p521_musig_nonce_gen(ctx, &secnonces[i], pubnonces[i],
                                   NULL, sks[i], pks[i], agg_xpk,
                                   msg, sizeof(msg) - 1, NULL, 0) == P521_OK);
        pn_ptrs[i] = pubnonces[i];
    }

    uint8_t aggnonce[P521_MUSIG_AGGNONCE_SIZE];
    CHECK(p521_musig_nonce_agg(ctx, aggnonce, pn_ptrs, N_SIGNERS) == P521_OK);

    p521_musig_session_t session;
    CHECK(p521_musig_nonce_process(ctx, &session, aggnonce, msg, sizeof(msg) - 1, &keyagg) == P521_OK);

    uint8_t psigs[N_SIGNERS][P521_MUSIG_PARTIAL_SIZE];
    const uint8_t *psig_ptrs[N_SIGNERS];
    for (size_t i = 0; i < N_SIGNERS; ++i) {
        CHECK(p521_musig_partial_sign(ctx, psigs[i], &secnonces[i], sks[i], &keyagg, &session) == P521_OK);
        /* Reusing the same secnonce MUST fail with P521_ERR_NONCE_REUSED */
        uint8_t dummy[P521_MUSIG_PARTIAL_SIZE];
        CHECK(p521_musig_partial_sign(ctx, dummy, &secnonces[i], sks[i], &keyagg, &session) == P521_ERR_NONCE_REUSED);

        CHECK(p521_musig_partial_sig_verify(ctx, psigs[i], pubnonces[i], pks[i], &keyagg, &session) == P521_OK);
        psig_ptrs[i] = psigs[i];
    }

    /* Corrupted partial sig must fail verification AND must fail partial_sig_agg */
    psigs[1][0] ^= 0x01;
    CHECK(p521_musig_partial_sig_verify(ctx, psigs[1], pubnonces[1], pks[1], &keyagg, &session) == P521_ERR_VERIFY_FAILED);
    uint8_t bad_final_sig[P521_SIG_SIZE];
    CHECK(p521_musig_partial_sig_agg(ctx, bad_final_sig, &session, psig_ptrs, N_SIGNERS) == P521_ERR_VERIFY_FAILED);
    psigs[1][0] ^= 0x01;

    uint8_t final_sig[P521_SIG_SIZE];
    CHECK(p521_musig_partial_sig_agg(ctx, final_sig, &session, psig_ptrs, N_SIGNERS) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, final_sig, msg, sizeof(msg) - 1, agg_xpk) == P521_OK);

    /* Mismatched seckey vs pubkey in nonce_gen must fail */
    p521_musig_secnonce_t bad_sn;
    uint8_t tmp_pn[P521_MUSIG_PUBNONCE_SIZE];
    CHECK(p521_musig_nonce_gen(ctx, &bad_sn, tmp_pn, NULL, sks[0], pks[1],
                               agg_xpk, msg, sizeof(msg) - 1, NULL, 0) == P521_ERR_INVALID_KEY);

    /* Repeated static session_rand in musig_nonce_gen must produce distinct nonces */
    uint8_t static_rand[P521_AUX_RAND_SIZE] = {0x99};
    p521_musig_secnonce_t sn1, sn2;
    uint8_t pn1[P521_MUSIG_PUBNONCE_SIZE], pn2[P521_MUSIG_PUBNONCE_SIZE];
    CHECK(p521_musig_nonce_gen(ctx, &sn1, pn1, static_rand, sks[0], pks[0],
                               NULL, NULL, 0, NULL, 0) == P521_OK);
    CHECK(p521_musig_nonce_gen(ctx, &sn2, pn2, static_rand, sks[0], pks[0],
                               NULL, NULL, 0, NULL, 0) == P521_OK);
    CHECK(memcmp(pn1, pn2, P521_MUSIG_PUBNONCE_SIZE) != 0);
    p521_memzero(&sn2, sizeof(sn2));

    /* Desynchronized keyagg (tweaked after nonce_process) must be rejected & wipe secnonce */
    p521_musig_keyagg_t desync_ka = keyagg;
    CHECK(p521_musig_keyagg_tweak(ctx, &desync_ka, NULL, NULL, tw1, 0) == P521_OK);
    uint8_t dummy_psig[P521_MUSIG_PARTIAL_SIZE];
    CHECK(p521_musig_partial_sig_verify(ctx, psigs[0], pubnonces[0], pks[0], &desync_ka, &session) == P521_ERR_INVALID_ARG);
    CHECK(p521_musig_partial_sign(ctx, dummy_psig, &sn1, sks[0], &desync_ka, &session) == P521_ERR_INVALID_ARG);
    CHECK(sn1.magic == 0);

    /* All-zero aggnonce (R' = O -> R = G fallback) must pass nonce_process & fail partial_sig_agg */
    uint8_t zero_aggnonce[P521_MUSIG_AGGNONCE_SIZE] = {0};
    p521_musig_session_t inf_sess;
    CHECK(p521_musig_nonce_process(ctx, &inf_sess, zero_aggnonce, msg, sizeof(msg) - 1, &keyagg) == P521_OK);
    CHECK(p521_musig_partial_sig_agg(ctx, bad_final_sig, &inf_sess, psig_ptrs, N_SIGNERS) == P521_ERR_VERIFY_FAILED);
}

/* ============================================================================
 * 5. FROST (Trusted Dealer + Pedersen DKG + 2-Round Signing)
 * ============================================================================ */

static void test_frost_sign_subset(p521_ctx_t *ctx,
                                   const p521_frost_key_share_t *all_shares,
                                   const p521_frost_pub_share_t *all_pubs,
                                   const size_t *subset_idx,
                                   size_t k,
                                   const char *msg_str) {
    const uint8_t *msg = (const uint8_t *)msg_str;
    size_t msg_len = strlen(msg_str);

    p521_frost_secnonce_t *secnonces = calloc(k, sizeof(*secnonces));
    p521_frost_commitment_t *comms = calloc(k, sizeof(*comms));
    p521_frost_sig_share_t *sig_shares = calloc(k, sizeof(*sig_shares));
    p521_frost_pub_share_t *sub_pubs = calloc(k, sizeof(*sub_pubs));
    CHECK(secnonces && comms && sig_shares && sub_pubs);

    /* Round 1 (intentionally put in reverse order to test sorting) */
    for (size_t i = 0; i < k; ++i) {
        size_t idx = subset_idx[k - 1 - i];
        CHECK(p521_frost_nonce_gen(ctx, &secnonces[i], &comms[i], &all_shares[idx], NULL) == P521_OK);
        sub_pubs[i] = all_pubs[idx];
    }

    /* Round 2 */
    for (size_t i = 0; i < k; ++i) {
        size_t idx = subset_idx[k - 1 - i];
        CHECK(p521_frost_sign_share(ctx, &sig_shares[i], &secnonces[i],
                                    &all_shares[idx], comms, k, msg, msg_len) == P521_OK);
        /* Nonce reuse protection */
        p521_frost_sig_share_t dummy;
        CHECK(p521_frost_sign_share(ctx, &dummy, &secnonces[i],
                                    &all_shares[idx], comms, k, msg, msg_len) == P521_ERR_NONCE_REUSED);
    }

    /* Cheater detection */
    sig_shares[0].share[10] ^= 0x01;
    CHECK(p521_frost_verify_share(ctx, &sig_shares[0], &sub_pubs[0],
                                  all_shares[0].group_pubkey, comms, k,
                                  msg, msg_len) == P521_ERR_VERIFY_FAILED);
    sig_shares[0].share[10] ^= 0x01;

    /* Aggregate & verify with standard BIP340 Schnorr verify */
    uint8_t sig[P521_SIG_SIZE];
    CHECK(p521_frost_aggregate(ctx, sig, all_shares[0].group_pubkey,
                               comms, k, sig_shares, k, sub_pubs,
                               msg, msg_len) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, sig, msg, msg_len, all_shares[0].group_pubkey + 1) == P521_OK);

    free(secnonces);
    free(comms);
    free(sig_shares);
    free(sub_pubs);
}

static void test_frost(p521_ctx_t *ctx) {
    printf("[5/6] Testing FROST (Trusted Dealer 3-of-5 + Pedersen DKG 2-of-3)...\n");

    /* 5a. Trusted dealer 3-of-5 */
    enum { T = 3, N = 5 };
    p521_frost_key_share_t shares[N];
    p521_frost_pub_share_t pubs[N];
    uint8_t vss[T][P521_PUBKEY_SIZE];

    CHECK(p521_frost_keygen_dealer(ctx, T, N, NULL, shares, vss) == P521_OK);
    for (size_t i = 0; i < N; ++i) {
        pubs[i].id = shares[i].id;
        memcpy(pubs[i].public_share, shares[i].public_share, P521_PUBKEY_SIZE);
    }

    const size_t s1[3] = { 0, 2, 4 };
    const size_t s2[3] = { 1, 2, 3 };
    const size_t s3[4] = { 0, 1, 3, 4 };
    test_frost_sign_subset(ctx, shares, pubs, s1, 3, "FROST dealer subset {1,3,5}");
    test_frost_sign_subset(ctx, shares, pubs, s2, 3, "FROST dealer subset {2,3,4}");
    test_frost_sign_subset(ctx, shares, pubs, s3, 4, "FROST dealer 4-of-5 subset");

    /* 5b. Pedersen DKG 2-of-3 */
    enum { DKG_T = 2, DKG_N = 3 };
    p521_frost_dkg_secret_t dkg_sec[DKG_N];
    p521_frost_dkg_r1_pkg_t r1[DKG_N];
    p521_frost_dkg_r2_pkg_t r2_sent[DKG_N][DKG_N];
    p521_frost_dkg_r2_pkg_t r2_recv[DKG_N][DKG_N];
    p521_frost_key_share_t  dkg_shares[DKG_N];
    p521_frost_pub_share_t  dkg_pubs[DKG_N];

    for (uint32_t i = 0; i < DKG_N; ++i) {
        CHECK(p521_frost_dkg_round1(ctx, i + 1, DKG_T, DKG_N, &dkg_sec[i], &r1[i]) == P521_OK);
    }
    for (uint32_t i = 0; i < DKG_N; ++i) {
        CHECK(p521_frost_dkg_round2(ctx, &dkg_sec[i], r1, DKG_N, r2_sent[i]) == P521_OK);
    }
    /* Route Round 2 packages from sender i to receiver j */
    for (uint32_t i = 0; i < DKG_N; ++i) {
        for (uint32_t j = 0; j < DKG_N; ++j) {
            r2_recv[j][i] = r2_sent[i][j];
        }
    }
    for (uint32_t j = 0; j < DKG_N; ++j) {
        CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[j], r1, DKG_N, r2_recv[j], DKG_N,
                                      &dkg_shares[j], j == 0 ? dkg_pubs : NULL) == P521_OK);
    }
    /* All participants must agree on the same group pubkey */
    for (uint32_t j = 1; j < DKG_N; ++j) {
        CHECK(memcmp(dkg_shares[0].group_pubkey, dkg_shares[j].group_pubkey, P521_PUBKEY_SIZE) == 0);
    }

    const size_t d1[2] = { 0, 1 };
    const size_t d2[2] = { 1, 2 };
    const size_t d3[2] = { 0, 2 };
    test_frost_sign_subset(ctx, dkg_shares, dkg_pubs, d1, 2, "FROST DKG subset {1,2}");
    test_frost_sign_subset(ctx, dkg_shares, dkg_pubs, d2, 2, "FROST DKG subset {2,3}");
    test_frost_sign_subset(ctx, dkg_shares, dkg_pubs, d3, 2, "FROST DKG subset {1,3}");

    /* 5c. FROST security regression checks */
    /* MitM replacing participant 1's own R1 package with a valid-PoK attacker package must fail */
    p521_frost_dkg_secret_t evil_sec;
    p521_frost_dkg_r1_pkg_t evil_r1_1;
    CHECK(p521_frost_dkg_round1(ctx, 1, DKG_T, DKG_N, &evil_sec, &evil_r1_1) == P521_OK);
    p521_frost_dkg_r1_pkg_t mitm_r1[DKG_N] = { evil_r1_1, r1[1], r1[2] };
    p521_frost_dkg_r2_pkg_t tmp_r2[DKG_N];
    p521_frost_key_share_t tmp_ks;
    CHECK(p521_frost_dkg_round2(ctx, &dkg_sec[0], mitm_r1, DKG_N, tmp_r2) == P521_ERR_VERIFY_FAILED);
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], mitm_r1, DKG_N, r2_recv[0], DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_VERIFY_FAILED);

    /* Tampered self R2 share in finalize must fail */
    p521_frost_dkg_r2_pkg_t bad_self_r2[DKG_N];
    memcpy(bad_self_r2, r2_recv[0], sizeof(bad_self_r2));
    bad_self_r2[0].share[P521_SCALAR_SIZE - 1] ^= 0x01;
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], r1, DKG_N, bad_self_r2, DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_VERIFY_FAILED);

    /* NULL commitments / duplicate IDs in finalize must fail cleanly (no crash) */
    p521_frost_dkg_r1_pkg_t null_comm_r1[DKG_N] = { r1[0], r1[1], r1[2] };
    null_comm_r1[2].commitments = NULL;
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], null_comm_r1, DKG_N, r2_recv[0], DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_INVALID_ARG);
    p521_frost_dkg_r1_pkg_t dup_r1[DKG_N] = { r1[0], r1[1], r1[1] };
    CHECK(p521_frost_dkg_finalize(ctx, &dkg_sec[0], dup_r1, DKG_N, r2_recv[0], DKG_N,
                                  &tmp_ks, NULL) == P521_ERR_DUPLICATE_ID);

    p521_frost_dkg_secret_free(&evil_sec);
    p521_frost_dkg_r1_pkg_free(&evil_r1_1);

    /* Repeated static aux_rand in frost_nonce_gen MUST produce distinct nonces (CSPRNG hedging) */
    uint8_t static_aux[P521_AUX_RAND_SIZE] = {0x42};
    p521_frost_secnonce_t sn_a, sn_b;
    p521_frost_commitment_t cm_a, cm_b;
    CHECK(p521_frost_nonce_gen(ctx, &sn_a, &cm_a, &dkg_shares[0], static_aux) == P521_OK);
    CHECK(p521_frost_nonce_gen(ctx, &sn_b, &cm_b, &dkg_shares[0], static_aux) == P521_OK);
    CHECK(memcmp(cm_a.hiding, cm_b.hiding, P521_PUBKEY_SIZE) != 0);

    /* RFC 9591 §5.2: tampering with signer's own (D_i, E_i) in commitments must fail & wipe secnonce */
    p521_frost_commitment_t sign_comms[2] = { cm_a, cm_b };
    CHECK(p521_frost_nonce_gen(ctx, &sn_b, &sign_comms[1], &dkg_shares[1], NULL) == P521_OK);
    /* Replace signer 1's hiding commitment with signer 2's valid point */
    memcpy(sign_comms[0].hiding, sign_comms[1].hiding, P521_PUBKEY_SIZE);
    p521_frost_sig_share_t bad_sig_sh;
    CHECK(p521_frost_sign_share(ctx, &bad_sig_sh, &sn_a, &dkg_shares[0],
                                sign_comms, 2, (const uint8_t *)"tampered", 8) == P521_ERR_VERIFY_FAILED);
    CHECK(sn_a.magic == 0);
    p521_memzero(&sn_b, sizeof(sn_b));

    /* Out-of-range max_signers (including UINT32_MAX) must reject without overflow */
    CHECK(p521_frost_keygen_dealer(ctx, 2, UINT32_MAX, NULL, shares, NULL) == P521_ERR_INVALID_ARG);

    for (uint32_t i = 0; i < DKG_N; ++i) {
        p521_frost_dkg_secret_free(&dkg_sec[i]);
        p521_frost_dkg_r1_pkg_free(&r1[i]);
    }
}

/* ============================================================================
 * 6. BIP32 HD Key Derivation
 * ============================================================================ */

static void test_bip32(p521_ctx_t *ctx) {
    printf("[6/6] Testing BIP32 HD key derivation...\n");

    uint8_t seed[32];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)i;

    uint8_t expected_master_sk[P521_SCALAR_SIZE];
    uint8_t expected_master_cc[P521_BIP32_CHAINCODE_SIZE];
    uint8_t expected_child_sk[P521_SCALAR_SIZE];
    uint8_t expected_child_cc[P521_BIP32_CHAINCODE_SIZE];

    hex_to_bytes(expected_master_sk, sizeof(expected_master_sk),
        "01c473ca140b5852724a4ae12125e29d8cd5b4252c30fcc7c140614ee6bf36384a95"
        "6fa357a5440412a4a3338de149420c21dd6dbe78d77c79f305b14fc416c1b992");
    hex_to_bytes(expected_master_cc, sizeof(expected_master_cc),
        "a3a22f3b098e6e919d8eb7fd62b514d3dd408716133b68dde17445d595044f4da805"
        "ff25d0aeebf1e8917abbb53177db0f7ebca2072a9ddc0ef1e5b8bb21a3ef");
    hex_to_bytes(expected_child_sk, sizeof(expected_child_sk),
        "000c0740638844e979e190e682849955239e6088d09e806f33aabcd6a64379487367"
        "b323fc5e56edf52c3e1ec43f748924a3e7ebea292baf20c1b9d434e656977c95");
    hex_to_bytes(expected_child_cc, sizeof(expected_child_cc),
        "4d7cc2abe588f70bc0689096a28ca75bd7722ed7a61ed44da448bd88080b1fadc4c3"
        "065b5a5d08a54c82b02ba9ed9cb816ce4d5148925ad92ab0b4732f118b19");

    p521_bip32_xprv_t master, child;
    CHECK(p521_bip32_master_from_seed(ctx, &master, seed, sizeof(seed)) == P521_OK);
    CHECK(memcmp(master.seckey, expected_master_sk, P521_SCALAR_SIZE) == 0);
    CHECK(memcmp(master.chain_code, expected_master_cc, P521_BIP32_CHAINCODE_SIZE) == 0);

    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/44'/0'/0'/0/0") == P521_OK);
    CHECK(child.depth == 5);
    CHECK(memcmp(child.seckey, expected_child_sk, P521_SCALAR_SIZE) == 0);
    CHECK(memcmp(child.chain_code, expected_child_cc, P521_BIP32_CHAINCODE_SIZE) == 0);

    /* Non-hardened CKDpriv vs CKDpub commutativity */
    p521_bip32_xprv_t acct, priv_child;
    p521_bip32_xpub_t acct_xpub, pub_child1, pub_child2;
    CHECK(p521_bip32_derive_path(ctx, &acct, &master, "m/44'/0'/0'") == P521_OK);
    CHECK(p521_bip32_xpub_from_xprv(ctx, &acct_xpub, &acct) == P521_OK);
    CHECK(p521_bip32_derive_xprv(ctx, &priv_child, &acct, 7) == P521_OK);
    CHECK(p521_bip32_xpub_from_xprv(ctx, &pub_child1, &priv_child) == P521_OK);
    CHECK(p521_bip32_derive_xpub(ctx, &pub_child2, &acct_xpub, 7) == P521_OK);
    CHECK(memcmp(pub_child1.pubkey, pub_child2.pubkey, P521_PUBKEY_SIZE) == 0);
    CHECK(memcmp(pub_child1.chain_code, pub_child2.chain_code, P521_BIP32_CHAINCODE_SIZE) == 0);
    CHECK(memcmp(pub_child1.parent_fingerprint, pub_child2.parent_fingerprint, 4) == 0);

    /* Hardened xpub derivation must fail */
    CHECK(p521_bip32_derive_xpub(ctx, &pub_child2, &acct_xpub, P521_BIP32_HARDENED_BIT) == P521_ERR_INVALID_ARG);

    /* Malformed paths and non-master/invalid keys on "m" must fail */
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "44'/0") == P521_ERR_INVALID_PATH);
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/44'/") == P521_ERR_INVALID_PATH);
    CHECK(p521_bip32_derive_path(ctx, &child, &master, "m/-1") == P521_ERR_INVALID_PATH);
    CHECK(p521_bip32_derive_path(ctx, &child, &acct, "m/0") == P521_ERR_INVALID_PATH);
    p521_bip32_xprv_t zero_master = master;
    memset(zero_master.seckey, 0, sizeof(zero_master.seckey));
    CHECK(p521_bip32_derive_path(ctx, &child, &zero_master, "m") == P521_ERR_INVALID_KEY);

    /* Sign with derived child key and verify against xpub's x-only key */
    const uint8_t msg[] = "HD derived P-521 Schnorr";
    uint8_t sig[P521_SIG_SIZE];
    CHECK(p521_schnorr_sign(ctx, sig, msg, sizeof(msg) - 1, priv_child.seckey, NULL) == P521_OK);
    CHECK(p521_schnorr_verify(ctx, sig, msg, sizeof(msg) - 1, pub_child2.pubkey + 1) == P521_OK);
}

#if defined(P521_RUN_PTHREAD_TEST)
typedef struct {
    p521_ctx_t *ctx;
    uint32_t thread_id;
} thread_test_arg_t;

static void *concurrent_ctx_worker(void *arg) {
    const thread_test_arg_t *ta = (const thread_test_arg_t *)arg;
    uint8_t sk[P521_SCALAR_SIZE];
    uint8_t xpk[P521_XONLY_PUBKEY_SIZE];
    uint8_t sig[P521_SIG_SIZE];
    uint8_t msg[16];
    memset(msg, (int)(ta->thread_id + 1U), sizeof(msg));

    for (int iter = 0; iter < 8; ++iter) {
        CHECK(p521_seckey_generate(ta->ctx, sk) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ta->ctx, xpk, NULL, sk) == P521_OK);
        CHECK(p521_schnorr_sign(ta->ctx, sig, msg, sizeof(msg), sk, NULL) == P521_OK);
        CHECK(p521_schnorr_verify(ta->ctx, sig, msg, sizeof(msg), xpk) == P521_OK);
    }
    return NULL;
}

static void test_thread_safety(p521_ctx_t *ctx) {
    printf("[7/7] Testing concurrent multi-threaded sign/verify on shared p521_ctx_t...\n");
    enum { N_THREADS = 4 };
    pthread_t tids[N_THREADS];
    thread_test_arg_t args[N_THREADS];
    for (uint32_t i = 0; i < N_THREADS; ++i) {
        args[i].ctx = ctx;
        args[i].thread_id = i;
        CHECK(pthread_create(&tids[i], NULL, concurrent_ctx_worker, &args[i]) == 0);
    }
    for (uint32_t i = 0; i < N_THREADS; ++i) {
        CHECK(pthread_join(tids[i], NULL) == 0);
    }
}
#endif

int main(void) {
    p521_ctx_t *ctx = p521_ctx_create();
    CHECK(ctx != NULL);

    test_keys_and_points(ctx);
    test_schnorr(ctx);
    test_tweaking(ctx);
    test_musig2(ctx);
    test_frost(ctx);
    test_bip32(ctx);
#if defined(P521_RUN_PTHREAD_TEST)
    test_thread_safety(ctx);
#endif

    p521_ctx_destroy(ctx);
    printf("\nALL TESTS PASSED.\n");
    return 0;
}
