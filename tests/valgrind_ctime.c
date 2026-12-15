/*
 * Valgrind constant-time test suite for p521-schnorr.
 *
 * Marks secret keys, nonces, seeds, tweaks, and shares as undefined memory
 * (VALGRIND_MAKE_MEM_UNDEFINED) so Valgrind Memcheck immediately aborts if
 * the compiler emits any secret-dependent branch or memory-address lookup.
 *
 * Run on Linux under Valgrind:
 *   cmake -S . -B build-ct -DCMAKE_BUILD_TYPE=Release -DP521_BUILD_CTIME_TEST=ON
 *   cmake --build build-ct -j
 *   valgrind --error-exitcode=42 ./build-ct/valgrind_ctime_p521
 */
#include "p521_schnorr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(P521_VALGRIND_CTIME)
#include <valgrind/memcheck.h>
#define CT_SECRET(ptr, len) ((void)VALGRIND_MAKE_MEM_UNDEFINED((ptr), (len)))
#define CT_PUBLIC(ptr, len) ((void)VALGRIND_MAKE_MEM_DEFINED((ptr), (len)))
#else
#define CT_SECRET(ptr, len) ((void)(ptr), (void)(len))
#define CT_PUBLIC(ptr, len) ((void)(ptr), (void)(len))
#endif

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "CT test failed at line %d: %s\n", __LINE__, #expr); \
    exit(EXIT_FAILURE); \
} } while (0)

int main(void) {
    p521_ctx_t *ctx = p521_ctx_create();
    CHECK(ctx != NULL);

    const uint8_t msg[32] = {
        0x50, 0x35, 0x32, 0x31, 0x2d, 0x63, 0x74, 0x69,
        0x6d, 0x65, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x21
    };

    /* 1. Key verification, pubkey creation, keypair creation, Schnorr signing */
    {
        uint8_t sk[P521_SCALAR_SIZE];
        uint8_t aux[P521_AUX_RAND_SIZE] = { 0xA5 };
        uint8_t pk[P521_PUBKEY_SIZE];
        uint8_t xpk[P521_XONLY_PUBKEY_SIZE];
        uint8_t sig[P521_SIG_SIZE];
        p521_keypair_t kp;
        int parity = 0;

        CHECK(p521_seckey_generate(ctx, sk) == P521_OK);

        CT_SECRET(sk, sizeof(sk));
        CT_SECRET(aux, sizeof(aux));

        CHECK(p521_seckey_verify(ctx, sk) == P521_OK);
        CHECK(p521_pubkey_create(ctx, pk, sk) == P521_OK);
        CHECK(p521_xonly_pubkey_create(ctx, xpk, &parity, sk) == P521_OK);
        CHECK(p521_keypair_create(ctx, &kp, sk) == P521_OK);
        CHECK(p521_schnorr_sign(ctx, sig, msg, sizeof(msg), sk, aux) == P521_OK);

        CT_PUBLIC(sig, sizeof(sig));
        CT_PUBLIC(xpk, sizeof(xpk));
        CHECK(p521_schnorr_verify(ctx, sig, msg, sizeof(msg), xpk) == P521_OK);

        CHECK(p521_schnorr_sign_keypair(ctx, sig, msg, sizeof(msg), &kp, aux) == P521_OK);
        CT_PUBLIC(sig, sizeof(sig));
        CHECK(p521_schnorr_verify(ctx, sig, msg, sizeof(msg), xpk) == P521_OK);

        /* 2. Plain & x-only secret tweaking */
        uint8_t tweak[P521_SCALAR_SIZE] = { 0 };
        uint8_t sk_tw[P521_SCALAR_SIZE];
        tweak[P521_SCALAR_SIZE - 1] = 0x37;
        CT_SECRET(tweak, sizeof(tweak));

        CHECK(p521_seckey_tweak_add(ctx, sk_tw, sk, tweak) == P521_OK);
        CHECK(p521_xonly_seckey_tweak_add(ctx, sk_tw, sk, tweak) == P521_OK);
        CHECK(p521_keypair_xonly_tweak_add(ctx, &kp, tweak) == P521_OK);

        p521_memzero(sk, sizeof(sk));
        p521_memzero(sk_tw, sizeof(sk_tw));
        p521_memzero(&kp, sizeof(kp));
    }

    /* 3. MuSig2 nonce_gen & partial_sign */
    {
        uint8_t sk[2][P521_SCALAR_SIZE];
        uint8_t pk[2][P521_PUBKEY_SIZE];
        const uint8_t *pks[2] = { pk[0], pk[1] };
        for (int i = 0; i < 2; ++i) {
            CHECK(p521_seckey_generate(ctx, sk[i]) == P521_OK);
            CHECK(p521_pubkey_create(ctx, pk[i], sk[i]) == P521_OK);
        }

        p521_musig_keyagg_t cache;
        uint8_t agg_xpk[P521_XONLY_PUBKEY_SIZE];
        CHECK(p521_musig_keyagg(ctx, &cache, agg_xpk, pks, 2) == P521_OK);

        CT_SECRET(sk[0], sizeof(sk[0]));
        CT_SECRET(sk[1], sizeof(sk[1]));

        p521_musig_secnonce_t sn[2];
        uint8_t pn[2][P521_MUSIG_PUBNONCE_SIZE];
        const uint8_t *pns[2] = { pn[0], pn[1] };
        uint8_t srand[P521_AUX_RAND_SIZE] = { 0x19 };
        CT_SECRET(srand, sizeof(srand));

        for (int i = 0; i < 2; ++i) {
            CHECK(p521_musig_nonce_gen(ctx, &sn[i], pn[i], srand, sk[i], pk[i],
                                       agg_xpk, msg, sizeof(msg), NULL, 0) == P521_OK);
            CT_PUBLIC(pn[i], sizeof(pn[i]));
        }

        uint8_t aggnonce[P521_MUSIG_AGGNONCE_SIZE];
        p521_musig_session_t sess;
        CHECK(p521_musig_nonce_agg(ctx, aggnonce, pns, 2) == P521_OK);
        CHECK(p521_musig_nonce_process(ctx, &sess, aggnonce, msg, sizeof(msg), &cache) == P521_OK);

        uint8_t psig[2][P521_MUSIG_PARTIAL_SIZE];
        const uint8_t *psigs[2] = { psig[0], psig[1] };
        for (int i = 0; i < 2; ++i) {
            CHECK(p521_musig_partial_sign(ctx, psig[i], &sn[i], sk[i], &cache, &sess) == P521_OK);
            CT_PUBLIC(psig[i], sizeof(psig[i]));
        }

        uint8_t sig[P521_SIG_SIZE];
        CHECK(p521_musig_partial_sig_agg(ctx, sig, &sess, psigs, 2) == P521_OK);
        CHECK(p521_schnorr_verify(ctx, sig, msg, sizeof(msg), agg_xpk) == P521_OK);

        p521_memzero(sk, sizeof(sk));
    }

    /* 4. FROST nonce_gen, sign_share, and key_share_tweak_add */
    {
        p521_frost_key_share_t shares[3];
        CHECK(p521_frost_keygen_dealer(ctx, 2, 3, NULL, shares, NULL) == P521_OK);

        uint8_t tweak[P521_SCALAR_SIZE] = { 0 };
        tweak[P521_SCALAR_SIZE - 1] = 0x55;
        CT_SECRET(tweak, sizeof(tweak));
        for (int i = 0; i < 2; ++i) {
            CT_SECRET(shares[i].secret_share, sizeof(shares[i].secret_share));
            CHECK(p521_frost_key_share_tweak_add(ctx, &shares[i], &shares[i], tweak, 1) == P521_OK);
        }

        const p521_frost_signer_t signers[2] = {
            { shares[0].id, P521_FROST_PROFILE_ID },
            { shares[1].id, P521_FROST_PROFILE_ID }
        };
        const p521_frost_roster_t roster = { P521_FROST_PROFILE_ID, signers, 2 };
        p521_frost_secnonce_t sn[2];
        p521_frost_commitment_t cm[2];
        p521_frost_sig_share_t z[2];
        uint8_t aux[P521_AUX_RAND_SIZE] = { 0x77 };
        CT_SECRET(aux, sizeof(aux));

        for (int i = 0; i < 2; ++i) {
            CHECK(p521_frost_nonce_gen(ctx, &sn[i], &cm[i], &shares[i], &roster, aux) == P521_OK);
            CT_PUBLIC(&cm[i], sizeof(cm[i]));
        }
        for (int i = 0; i < 2; ++i) {
            CHECK(p521_frost_sign_share(ctx, &z[i], &sn[i], &shares[i], cm, 2, msg, sizeof(msg)) == P521_OK);
            CT_PUBLIC(&z[i], sizeof(z[i]));
        }

        uint8_t sig[P521_SIG_SIZE];
        CHECK(p521_frost_aggregate(ctx, sig, shares[0].group_pubkey, cm, 2, z, 2, NULL,
                                   msg, sizeof(msg)) == P521_OK);
        CHECK(p521_schnorr_verify(ctx, sig, msg, sizeof(msg), shares[0].group_pubkey + 1) == P521_OK);

        p521_memzero(shares, sizeof(shares));
    }

    /* 5. BIP32 master_from_seed & derive_xprv (hardened + non-hardened) */
    {
        uint8_t seed[32];
        for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)(i + 1U);
        CT_SECRET(seed, sizeof(seed));

        p521_bip32_xprv_t master, child_h, child_n;
        CHECK(p521_bip32_master_from_seed(ctx, &master, seed, sizeof(seed)) == P521_OK);
        CHECK(p521_bip32_derive_xprv(ctx, &child_h, &master, P521_BIP32_HARDENED_BIT | 44U) == P521_OK);
        CHECK(p521_bip32_derive_xprv(ctx, &child_n, &child_h, 0U) == P521_OK);

        p521_memzero(&master, sizeof(master));
        p521_memzero(&child_h, sizeof(child_h));
        p521_memzero(&child_n, sizeof(child_n));
    }

    p521_ctx_destroy(ctx);
    printf("All constant-time Valgrind checks passed.\n");
    return 0;
}
