#ifndef P521_SCHNORR_H
#define P521_SCHNORR_H

#include <stddef.h>
#include <stdint.h>

#define P521_SCHNORR_VERSION "0.3.0"
#define P521_SCHNORR_ABI_VERSION 3

/* Keep C source names stable. ABI-incompatible objects must fail to link,
 * even when a caller only uses one entry point from the static archive. */
#define P521_ABI_SYMBOL_(name, abi) p521_##name##_abi##abi
#define P521_ABI_SYMBOL(name, abi) P521_ABI_SYMBOL_(name, abi)
#define P521_API(name) P521_ABI_SYMBOL(name, P521_SCHNORR_ABI_VERSION)
#define p521_ctx_create                           P521_API(ctx_create)
#define p521_ctx_destroy                          P521_API(ctx_destroy)
#define p521_memzero                              P521_API(memzero)
#define p521_seckey_generate                      P521_API(seckey_generate)
#define p521_seckey_verify                        P521_API(seckey_verify)
#define p521_pubkey_create                        P521_API(pubkey_create)
#define p521_xonly_pubkey_create                  P521_API(xonly_pubkey_create)
#define p521_xonly_pubkey_from_pubkey             P521_API(xonly_pubkey_from_pubkey)
#define p521_pubkey_verify                        P521_API(pubkey_verify)
#define p521_xonly_pubkey_verify                  P521_API(xonly_pubkey_verify)
#define p521_keypair_create                       P521_API(keypair_create)
#define p521_keypair_pub                          P521_API(keypair_pub)
#define p521_keypair_xonly_pub                    P521_API(keypair_xonly_pub)
#define p521_keypair_sec                          P521_API(keypair_sec)
#define p521_tagged_hash                          P521_API(tagged_hash)
#define p521_schnorr_sign                         P521_API(schnorr_sign)
#define p521_schnorr_sign_and_verify              P521_API(schnorr_sign_and_verify)
#define p521_schnorr_sign_keypair                 P521_API(schnorr_sign_keypair)
#define p521_schnorr_sign_keypair_and_verify      P521_API(schnorr_sign_keypair_and_verify)
#define p521_schnorr_verify                       P521_API(schnorr_verify)
#define p521_schnorr_batch_verify                 P521_API(schnorr_batch_verify)
#define p521_seckey_tweak_add                     P521_API(seckey_tweak_add)
#define p521_pubkey_tweak_add                     P521_API(pubkey_tweak_add)
#define p521_xonly_seckey_tweak_add               P521_API(xonly_seckey_tweak_add)
#define p521_xonly_pubkey_tweak_add               P521_API(xonly_pubkey_tweak_add)
#define p521_keypair_xonly_tweak_add              P521_API(keypair_xonly_tweak_add)
#define p521_musig_keyagg                         P521_API(musig_keyagg)
#define p521_musig_keyagg_tweak                   P521_API(musig_keyagg_tweak)
#define p521_musig_nonce_gen                      P521_API(musig_nonce_gen)
#define p521_musig_nonce_agg                      P521_API(musig_nonce_agg)
#define p521_musig_nonce_process                  P521_API(musig_nonce_process)
#define p521_musig_partial_sign                   P521_API(musig_partial_sign)
#define p521_musig_partial_sign_and_verify        P521_API(musig_partial_sign_and_verify)
#define p521_musig_partial_sig_verify             P521_API(musig_partial_sig_verify)
#define p521_musig_partial_sig_agg                P521_API(musig_partial_sig_agg)
#define p521_frost_keygen_dealer                  P521_API(frost_keygen_dealer)
#define p521_frost_dkg_round1                     P521_API(frost_dkg_round1)
#define p521_frost_dkg_secret_free                P521_API(frost_dkg_secret_free)
#define p521_frost_dkg_r1_pkg_free                P521_API(frost_dkg_r1_pkg_free)
#define p521_frost_dkg_round2                     P521_API(frost_dkg_round2)
#define p521_frost_dkg_finalize                   P521_API(frost_dkg_finalize)
#define p521_frost_check_roster                   P521_API(frost_check_roster)
#define p521_frost_nonce_gen                      P521_API(frost_nonce_gen)
#define p521_frost_sign_share                     P521_API(frost_sign_share)
#define p521_frost_sign_share_and_verify          P521_API(frost_sign_share_and_verify)
#define p521_frost_verify_share                   P521_API(frost_verify_share)
#define p521_frost_aggregate                      P521_API(frost_aggregate)
#define p521_frost_key_share_tweak_add            P521_API(frost_key_share_tweak_add)
#define p521_frost_pub_share_tweak_add            P521_API(frost_pub_share_tweak_add)
#define p521_bip32_master_from_seed               P521_API(bip32_master_from_seed)
#define p521_bip32_xpub_from_xprv                 P521_API(bip32_xpub_from_xprv)
#define p521_bip32_derive_xprv                    P521_API(bip32_derive_xprv)
#define p521_bip32_derive_xpub                    P521_API(bip32_derive_xpub)
#define p521_bip32_derive_path                    P521_API(bip32_derive_path)
#define p521_bip32_derive_xpub_path               P521_API(bip32_derive_xpub_path)
#define p521_bip32_xprv_serialize                 P521_API(bip32_xprv_serialize)
#define p521_bip32_xprv_deserialize               P521_API(bip32_xprv_deserialize)
#define p521_bip32_xpub_serialize                 P521_API(bip32_xpub_serialize)
#define p521_bip32_xpub_deserialize               P521_API(bip32_xpub_deserialize)

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Sizes & Constants
 * ============================================================================ */

#define P521_SCALAR_SIZE          66  /* 521-bit scalar, big-endian */
#define P521_XONLY_PUBKEY_SIZE    66  /* BIP340-style x-only public key (even y) */
#define P521_PUBKEY_SIZE          67  /* SEC1 compressed public key (0x02/0x03 || x) */
#define P521_SIG_SIZE             132 /* BIP340-style Schnorr signature (R.x || s) */
#define P521_AUX_RAND_SIZE        32  /* 256-bit auxiliary randomness (BIP340 / SHRINCSnet) */
#define P521_HASH_SIZE            64  /* 512-bit SHA-512 digest / tag hash */

#define P521_MUSIG_PUBNONCE_SIZE  134 /* compress(R1) || compress(R2) */
#define P521_MUSIG_AGGNONCE_SIZE  134 /* compress(R1_agg) || compress(R2_agg) */
#define P521_MUSIG_PARTIAL_SIZE   66  /* partial signature scalar */

#define P521_BIP32_CHAINCODE_SIZE 64  /* 512-bit chain code */
#define P521_BIP32_EXTKEY_SIZE    140 /* depth(1) || fp(4) || idx(4) || cc(64) || key(67) */
#define P521_BIP32_HARDENED_BIT   0x80000000U

#define P521_FROST_MAX_PARTICIPANTS 65535U /* Upper bound on FROST group size */
#define P521_FROST_PROFILE_ID 3U           /* P-521 FROST SHA-512 transcript, encoded as be32 */

/* ============================================================================
 * Error Codes
 * ============================================================================ */

typedef enum {
    P521_OK = 0,
    P521_ERR_INVALID_ARG = -1,
    P521_ERR_INVALID_KEY = -2,
    P521_ERR_INVALID_POINT = -3,
    P521_ERR_INVALID_SCALAR = -4,
    P521_ERR_VERIFY_FAILED = -5,
    P521_ERR_NONCE_REUSED = -6,
    P521_ERR_ALLOC = -7,
    P521_ERR_BACKEND = -8,
    P521_ERR_INVALID_PATH = -9,
    P521_ERR_DUPLICATE_ID = -10,
    P521_ERR_THRESHOLD = -11,
    P521_ERR_PROFILE_MISMATCH = -12,
    P521_ERR_ROSTER_MISMATCH = -13
} p521_status_t;

/* ============================================================================
 * Context Management
 * ============================================================================ */

typedef struct p521_ctx p521_ctx_t;

/**
 * Create a new P-521 context. Caller owns and must free with p521_ctx_destroy.
 * THREAD SAFETY: Once created, a `p521_ctx_t` is immutable and safe to share
 * concurrently across threads without external locking.
 */
p521_ctx_t *p521_ctx_create(void);

/** Destroy a P-521 context and release backend resources. */
void p521_ctx_destroy(p521_ctx_t *ctx);

/** Securely wipe memory. */
void p521_memzero(void *ptr, size_t len);

/* ============================================================================
 * Key & Point Utilities
 * ============================================================================ */

/** Generate a cryptographically random P-521 secret key in [1, n-1]. */
p521_status_t p521_seckey_generate(p521_ctx_t *ctx, uint8_t seckey[P521_SCALAR_SIZE]);

/** Verify that a 66-byte secret key is canonical and in [1, n-1]. */
p521_status_t p521_seckey_verify(p521_ctx_t *ctx, const uint8_t seckey[P521_SCALAR_SIZE]);

/** Derive a 67-byte SEC1 compressed public key from a secret key. */
p521_status_t p521_pubkey_create(p521_ctx_t *ctx,
                                 uint8_t pubkey[P521_PUBKEY_SIZE],
                                 const uint8_t seckey[P521_SCALAR_SIZE]);

/** Derive a 66-byte x-only public key (and optional y_parity: 0=even, 1=odd). */
p521_status_t p521_xonly_pubkey_create(p521_ctx_t *ctx,
                                       uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                       int *y_parity,
                                       const uint8_t seckey[P521_SCALAR_SIZE]);

/** Convert a 67-byte compressed pubkey to 66-byte x-only pubkey (and optional y_parity). */
p521_status_t p521_xonly_pubkey_from_pubkey(p521_ctx_t *ctx,
                                            uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                            int *y_parity,
                                            const uint8_t pubkey[P521_PUBKEY_SIZE]);

/** Validate a 67-byte compressed public key (on curve, non-infinity, canonical). */
p521_status_t p521_pubkey_verify(p521_ctx_t *ctx, const uint8_t pubkey[P521_PUBKEY_SIZE]);

/** Validate a 66-byte x-only public key (canonical x < p, lifts to valid curve point). */
p521_status_t p521_xonly_pubkey_verify(p521_ctx_t *ctx,
                                       const uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE]);

/**
 * Precomputed keypair (secret key + corresponding compressed pubkey).
 * Always construct via `p521_keypair_create`; callers must not mutate fields directly.
 */
typedef struct {
    uint8_t seckey[P521_SCALAR_SIZE];
    uint8_t pubkey[P521_PUBKEY_SIZE];
} p521_keypair_t;

/** Derive a precomputed keypair (secret key + compressed pubkey) for fast signing. */
p521_status_t p521_keypair_create(p521_ctx_t *ctx,
                                  p521_keypair_t *keypair,
                                  const uint8_t seckey[P521_SCALAR_SIZE]);

/** Extract the 67-byte compressed public key from a keypair. */
p521_status_t p521_keypair_pub(p521_ctx_t *ctx,
                               uint8_t pubkey[P521_PUBKEY_SIZE],
                               const p521_keypair_t *keypair);

/** Extract the 66-byte x-only public key (and optional y_parity) from a keypair. */
p521_status_t p521_keypair_xonly_pub(p521_ctx_t *ctx,
                                     uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                     int *y_parity,
                                     const p521_keypair_t *keypair);

/** Extract the 66-byte secret key from a keypair. */
p521_status_t p521_keypair_sec(p521_ctx_t *ctx,
                               uint8_t seckey[P521_SCALAR_SIZE],
                               const p521_keypair_t *keypair);

/* ============================================================================
 * Tagged SHA-512 Helpers
 * ============================================================================ */

/**
 * Compute BIP340-style tagged SHA-512:
 *   SHA512(SHA512(tag) || SHA512(tag) || msg), truncated to `out_len` bytes.
 * Requires 1 <= out_len <= P521_HASH_SIZE (64).
 */
p521_status_t p521_tagged_hash(const char *tag,
                               const uint8_t *msg, size_t msg_len,
                               uint8_t *out, size_t out_len);

/* ============================================================================
 * BIP340-Style Schnorr Signatures
 * ============================================================================ */

/**
 * Sign an arbitrary-length message without verifying the result. All Schnorr
 * signers accept NULL msg for length zero and allow sig to overlap msg.
 * If aux_rand is NULL, 32 bytes of fresh CSPRNG randomness are generated.
 */
p521_status_t p521_schnorr_sign(p521_ctx_t *ctx,
                                uint8_t sig[P521_SIG_SIZE],
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t seckey[P521_SCALAR_SIZE],
                                const uint8_t aux_rand[P521_AUX_RAND_SIZE]);

/**
 * Sign and verify against the derived x-only key before returning the signature.
 * A failed self-check clears sig and returns an error.
 */
p521_status_t p521_schnorr_sign_and_verify(p521_ctx_t *ctx,
                                           uint8_t sig[P521_SIG_SIZE],
                                           const uint8_t *msg, size_t msg_len,
                                           const uint8_t seckey[P521_SCALAR_SIZE],
                                           const uint8_t aux_rand[P521_AUX_RAND_SIZE]);

/**
 * Sign with a trusted, intact keypair without verifying the result. Checks
 * key encodings but assumes the cached public key corresponds to the secret.
 */
p521_status_t p521_schnorr_sign_keypair(p521_ctx_t *ctx,
                                        uint8_t sig[P521_SIG_SIZE],
                                        const uint8_t *msg, size_t msg_len,
                                        const p521_keypair_t *keypair,
                                        const uint8_t aux_rand[P521_AUX_RAND_SIZE]);

/** Sign and verify against the cached x-only key. A failed self-check clears sig. */
p521_status_t p521_schnorr_sign_keypair_and_verify(p521_ctx_t *ctx,
                                                   uint8_t sig[P521_SIG_SIZE],
                                                   const uint8_t *msg, size_t msg_len,
                                                   const p521_keypair_t *keypair,
                                                   const uint8_t aux_rand[P521_AUX_RAND_SIZE]);

/** Verify a 132-byte Schnorr signature against a 66-byte x-only public key. */
p521_status_t p521_schnorr_verify(p521_ctx_t *ctx,
                                  const uint8_t sig[P521_SIG_SIZE],
                                  const uint8_t *msg, size_t msg_len,
                                  const uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE]);

/**
 * Batch-verify `count` Schnorr signatures using random linear combinations.
 * A passing batch is probabilistic. Use p521_schnorr_verify for each
 * signature when individual results are required.
 */
p521_status_t p521_schnorr_batch_verify(p521_ctx_t *ctx,
                                        size_t count,
                                        const uint8_t *const *sigs,
                                        const uint8_t *const *msgs,
                                        const size_t *msg_lens,
                                        const uint8_t *const *xonly_pks);

/* ============================================================================
 * Key Tweaking (Plain & X-Only / Taproot-Style)
 * ============================================================================ */

/** Plain secret key tweak: seckey_out = (seckey + tweak) mod n. */
p521_status_t p521_seckey_tweak_add(p521_ctx_t *ctx,
                                    uint8_t seckey_out[P521_SCALAR_SIZE],
                                    const uint8_t seckey[P521_SCALAR_SIZE],
                                    const uint8_t tweak[P521_SCALAR_SIZE]);

/** Plain compressed pubkey tweak: pubkey_out = pubkey + tweak * G. */
p521_status_t p521_pubkey_tweak_add(p521_ctx_t *ctx,
                                    uint8_t pubkey_out[P521_PUBKEY_SIZE],
                                    const uint8_t pubkey[P521_PUBKEY_SIZE],
                                    const uint8_t tweak[P521_SCALAR_SIZE]);

/**
 * X-only secret key tweak: negate seckey if y(seckey*G) is odd, then add tweak mod n.
 * Matches p521_xonly_pubkey_tweak_add.
 */
p521_status_t p521_xonly_seckey_tweak_add(p521_ctx_t *ctx,
                                          uint8_t seckey_out[P521_SCALAR_SIZE],
                                          const uint8_t seckey[P521_SCALAR_SIZE],
                                          const uint8_t tweak[P521_SCALAR_SIZE]);

/**
 * X-only pubkey tweak: lift xonly_pk to even-y P, compute Q = P + tweak * G,
 * output xbytes(Q) and optional y_parity (0=even, 1=odd).
 */
p521_status_t p521_xonly_pubkey_tweak_add(p521_ctx_t *ctx,
                                          uint8_t xonly_out[P521_XONLY_PUBKEY_SIZE],
                                          int *y_parity,
                                          const uint8_t xonly_pk[P521_XONLY_PUBKEY_SIZE],
                                          const uint8_t tweak[P521_SCALAR_SIZE]);

/**
 * Apply an x-only (Taproot-style) tweak in-place to a precomputed keypair.
 * On failure, `keypair` is zeroized and an error status is returned.
 */
p521_status_t p521_keypair_xonly_tweak_add(p521_ctx_t *ctx,
                                           p521_keypair_t *keypair,
                                           const uint8_t tweak[P521_SCALAR_SIZE]);

/* ============================================================================
 * MuSig2 (BIP327-Adapted for P-521)
 * ============================================================================ */

typedef struct {
    uint8_t Q[P521_PUBKEY_SIZE];         /* Current (possibly tweaked) aggregate pubkey */
    uint8_t keyagg_list_hash[P521_HASH_SIZE]; /* L = H("P521Schnorr/KeyAgg list", pks) */
    uint8_t pk2[P521_PUBKEY_SIZE];       /* Second unique pubkey (or all zeros) */
    int has_pk2;
    uint8_t gacc[P521_SCALAR_SIZE];      /* Accumulated parity factor (1 or n-1) */
    uint8_t tacc[P521_SCALAR_SIZE];      /* Accumulated tweak scalar */
} p521_musig_keyagg_t;

typedef struct {
    uint32_t magic;                      /* Non-zero while unused; cleared on sign */
    uint8_t k1[P521_SCALAR_SIZE];
    uint8_t k2[P521_SCALAR_SIZE];
    uint8_t pubkey[P521_PUBKEY_SIZE];
    uint8_t pubnonce[P521_MUSIG_PUBNONCE_SIZE]; /* Cached R1||R2 for BIP327 self-verify */
} p521_musig_secnonce_t;

typedef struct {
    uint8_t R_x[P521_XONLY_PUBKEY_SIZE]; /* Effective nonce R x-coordinate */
    int r_negated;                       /* 1 if raw R had odd y */
    uint8_t b[P521_SCALAR_SIZE];         /* Nonce coefficient b */
    uint8_t e[P521_SCALAR_SIZE];         /* Challenge scalar e */
    uint8_t Q[P521_PUBKEY_SIZE];         /* Snapshot of aggregate pubkey */
    uint8_t keyagg_list_hash[P521_HASH_SIZE];
    uint8_t pk2[P521_PUBKEY_SIZE];
    int has_pk2;
    uint8_t gacc[P521_SCALAR_SIZE];
    uint8_t tacc[P521_SCALAR_SIZE];
} p521_musig_session_t;

/** Aggregate `n_pubkeys` compressed 67-byte public keys into a MuSig2 keyagg context. */
p521_status_t p521_musig_keyagg(p521_ctx_t *ctx,
                                p521_musig_keyagg_t *keyagg,
                                uint8_t xonly_agg_pk[P521_XONLY_PUBKEY_SIZE],
                                const uint8_t *const *pubkeys,
                                size_t n_pubkeys);

/** Apply a plain (is_xonly=0) or x-only (is_xonly=1) tweak to a MuSig2 aggregate key. */
p521_status_t p521_musig_keyagg_tweak(p521_ctx_t *ctx,
                                      p521_musig_keyagg_t *keyagg,
                                      uint8_t xonly_out[P521_XONLY_PUBKEY_SIZE],
                                      int *y_parity,
                                      const uint8_t tweak[P521_SCALAR_SIZE],
                                      int is_xonly);

/**
 * Generate a MuSig2 secret/public nonce pair.
 * Always samples 32 bytes of fresh CSPRNG randomness; if `session_rand` is non-NULL,
 * it is mixed into the CSPRNG output as additional hedging entropy.
 * seckey, agg_pk, msg, extra_in: optional domain-binding inputs (may be NULL).
 * pubkey: signer's 67-byte compressed public key (required).
 * SECURITY: Never copy or serialize `secnonce`.
 */
p521_status_t p521_musig_nonce_gen(p521_ctx_t *ctx,
                                   p521_musig_secnonce_t *secnonce,
                                   uint8_t pubnonce[P521_MUSIG_PUBNONCE_SIZE],
                                   const uint8_t session_rand[P521_AUX_RAND_SIZE],
                                   const uint8_t seckey[P521_SCALAR_SIZE],
                                   const uint8_t pubkey[P521_PUBKEY_SIZE],
                                   const uint8_t agg_pk[P521_XONLY_PUBKEY_SIZE],
                                   const uint8_t *msg, size_t msg_len,
                                   const uint8_t *extra_in, size_t extra_in_len);

/** Aggregate `n_nonces` 134-byte public nonces into a 134-byte aggregate nonce. */
p521_status_t p521_musig_nonce_agg(p521_ctx_t *ctx,
                                   uint8_t aggnonce[P521_MUSIG_AGGNONCE_SIZE],
                                   const uint8_t *const *pubnonces,
                                   size_t n_nonces);

/** Process aggregate nonce, message, and keyagg context into a signing session. */
p521_status_t p521_musig_nonce_process(p521_ctx_t *ctx,
                                       p521_musig_session_t *session,
                                       const uint8_t aggnonce[P521_MUSIG_AGGNONCE_SIZE],
                                       const uint8_t *msg, size_t msg_len,
                                       const p521_musig_keyagg_t *keyagg);

/**
 * Produce a 66-byte partial signature without verifying the result. Use the
 * session produced by local nonce processing. Both partial signers consume
 * and zeroize secnonce even on failure.
 */
p521_status_t p521_musig_partial_sign(p521_ctx_t *ctx,
                                      uint8_t partial_sig[P521_MUSIG_PARTIAL_SIZE],
                                      p521_musig_secnonce_t *secnonce,
                                      const uint8_t seckey[P521_SCALAR_SIZE],
                                      const p521_musig_keyagg_t *keyagg,
                                      const p521_musig_session_t *session);

/** Verify using the cached public nonce and clear partial_sig on verification failure. */
p521_status_t p521_musig_partial_sign_and_verify(p521_ctx_t *ctx,
                                                 uint8_t partial_sig[P521_MUSIG_PARTIAL_SIZE],
                                                 p521_musig_secnonce_t *secnonce,
                                                 const uint8_t seckey[P521_SCALAR_SIZE],
                                                 const p521_musig_keyagg_t *keyagg,
                                                 const p521_musig_session_t *session);

/** Verify a signer's partial signature against their pubnonce and compressed pubkey. */
p521_status_t p521_musig_partial_sig_verify(p521_ctx_t *ctx,
                                            const uint8_t partial_sig[P521_MUSIG_PARTIAL_SIZE],
                                            const uint8_t pubnonce[P521_MUSIG_PUBNONCE_SIZE],
                                            const uint8_t pubkey[P521_PUBKEY_SIZE],
                                            const p521_musig_keyagg_t *keyagg,
                                            const p521_musig_session_t *session);

/** Aggregate partial signatures into a standard 132-byte BIP340 Schnorr signature. */
p521_status_t p521_musig_partial_sig_agg(p521_ctx_t *ctx,
                                         uint8_t sig[P521_SIG_SIZE],
                                         const p521_musig_session_t *session,
                                         const uint8_t *const *partial_sigs,
                                         size_t n_sigs);

/* ============================================================================
 * FROST (t-of-n Threshold Schnorr, BIP340-Compatible X-Only)
 * ============================================================================ */

typedef struct {
    uint32_t id;                         /* Participant ID in [1, UINT32_MAX] */
    uint8_t secret_share[P521_SCALAR_SIZE];
    uint8_t public_share[P521_PUBKEY_SIZE];
    uint8_t group_pubkey[P521_PUBKEY_SIZE]; /* Full compressed group pubkey Y */
    uint32_t threshold;
    uint32_t max_signers;
} p521_frost_key_share_t;

typedef struct {
    uint32_t id;
    uint8_t public_share[P521_PUBKEY_SIZE];
} p521_frost_pub_share_t;

/* Authenticated profile announcements for one signing attempt. The caller
 * supplies the coordinator and every selected signer, including itself. */
typedef struct {
    uint32_t id;
    uint32_t profile;
} p521_frost_signer_t;

typedef struct {
    uint32_t coordinator_profile;
    const p521_frost_signer_t *signers;   /* Strictly increasing nonzero IDs */
    size_t n_signers;
} p521_frost_roster_t;

typedef struct {
    uint32_t magic;                      /* Cleared immediately on sign */
    uint32_t id;
    uint8_t hiding[P521_SCALAR_SIZE];    /* d_i */
    uint8_t binding[P521_SCALAR_SIZE];   /* e_i */
    uint8_t hiding_pub[P521_PUBKEY_SIZE];  /* D_i = d_i * G (RFC 9591 §5.2 self-check) */
    uint8_t binding_pub[P521_PUBKEY_SIZE]; /* E_i = e_i * G (RFC 9591 §5.2 self-check) */
    uint8_t roster_hash[P521_HASH_SIZE]; /* Agreed profile, group key and signing IDs */
} p521_frost_secnonce_t;

typedef struct {
    uint32_t profile;
    uint32_t id;
    uint8_t hiding[P521_PUBKEY_SIZE];    /* D_i = d_i * G */
    uint8_t binding[P521_PUBKEY_SIZE];   /* E_i = e_i * G */
} p521_frost_commitment_t;

typedef struct {
    uint32_t profile;
    uint32_t id;
    uint8_t share[P521_SCALAR_SIZE];     /* z_i */
} p521_frost_sig_share_t;

/* --- FROST Trusted Dealer Keygen --- */

/**
 * Split a secret (or a freshly generated secret if group_secret == NULL) into
 * `max_signers` shares with threshold `threshold` (1 <= threshold <= max_signers).
 * `shares_out` must hold `max_signers` elements.
 * `vss_commitments_out` (optional, may be NULL) holds `threshold` compressed points.
 */
p521_status_t p521_frost_keygen_dealer(p521_ctx_t *ctx,
                                       uint32_t threshold,
                                       uint32_t max_signers,
                                       const uint8_t group_secret[P521_SCALAR_SIZE],
                                       p521_frost_key_share_t *shares_out,
                                       uint8_t (*vss_commitments_out)[P521_PUBKEY_SIZE]);

/* --- FROST Pedersen DKG (2-Round Distributed Key Generation) --- */

typedef struct {
    uint32_t id;
    uint32_t threshold;
    uint32_t max_signers;
    uint8_t *coeffs;                     /* threshold * P521_SCALAR_SIZE (heap) */
} p521_frost_dkg_secret_t;

typedef struct {
    uint32_t id;
    uint32_t threshold;
    uint8_t (*commitments)[P521_PUBKEY_SIZE]; /* threshold compressed points */
    uint8_t pop_R[P521_PUBKEY_SIZE];     /* Schnorr PoK commitment */
    uint8_t pop_z[P521_SCALAR_SIZE];     /* Schnorr PoK response */
} p521_frost_dkg_r1_pkg_t;

typedef struct {
    uint32_t sender_id;
    uint32_t receiver_id;
    uint8_t share[P521_SCALAR_SIZE];     /* f_sender(receiver) */
} p521_frost_dkg_r2_pkg_t;

/** DKG Round 1: generate polynomial, VSS commitments, and proof of knowledge. */
p521_status_t p521_frost_dkg_round1(p521_ctx_t *ctx,
                                    uint32_t id,
                                    uint32_t threshold,
                                    uint32_t max_signers,
                                    p521_frost_dkg_secret_t *secret_out,
                                    p521_frost_dkg_r1_pkg_t *r1_out);

/** Free heap allocations inside a DKG secret state (securely zeroizes coeffs). */
void p521_frost_dkg_secret_free(p521_frost_dkg_secret_t *secret);

/** Free heap allocations inside a DKG Round 1 package. */
void p521_frost_dkg_r1_pkg_free(p521_frost_dkg_r1_pkg_t *pkg);

/**
 * DKG Round 2: verify all `n_r1` peer Round 1 packages (including self) and
 * compute outgoing Round 2 secret shares for every peer in `r1_pkgs`.
 * `r2_out` must have room for `n_r1` packages (one per participant in `r1_pkgs`).
 */
p521_status_t p521_frost_dkg_round2(p521_ctx_t *ctx,
                                    const p521_frost_dkg_secret_t *secret,
                                    const p521_frost_dkg_r1_pkg_t *r1_pkgs,
                                    size_t n_r1,
                                    p521_frost_dkg_r2_pkg_t *r2_out);

/**
 * DKG Finalize: verify all `n_r2` received Round 2 shares against `r1_pkgs`,
 * produce participant's `key_share_out`, and optionally fill `pub_shares_out`
 * (size `n_r1`, one per participant).
 */
p521_status_t p521_frost_dkg_finalize(p521_ctx_t *ctx,
                                      const p521_frost_dkg_secret_t *secret,
                                      const p521_frost_dkg_r1_pkg_t *r1_pkgs,
                                      size_t n_r1,
                                      const p521_frost_dkg_r2_pkg_t *r2_received,
                                      size_t n_r2,
                                      p521_frost_key_share_t *key_share_out,
                                      p521_frost_pub_share_t *pub_shares_out);

/* --- FROST 2-Round Signing --- */

/**
 * Check the coordinator's and selected signers' advertised profiles before
 * requesting commitments. Reject missing (zero), old and unknown profiles.
 * The application must authenticate the roster and bind it to this session.
 */
p521_status_t p521_frost_check_roster(const p521_frost_roster_t *roster);

/**
 * Round 1: generate one-shot signing nonces and public commitments.
 * Requires an agreed roster containing this signer and satisfying its threshold.
 * Checks the roster before drawing randomness. Round 2 requires the same
 * group key and signer IDs. Both outputs are cleared on failure.
 * Always samples 32 bytes of fresh CSPRNG randomness; if `aux_rand` is non-NULL,
 * it is mixed into the CSPRNG output as additional hedging entropy.
 * SECURITY: Never copy or serialize `secnonce_out`.
 */
p521_status_t p521_frost_nonce_gen(p521_ctx_t *ctx,
                                   p521_frost_secnonce_t *secnonce_out,
                                   p521_frost_commitment_t *commitment_out,
                                   const p521_frost_key_share_t *key_share,
                                   const p521_frost_roster_t *roster,
                                   const uint8_t aux_rand[P521_AUX_RAND_SIZE]);

/**
 * Round 2 computes a signature share without verifying it against public_share.
 * Both share signers check the signer's commitment and consume and zeroize
 * secnonce even on failure.
 */
p521_status_t p521_frost_sign_share(p521_ctx_t *ctx,
                                    p521_frost_sig_share_t *sig_share_out,
                                    p521_frost_secnonce_t *secnonce,
                                    const p521_frost_key_share_t *key_share,
                                    const p521_frost_commitment_t *commitments,
                                    size_t n_commitments,
                                    const uint8_t *msg, size_t msg_len);

/** Also verify the share against key_share->public_share. Clear sig_share_out on verification failure. */
p521_status_t p521_frost_sign_share_and_verify(p521_ctx_t *ctx,
                                               p521_frost_sig_share_t *sig_share_out,
                                               p521_frost_secnonce_t *secnonce,
                                               const p521_frost_key_share_t *key_share,
                                               const p521_frost_commitment_t *commitments,
                                               size_t n_commitments,
                                               const uint8_t *msg, size_t msg_len);

/** Verify an individual participant's signature share (cheater identification). */
p521_status_t p521_frost_verify_share(p521_ctx_t *ctx,
                                      const p521_frost_sig_share_t *sig_share,
                                      const p521_frost_pub_share_t *pub_share,
                                      const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                      const p521_frost_commitment_t *commitments,
                                      size_t n_commitments,
                                      const uint8_t *msg, size_t msg_len);

/**
 * Aggregate signature shares into a standard 132-byte BIP340 Schnorr signature.
 * If pub_shares is non-NULL (length n_shares), a randomized batch check of
 * the shares is also performed. The final signature is always checked.
 */
p521_status_t p521_frost_aggregate(p521_ctx_t *ctx,
                                   uint8_t sig_out[P521_SIG_SIZE],
                                   const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                   const p521_frost_commitment_t *commitments,
                                   size_t n_commitments,
                                   const p521_frost_sig_share_t *sig_shares,
                                   size_t n_shares,
                                   const p521_frost_pub_share_t *pub_shares,
                                   const uint8_t *msg, size_t msg_len);

/**
 * Apply a plain (is_xonly == 0) or BIP340 x-only (is_xonly != 0) additive tweak
 * to a FROST participant's key share (group_pubkey, secret_share, public_share).
 * Safe when `out == key_share`.
 */
p521_status_t p521_frost_key_share_tweak_add(p521_ctx_t *ctx,
                                             p521_frost_key_share_t *out,
                                             const p521_frost_key_share_t *key_share,
                                             const uint8_t tweak[P521_SCALAR_SIZE],
                                             int is_xonly);

/**
 * Apply a plain (is_xonly == 0) or BIP340 x-only (is_xonly != 0) additive tweak
 * to a FROST participant's public share and (optionally) the group public key.
 * `group_pubkey_out` may be NULL. Safe when outputs alias inputs.
 */
p521_status_t p521_frost_pub_share_tweak_add(p521_ctx_t *ctx,
                                             p521_frost_pub_share_t *pub_share_out,
                                             uint8_t group_pubkey_out[P521_PUBKEY_SIZE],
                                             const p521_frost_pub_share_t *pub_share,
                                             const uint8_t group_pubkey[P521_PUBKEY_SIZE],
                                             const uint8_t tweak[P521_SCALAR_SIZE],
                                             int is_xonly);

/* ============================================================================
 * BIP32-Style HD Key Derivation for P-521
 * ============================================================================ */

typedef struct {
    uint8_t seckey[P521_SCALAR_SIZE];
    uint8_t chain_code[P521_BIP32_CHAINCODE_SIZE];
    uint8_t depth;
    uint32_t child_index;
    uint8_t parent_fingerprint[4];
} p521_bip32_xprv_t;

typedef struct {
    uint8_t pubkey[P521_PUBKEY_SIZE];
    uint8_t chain_code[P521_BIP32_CHAINCODE_SIZE];
    uint8_t depth;
    uint32_t child_index;
    uint8_t parent_fingerprint[4];
} p521_bip32_xpub_t;

/** Derive a master extended private key from at least 16 seed bytes (recommended >= 32). */
p521_status_t p521_bip32_master_from_seed(p521_ctx_t *ctx,
                                          p521_bip32_xprv_t *master_out,
                                          const uint8_t *seed, size_t seed_len);

/** Derive the extended public key corresponding to an extended private key. */
p521_status_t p521_bip32_xpub_from_xprv(p521_ctx_t *ctx,
                                        p521_bip32_xpub_t *xpub_out,
                                        const p521_bip32_xprv_t *xprv);

/** Derive a child extended private key (hardened if index >= P521_BIP32_HARDENED_BIT). */
p521_status_t p521_bip32_derive_xprv(p521_ctx_t *ctx,
                                     p521_bip32_xprv_t *child_out,
                                     const p521_bip32_xprv_t *parent,
                                     uint32_t index);

/** Derive a non-hardened child extended public key (index < P521_BIP32_HARDENED_BIT). */
p521_status_t p521_bip32_derive_xpub(p521_ctx_t *ctx,
                                     p521_bip32_xpub_t *child_out,
                                     const p521_bip32_xpub_t *parent,
                                     uint32_t index);

/** Derive an extended private key along a path such as "m/44'/0'/0'/0/0". */
p521_status_t p521_bip32_derive_path(p521_ctx_t *ctx,
                                     p521_bip32_xprv_t *out,
                                     const p521_bip32_xprv_t *master,
                                     const char *path);

/**
 * Derive an extended public key along a non-hardened watch-only path.
 * Accepts either a relative path such as "0/42" (or "" for 0 hops) from any
 * parent xpub, or a root path such as "M/0/42" / "m/0/42" when parent->depth == 0.
 * Hardened steps are rejected with P521_ERR_INVALID_PATH. Safe when `out == parent`.
 */
p521_status_t p521_bip32_derive_xpub_path(p521_ctx_t *ctx,
                                          p521_bip32_xpub_t *out,
                                          const p521_bip32_xpub_t *parent,
                                          const char *path);

/** Serialize an extended private key into 140 canonical bytes. */
p521_status_t p521_bip32_xprv_serialize(p521_ctx_t *ctx,
                                        uint8_t out[P521_BIP32_EXTKEY_SIZE],
                                        const p521_bip32_xprv_t *xprv);

/** Deserialize and validate an extended private key from 140 canonical bytes. */
p521_status_t p521_bip32_xprv_deserialize(p521_ctx_t *ctx,
                                          p521_bip32_xprv_t *out,
                                          const uint8_t in[P521_BIP32_EXTKEY_SIZE]);

/** Serialize an extended public key into 140 canonical bytes. */
p521_status_t p521_bip32_xpub_serialize(p521_ctx_t *ctx,
                                        uint8_t out[P521_BIP32_EXTKEY_SIZE],
                                        const p521_bip32_xpub_t *xpub);

/** Deserialize and validate an extended public key from 140 canonical bytes. */
p521_status_t p521_bip32_xpub_deserialize(p521_ctx_t *ctx,
                                          p521_bip32_xpub_t *out,
                                          const uint8_t in[P521_BIP32_EXTKEY_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* P521_SCHNORR_H */
