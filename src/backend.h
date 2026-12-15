#ifndef P521_BACKEND_H
#define P521_BACKEND_H

#include "p521_schnorr.h"

/*
 * Optional Valgrind constant-time declassification hook (NEVER enabled in
 * production libp521_schnorr.a; only compiled into valgrind_ctime_p521).
 */
#if defined(P521_VALGRIND_CTIME)
#include <valgrind/memcheck.h>
#define P521_DECLASSIFY(ptr, len) ((void)VALGRIND_MAKE_MEM_DEFINED((ptr), (len)))
#else
#define P521_DECLASSIFY(ptr, len) ((void)0)
#endif

/*
 * Thin, swappable internal crypto backend interface.
 *
 * All protocol modules (schnorr.c, tweak.c, musig2.c, frost.c, bip32.c)
 * depend ONLY on these zero-dependency internal primitives.
 */

#define P521_WIDE_SCALAR_SIZE 128 /* 1024 bits -> reduced mod n with bias < 2^-503 */

typedef struct p521_scalar {
    uint64_t d[9];
} p521_scalar_t;
typedef struct p521_point  p521_point_t;

/* --- Context --- */
p521_ctx_t *p521_backend_ctx_create(void);
void        p521_backend_ctx_destroy(p521_ctx_t *ctx);

/* --- Randomness, Cleansing, Constant-Time Compare --- */
p521_status_t p521_backend_rand_bytes(uint8_t *out, size_t len);
void          p521_backend_memzero(void *ptr, size_t len);
int           p521_backend_ct_memcmp(const void *a, const void *b, size_t len);

/* --- Pure C11 SHA-512 (src/hash.c) --- */
typedef struct {
    uint64_t state[8];
    uint64_t total_lo; /* total bytes absorbed mod 2^64 */
    uint64_t total_hi; /* carry into upper 64 bits of byte count */
    uint8_t  buf[128];
    size_t   buf_len;
} p521_sha512_ctx_t;

void          p521_sha512_init(p521_sha512_ctx_t *s);
void          p521_sha512_update(p521_sha512_ctx_t *s, const uint8_t *data, size_t len);
void          p521_sha512_final(p521_sha512_ctx_t *s, uint8_t out[P521_HASH_SIZE]);
void          p521_sha512_hash(const uint8_t *data, size_t len, uint8_t out[P521_HASH_SIZE]);

/**
 * Counter-mode SHA-512 stream expansion for internal batch-verification randomizers:
 *   block[ctr] = SHA-512(seed[seed_len] || be32(ctr)) for ctr = 0, 1, ...
 */
p521_status_t p521_sha512_expand(const uint8_t *seed, size_t seed_len,
                                 uint8_t *out, size_t out_len);

/* --- Scalar Operations (mod n, constant-time stack-allocated in src/scalar.c) --- */
void           p521_scalar_clear(p521_scalar_t *s);

/** Set scalar from canonical 66-byte big-endian in [0, n-1]. Rejects >= n. */
p521_status_t  p521_scalar_from_bytes(p521_ctx_t *ctx, p521_scalar_t *out,
                                      const uint8_t in[P521_SCALAR_SIZE]);

/** Set scalar from arbitrary-length big-endian bytes reduced mod n. */
p521_status_t  p521_scalar_from_wide_bytes(p521_ctx_t *ctx, p521_scalar_t *out,
                                           const uint8_t *in, size_t in_len);

/** Set scalar from uint64_t. */
p521_status_t  p521_scalar_from_u64(p521_scalar_t *out, uint64_t v);

/** Serialize scalar to 66-byte big-endian. */
p521_status_t  p521_scalar_to_bytes(p521_ctx_t *ctx, uint8_t out[P521_SCALAR_SIZE],
                                    const p521_scalar_t *s);

/** Sample a nonzero scalar by wide reduction with negligible statistical bias. */
p521_status_t  p521_scalar_random(p521_ctx_t *ctx, p521_scalar_t *out);

int            p521_scalar_is_zero(const p521_scalar_t *s);
int            p521_scalar_is_one(const p521_scalar_t *s);
p521_status_t  p521_scalar_copy(p521_scalar_t *dst, const p521_scalar_t *src);
p521_status_t  p521_scalar_add(p521_ctx_t *ctx, p521_scalar_t *r,
                               const p521_scalar_t *a, const p521_scalar_t *b);
p521_status_t  p521_scalar_sub(p521_ctx_t *ctx, p521_scalar_t *r,
                               const p521_scalar_t *a, const p521_scalar_t *b);
p521_status_t  p521_scalar_mul(p521_ctx_t *ctx, p521_scalar_t *r,
                               const p521_scalar_t *a, const p521_scalar_t *b);
p521_status_t  p521_scalar_neg(p521_ctx_t *ctx, p521_scalar_t *r,
                               const p521_scalar_t *a);
p521_status_t  p521_scalar_inv(p521_ctx_t *ctx, p521_scalar_t *r,
                               const p521_scalar_t *a);

/* --- Point Operations (NIST P-521) --- */
p521_point_t  *p521_point_new(p521_ctx_t *ctx);
void           p521_point_free(p521_point_t *p);

p521_status_t  p521_point_set_infinity(p521_ctx_t *ctx, p521_point_t *p);
p521_status_t  p521_point_set_generator(p521_ctx_t *ctx, p521_point_t *p);
int            p521_point_is_infinity(p521_ctx_t *ctx, const p521_point_t *p);
p521_status_t  p521_point_copy(p521_point_t *dst, const p521_point_t *src);
int            p521_point_equal(p521_ctx_t *ctx, const p521_point_t *a, const p521_point_t *b);

/** Parse 67-byte SEC1 compressed point (0x02/0x03 || x). Rejects infinity and invalid x. */
p521_status_t  p521_point_from_compressed(p521_ctx_t *ctx, p521_point_t *out,
                                          const uint8_t in[P521_PUBKEY_SIZE]);

/**
 * Fast public-input validation of a 67-byte compressed or 66-byte x-only pubkey
 * using the Lehmer Jacobi symbol instead of full square-root decompression.
 * NOTE: Variable-time; use ONLY on public keys.
 */
p521_status_t  p521_point_check_compressed(p521_ctx_t *ctx,
                                           const uint8_t in[P521_PUBKEY_SIZE]);
p521_status_t  p521_point_check_xonly(p521_ctx_t *ctx,
                                      const uint8_t x[P521_XONLY_PUBKEY_SIZE]);

/** Serialize non-infinity point to 67-byte SEC1 compressed format. */
p521_status_t  p521_point_to_compressed(p521_ctx_t *ctx, uint8_t out[P521_PUBKEY_SIZE],
                                        const p521_point_t *p);

/**
 * Constant-time batch serialization of n non-infinity points to 67-byte SEC1
 * compressed format using a single constant-time inversion.
 */
p521_status_t  p521_points_to_compressed_batch(p521_ctx_t *ctx,
                                               uint8_t *const *outs,
                                               p521_point_t *const *pts,
                                               size_t n);

/** Lift 66-byte x-only coordinate (x < p) to the unique curve point with even y. */
p521_status_t  p521_point_from_xonly(p521_ctx_t *ctx, p521_point_t *out,
                                     const uint8_t x[P521_XONLY_PUBKEY_SIZE]);

/** Extract 66-byte x coordinate and optional y_parity (0=even, 1=odd) from non-infinity point. */
p521_status_t  p521_point_to_xonly(p521_ctx_t *ctx, uint8_t x_out[P521_XONLY_PUBKEY_SIZE],
                                   int *y_parity, const p521_point_t *p);

/** Return 1 if y(p) is odd, 0 if even, -1 on error/infinity. */
int            p521_point_has_odd_y(p521_ctx_t *ctx, const p521_point_t *p);

/**
 * Verify that public point p is non-infinity, has x(p) == expected_x, and has even y(p).
 * Checks X == expected_x * Z projectively before inverting Z, rejecting mismatches without inversion.
 * NOTE: Variable-time; use ONLY on public verification outputs.
 */
int            p521_point_verify_xonly_even(p521_ctx_t *ctx, const p521_point_t *p,
                                            const uint8_t expected_x[P521_XONLY_PUBKEY_SIZE]);

/** Verify that a 66-byte big-endian field element is canonical (< p). */
int            p521_fe_is_canonical(p521_ctx_t *ctx, const uint8_t x[P521_XONLY_PUBKEY_SIZE]);

p521_status_t  p521_point_add(p521_ctx_t *ctx, p521_point_t *r,
                              const p521_point_t *a, const p521_point_t *b);
p521_status_t  p521_point_neg(p521_ctx_t *ctx, p521_point_t *r, const p521_point_t *a);

/** Compute r = k * G in constant time (signed 5-bit affine comb in Jacobian with offset B). */
p521_status_t  p521_point_mul_gen(p521_ctx_t *ctx, p521_point_t *r, const p521_scalar_t *k);

/** Compute r = k * P in constant time (complete Jacobian mixed-affine signed 5-bit window). */
p521_status_t  p521_point_mul(p521_ctx_t *ctx, p521_point_t *r,
                              const p521_scalar_t *k, const p521_point_t *p);

/**
 * Verify public Schnorr equation s * G - e * P == R using Antipa Half-GCD
 * (261-bit split-G 4-term Strauss wNAF in Jacobian coordinates).
 * Returns 1 if equal, 0 otherwise.
 * NOTE: Variable-time; use ONLY on public verification inputs.
 */
int            p521_point_verify_schnorr_eq(p521_ctx_t *ctx,
                                            const p521_scalar_t *s,
                                            const p521_scalar_t *e,
                                            const p521_point_t *P,
                                            const p521_point_t *R);

/**
 * Evaluate public polynomial sum_{k=0}^{n_coeffs-1} (x_id^k) * coeffs[k]
 * completely in Jacobian coordinates (Horner's method).
 * NOTE: Variable-time; use ONLY on public VSS commitments.
 */
p521_status_t  p521_point_eval_poly_u32(p521_ctx_t *ctx, p521_point_t *out,
                                        p521_point_t *const *coeffs,
                                        size_t n_coeffs, uint32_t x_id);

/**
 * Compute r = g_scalar * G + p_scalar * P (either scalar may be NULL).
 * NOTE: Always variable-time (for both g_scalar and p_scalar); use ONLY on
 * public verification/aggregation inputs. Use p521_point_mul_gen for secrets.
 */
p521_status_t  p521_point_mul_add(p521_ctx_t *ctx, p521_point_t *r,
                                  const p521_scalar_t *g_scalar,
                                  const p521_scalar_t *p_scalar,
                                  const p521_point_t *p);

/** Multiply a public point by a public 32-bit unsigned integer (fast variable-time). */
p521_status_t  p521_point_mul_u32(p521_ctx_t *ctx, p521_point_t *r,
                                  uint32_t scalar_u32, const p521_point_t *p);

/**
 * Public-input Multi-Scalar Multiplication (Pippenger bucket method):
 *   r = (g_scalar ? g_scalar * G : O) + sum_{i=0}^{n_terms-1} scalars[i] * points[i]
 * NOTE: Variable-time; use ONLY on public verification/aggregation inputs.
 */
p521_status_t  p521_point_msm(p521_ctx_t *ctx, p521_point_t *r,
                              const p521_scalar_t *g_scalar,
                              size_t n_terms,
                              const p521_scalar_t *scalars,
                              p521_point_t *const *points);

/* --- Internal Tagged SHA-512 Helpers (src/hash.c, stack-allocated) --- */
typedef struct {
    p521_sha512_ctx_t sha;
} p521_tagged_ctx_t;

void          p521_tagged_init(p521_tagged_ctx_t *t, const char *tag);
void          p521_tagged_update(p521_tagged_ctx_t *t, const uint8_t *data, size_t len);
void          p521_tagged_update_u8(p521_tagged_ctx_t *t, uint8_t v);
void          p521_tagged_update_u32_be(p521_tagged_ctx_t *t, uint32_t v);
void          p521_tagged_update_u64_be(p521_tagged_ctx_t *t, uint64_t v);
/** Finalize into 64-byte digest and zeroize `t`. */
void          p521_tagged_final(p521_tagged_ctx_t *t, uint8_t out[P521_HASH_SIZE]);
/**
 * Finalize a 64-byte tagged SHA-512 Schnorr challenge into a canonical scalar
 * without mod n reduction (since 2^512 < n), and zeroize `t`.
 */
p521_status_t p521_tagged_final_challenge(p521_ctx_t *ctx, p521_tagged_ctx_t *t,
                                          p521_scalar_t *out);

/**
 * Dual domain-prefixed tagged SHA-512 context for 1024-bit wide scalar derivation:
 *   hi = H_tag(0x00 || data)
 *   lo = H_tag(0x01 || data)
 *   scalar = int_be(hi || lo) mod n   (bias < 2^-503)
 * Stack-allocated; supports cheap struct-copy cloning (e.g., FROST rho prefix).
 */
typedef struct {
    p521_tagged_ctx_t hi;
    p521_tagged_ctx_t lo;
} p521_tagged_wide_ctx_t;

void          p521_tagged_wide_init(p521_tagged_wide_ctx_t *w, const char *tag);
void          p521_tagged_wide_update(p521_tagged_wide_ctx_t *w, const uint8_t *data, size_t len);
void          p521_tagged_wide_update_u8(p521_tagged_wide_ctx_t *w, uint8_t v);
void          p521_tagged_wide_update_u32_be(p521_tagged_wide_ctx_t *w, uint32_t v);
void          p521_tagged_wide_update_u64_be(p521_tagged_wide_ctx_t *w, uint64_t v);
/** Finalize into canonical scalar mod n and zeroize `w`. */
p521_status_t p521_tagged_wide_final_scalar(p521_ctx_t *ctx, p521_tagged_wide_ctx_t *w,
                                            p521_scalar_t *out);

#if defined(P521_INTERNAL_TESTING)
/* Fail one point allocation in the calling thread. Zero cancels the request. */
void p521_test_fail_nth_point_alloc(size_t n);

/* Direct differential test hooks for Lehmer Jacobi and Half-GCD (test builds only). */
int  p521_test_jacobi_p_vs_euler(const uint64_t a[9]);
void p521_test_half_gcd_n(uint64_t v0[5], int *v0_neg, uint64_t v1[5], const uint64_t e[9]);

/* --- Internal Deterministic Helpers for KAT Vector Verification (Test Builds Only) --- */
p521_status_t      p521_musig_nonce_gen_internal_det(
                       p521_ctx_t *ctx,
                       p521_musig_secnonce_t *secnonce,
                       uint8_t pubnonce[P521_MUSIG_PUBNONCE_SIZE],
                       const uint8_t rand32[P521_AUX_RAND_SIZE],
                       const uint8_t seckey[P521_SCALAR_SIZE],
                       const uint8_t pubkey[P521_PUBKEY_SIZE],
                       const uint8_t agg_pk[P521_XONLY_PUBKEY_SIZE],
                       const uint8_t *msg, size_t msg_len,
                       const uint8_t *extra_in, size_t extra_in_len);

p521_status_t      p521_frost_nonce_gen_internal_det(
                       p521_ctx_t *ctx,
                       p521_frost_secnonce_t *secnonce_out,
                       p521_frost_commitment_t *commitment_out,
                       const p521_frost_key_share_t *key_share,
                       const p521_frost_roster_t *roster,
                       const uint8_t rand32[P521_AUX_RAND_SIZE]);
#endif

#endif /* P521_BACKEND_H */
