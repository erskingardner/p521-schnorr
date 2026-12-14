# p521-schnorr

A C11 library implementing Bitcoin-style Schnorr protocols over **NIST P-521** (`secp521r1`). These adaptations have their own wire formats. Treat this proof of concept as experimental pending independent review.

## Upgrading to 0.2.0

This is a breaking release. **C ABI 2** and **FROST profile 2** are independent version numbers.

- Rebuild all consumers and regenerate bindings against the installed header. The header maps the usual C names to symbols ending in `_abi2`. Old objects will fail to link. Foreign interfaces that name symbols directly must use that suffix. Never persist or transmit native structures.
- Upgrade every FROST signer and coordinator together. Earlier 0.1.0 drafts used conflicting transcripts under the name v1. Missing declarations, v1 and unknown profiles are rejected. Discard in-flight nonce state and start a fresh attempt.
- Existing signing functions now skip output verification. Use the checked names below to retain local verification.

## Features

- **BIP340-style x-only Schnorr** (66-byte x-only public keys, 132-byte signatures, precomputed `p521_keypair_t` fast signing, signed-digit Pippenger batch verification)
- **Nine-limb scalar and field arithmetic** with Renes–Costello–Batina projective formulas and an immutable, shareable context. Secret scalar multiplication uses fixed schedules. See [verification limits](verification/README.md).
- **SHAKE256 tagged hashing** with precomputed tags, sponge cloning and 98-byte wide reduction with negligible statistical bias
- **Key Tweaking** (plain, Taproot-style x-only, and in-place keypair tweaking)
- **MuSig2 (BIP327-adapted)** (KeyAgg with second-unique-key optimization, one-shot secret nonces with fresh randomness and automatic zeroization, session/keyagg consistency checks, partial sign/verify/aggregate)
- **FROST ($t$-of-$n$ Threshold Schnorr)** (trusted dealer keygen, 2-round Pedersen DKG with Schnorr PoK, self-package verification and Feldman VSS, two-round signing with group-key binding and commitment checks)
- **BIP32-style HD Key Derivation** (hardened & normal `CKDpriv`/`CKDpub`, fast hardened path derivation)

## FROST profile agreement

Before requesting commitments, obtain the coordinator's and each selected signer's authenticated `P521_FROST_PROFILE_ID` announcement for the same attempt. Each signer includes itself. Keep IDs in strictly increasing order in the roster. Pass the received profile values through unchanged. Never substitute a local default for a missing announcement.

```c
/* Caller supplies authenticated announcements and a validated local key share. */
p521_frost_signer_t signers[] = {
    {1, signer_1_profile}, {3, signer_3_profile}
};
p521_frost_roster_t roster = {coordinator_profile, signers, 2};
p521_status_t st = p521_frost_check_roster(&roster);
if (st != P521_OK) return st;
st = p521_frost_nonce_gen(ctx, &secnonce, &commitment, &key_share, &roster, NULL);
if (st != P521_OK) return st;
```

The coordinator can check the roster on its own. Nonce generation requires the new roster argument and repeats the check before drawing randomness. Keep the profile field when transferring commitments and signature shares. Both share signers enforce the agreed IDs and group key even when self-verification is disabled. See [the wire format and application responsibilities](SPEC.md#6-frost-t-of-n-threshold-schnorr).

## Choosing a signing API

**Behavior change.** Existing signing calls now skip verification of their output. To keep the previous self-check, append `_and_verify` to the function name. Both forms take the same arguments and produce the same bytes given the same inputs and randomness.

| Output | Sign only | Sign and check locally | Verify separately |
|---|---|---|---|
| Schnorr | `p521_schnorr_sign` | `p521_schnorr_sign_and_verify` | `p521_schnorr_verify` |
| Cached keypair | `p521_schnorr_sign_keypair` | `p521_schnorr_sign_keypair_and_verify` | `p521_schnorr_verify` |
| MuSig2 partial | `p521_musig_partial_sign` | `p521_musig_partial_sign_and_verify` | `p521_musig_partial_sig_verify` |
| FROST share | `p521_frost_sign_share` | `p521_frost_sign_share_and_verify` | `p521_frost_verify_share` |

Use the checked form when a local computation error must be detected before releasing a signature or share. A failed self-check clears the output. Always check the return status before using any output.

Create keypairs with `p521_keypair_create` and keep them intact. Sign-only mode trusts the correspondence between cached public and secret material. A well-formed but mismatched keypair can yield an invalid signature. Use locally constructed MuSig2 sessions and verified FROST key shares.

Both signing modes consume the caller's MuSig2 or FROST secret nonce even on error. Never copy, serialize or reuse a secret nonce. To verify separately, retain the public nonce or commitment list. Both aggregators continue to check the final equation. Verify the resulting Schnorr signature against the intended message and aggregate key.

## Build & Test

```sh
cmake -B build -DP521_ENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

With Python 3.10+ available at configure time, CTest also checks the production archive against independent Python calculations. See [verification](verification/README.md) for the reference vectors, arithmetic checks, Lean proof and TLA+ model.

To install a matched header and static archive into a local staging directory, use a separate release build.

```sh
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release -DP521_BUILD_TESTS=OFF
cmake --build build/release
cmake --install build/release --prefix "$PWD/build/stage"
```
