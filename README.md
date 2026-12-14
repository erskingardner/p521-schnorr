# p521-schnorr

A C11 library implementing Bitcoin-style Schnorr protocols over **NIST P-521** (`secp521r1`).

> **Experimental.** These protocols use custom P-521 wire formats and have not undergone an independent security audit. The implementation has been hardened with constant-time field and scalar arithmetic, sanitizer and fuzz testing, independent Python cross-checks, and formal/symbolic verification of core math and FROST coordination, but it should still be treated as experimental.

## Features

- **BIP340-style x-only Schnorr** — 66-byte x-only public keys, 132-byte signatures, precomputed `p521_keypair_t` fast signing, and signed-digit Pippenger batch verification.
- **Constant-time arithmetic** — 9-limb scalar and field arithmetic ($p = 2^{521} - 1$) with Renes–Costello–Batina projective formulas, fixed-schedule secret scalar multiplication, and an immutable, shareable context. OpenSSL `libcrypto` is used only for SHAKE256 and CSPRNG.
- **SHAKE256 tagged hashing** — precomputed tags, sponge cloning, and 98-byte wide reduction to scalars with negligible bias ($< 2^{-263}$).
- **Key tweaking** — plain, Taproot-style x-only, and in-place keypair tweaking.
- **MuSig2 (BIP327-adapted)** — KeyAgg with second-unique-key optimization, one-shot secret nonces with automatic zeroization, and partial sign/verify/aggregate.
- **FROST ($t$-of-$n$ threshold Schnorr)** — trusted dealer keygen, 2-round Pedersen DKG with Schnorr PoK and Feldman VSS, explicit profile agreement, and two-round signing.
- **BIP32-style HD key derivation** — hardened and normal `CKDpriv`/`CKDpub` and fast hardened path derivation.

## Documentation & API

- Public C API: [include/p521_schnorr.h](include/p521_schnorr.h)
- Wire formats, domain separation tags, and protocol rules: [SPEC.md](SPEC.md)
- Verification scope, arithmetic checks, Lean proof, and TLA+ model: [verification/README.md](verification/README.md)

Signing functions (`p521_schnorr_sign`, `p521_schnorr_sign_keypair`, `p521_musig_partial_sign`, `p521_frost_sign_share`) have locally self-checked counterparts ending in `_and_verify` that verify the generated signature or share and clear the output on failure. MuSig2 and FROST secret nonces are strictly one-shot and are zeroized on use (including on error).

## Build & Test

Requires a C11 compiler, CMake 3.16+, and OpenSSL `libcrypto` (plus Python 3.10+ for archive cross-checks).

```sh
cmake -B build -DP521_ENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

To build and stage a release header and static archive:

```sh
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release -DP521_BUILD_TESTS=OFF
cmake --build build/release
cmake --install build/release --prefix "$PWD/build/stage"
```
