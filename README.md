# p521-schnorr

A C11 library implementing Bitcoin-style Schnorr protocols over **NIST P-521** (`secp521r1`).

> **Experimental.** These protocols use custom P-521 wire formats and have not undergone an independent security audit. The implementation has been hardened with constant-time field and scalar arithmetic, sanitizer and fuzz testing, independent Python cross-checks, and formal/symbolic verification of core math and FROST coordination, but it should still be treated as experimental.

## Features

- **BIP340-style x-only Schnorr (SHRINCSnet-compatible)** — 66-byte x-only public keys, 132-byte signatures, bit-for-bit compatible with `shrincsnet/bitcoin-dev` and `shrincsnet/bdk-dev`, precomputed `p521_keypair_t` fast signing, Antipa Half-GCD verification, and Co-Z Strauss / XYZZ Pippenger batch verification.
- **Zero external dependencies** — pure C11 static library (`libp521_schnorr.a`) with built-in FIPS 180-4 SHA-512 (precomputed 128-byte tag midstates), direct OS CSPRNG (`arc4random_buf` / `getrandom` / `BCryptGenRandom`), explicit secret zeroization, and branchless constant-time comparison.
- **Constant-time arithmetic** — 9-limb scalar and field arithmetic ($p = 2^{521} - 1$), signed 5-bit affine comb and complete Jacobian secret scalar multiplication, Bernstein–Yang `safegcd` modular inversion, and an immutable, shareable context.
- **Tagged SHA-512 hashing** — precomputed 128-byte midstates for all 15 built-in `"P521Schnorr/..."` domain tags, 512-bit SHRINCSnet challenges ($2^{512} < n$), and domain-prefixed (`0x00`/`0x01`) 1024-bit wide reduction to scalars with negligible bias ($< 2^{-503}$).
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

Requires only a C11 compiler and CMake 3.16+ (plus Python 3.10+ for archive cross-checks). No external crypto libraries are needed. Built-in OS CSPRNG support covers macOS, Android, FreeBSD/OpenBSD/NetBSD/DragonFlyBSD (`arc4random_buf`), Linux glibc $\ge$ 2.25 / kernel $\ge$ 3.17 (`getrandom`), and Windows (`BCryptGenRandom`); other platforms may compile with `-DP521_CUSTOM_RNG` and provide `p521_custom_rand_bytes`.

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
