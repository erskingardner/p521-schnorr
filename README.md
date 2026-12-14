# p521-schnorr

A thin C11 library implementing Bitcoin-style Schnorr protocols over **NIST P-521** (`secp521r1`), layered over a swappable canonical C crypto backend (OpenSSL `libcrypto` by default).

## Features (v1)

- **BIP340-style x-only Schnorr** (66-byte x-only public keys, 132-byte signatures, precomputed `p521_keypair_t` fast signing, signed-digit Pippenger batch verification)
- **Constant-time 9-limb scalar & projective curve arithmetic** (branchless stack-allocated 9-limb arithmetic $\bmod n$ and $\bmod (2^{521} - 1)$ with complete Renes–Costello–Batina projective formulas — zero OpenSSL `BIGNUM` or `EC_POINT` calls; thread-safe immutable `p521_ctx_t`)
- **Bias-free SHAKE256 tagged hashing** (precomputed domain tag digests, sponge cloning, 98-byte wide reduction $\bmod n$ for P-521's 521-bit order)
- **Key Tweaking** (plain, Taproot-style x-only, and in-place keypair tweaking)
- **MuSig2 (BIP327-adapted)** (KeyAgg with second-unique-key optimization, CSPRNG-hedged one-shot secret nonces with self-verification and automatic zeroization, session/keyagg consistency binding, partial sign/verify/aggregate)
- **FROST ($t$-of-$n$ Threshold Schnorr)** (trusted dealer keygen, 2-round Pedersen DKG with Schnorr PoK, self-package MitM check & Feldman VSS, CSPRNG-hedged 2-round BIP340-compatible signing with RFC 9591 group-pubkey binding and commitment self-check)
- **BIP32-style HD Key Derivation** (hardened & normal `CKDpriv`/`CKDpub`, fast hardened path derivation)

See [SPEC.md](SPEC.md) for exact wire formats and domain separation tags.

## Build & Test

```sh
cmake -B build -DP521_ENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

An independent pure-Python reference implementation for cross-verifying test vectors lives in `scripts/ref_p521_schnorr.py`.
