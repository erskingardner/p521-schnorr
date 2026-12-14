# p521-schnorr

A thin C11 library implementing Bitcoin-style Schnorr protocols over **NIST P-521** (`secp521r1`), layered over a swappable canonical C crypto backend (OpenSSL `libcrypto` by default).

## Features (v1)

- **BIP340-style x-only Schnorr** (66-byte x-only public keys, 132-byte signatures, batch verification)
- **Bias-free SHAKE256 tagged hashing** (98-byte wide reduction $\bmod n$ for P-521's 521-bit order)
- **Key Tweaking** (plain and Taproot-style x-only tweaking)
- **MuSig2 (BIP327-adapted)** (KeyAgg with second-unique-key optimization, chained tweaking, one-shot secret nonces with automatic zeroization, partial sign/verify/aggregate)
- **FROST ($t$-of-$n$ Threshold Schnorr)** (trusted dealer keygen, 2-round Pedersen DKG with Schnorr PoK & Feldman VSS, 2-round BIP340-compatible signing, per-share verification)
- **BIP32-style HD Key Derivation** (hardened & normal `CKDpriv`/`CKDpub`, path parser)

See [SPEC.md](SPEC.md) for exact wire formats and domain separation tags.

## Build & Test

```sh
cmake -B build -DP521_ENABLE_SANITIZERS=ON
cmake --build build
ctest --test-dir build --output-on-failure
```

An independent pure-Python reference implementation for cross-verifying test vectors lives in `scripts/ref_p521_schnorr.py`.
