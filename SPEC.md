# p521-schnorr Specification (v1)

This document defines the exact wire formats, hash constructions, and protocol rules for `p521-schnorr` so that independent implementations produce bit-identical outputs.

## 1. Curve & Field Parameters

- Curve: **NIST P-521** (`secp521r1`, prime field $p = 2^{521} - 1$, $a = -3$, cofactor $h = 1$, prime order $n$).
- Field element encoding: **66 bytes**, big-endian unsigned integer in $[0, p - 1]$ (top 7 bits of byte 0 are `0`).
- Scalar encoding: **66 bytes**, big-endian unsigned integer in $[0, n - 1]$ (top 7 bits of byte 0 are `0`).
- **x-only public key**: **66 bytes** (`xbytes(P)`), representing the unique curve point $P = (x, y)$ with **even** $y$ ($y \bmod 2 = 0$).
- **Compressed public key (SEC1)**: **67 bytes**, `0x02 || xbytes(P)` if $y$ is even, `0x03 || xbytes(P)` if $y$ is odd.
- **Schnorr signature**: **132 bytes**, `xbytes(R) || bytes(s)` where $R$ has even $y$ and $0 \le s < n$.

## 2. Tagged SHAKE256 & Bias-Free Hash-to-Scalar

Because $n$ is 521 bits (> 512 bits), SHA-512 alone cannot produce unbiased scalars. All hashing uses **SHAKE256**:

- `tagged_shake256(tag, msg, out_len)`:
  1. `tag_hash = SHAKE256(tag_ascii_bytes, 64)`
  2. Return `SHAKE256(tag_hash || tag_hash || msg, out_len)`
- `tagged_hash_to_scalar(tag, msg)`:
  1. `wide = tagged_shake256(tag, msg, 98)` (784 bits)
  2. Return `int_from_be_bytes(wide) mod n` (statistical bias $< 2^{-263}$).

### Domain Separation Tags

| Protocol | Tag | Output |
| :--- | :--- | :--- |
| Schnorr aux | `P521/BIP340/aux` | 66 bytes |
| Schnorr nonce | `P521/BIP340/nonce` | 98 bytes $\to \bmod n$ |
| Schnorr challenge | `P521/BIP340/challenge` | 98 bytes $\to \bmod n$ |
| MuSig2 key list | `P521/KeyAgg list` | 64 bytes |
| MuSig2 key coeff | `P521/KeyAgg coefficient` | 98 bytes $\to \bmod n$ |
| MuSig2 aux | `P521/MuSig/aux` | 66 bytes |
| MuSig2 nonce | `P521/MuSig/nonce` | 98 bytes $\to \bmod n$ |
| MuSig2 nonce coeff | `P521/MuSig/noncecoef` | 98 bytes $\to \bmod n$ |
| FROST nonce | `P521/FROST/nonce` | 98 bytes $\to \bmod n$ |
| FROST binding factor | `P521/FROST/rho` | 98 bytes $\to \bmod n$ |
| FROST DKG PoK | `P521/FROST/dkg_pop` | 98 bytes $\to \bmod n$ |
| BIP32 master | `P521/BIP32/master` | 162 bytes (98 $\to \bmod n$ + 64 chain code) |
| BIP32 child | `P521/BIP32/child` | 162 bytes (98 $\to \bmod n$ + 64 chain code) |
| BIP32 fingerprint | `P521/BIP32/fingerprint` | 4 bytes |

## 3. BIP340-Style Schnorr Signatures

- **Sign `(d', msg, aux_rand[64])`**:
  1. $P = d' \cdot G$; $d = d'$ if $y(P)$ even else $n - d'$.
  2. `t = bytes(d) XOR tagged_shake256("P521/BIP340/aux", aux_rand, 66)`.
  3. `k' = tagged_hash_to_scalar("P521/BIP340/nonce", t || xbytes(P) || msg)`; fail if $k' = 0$.
  4. $R = k' \cdot G$; $k = k'$ if $y(R)$ even else $n - k'$.
  5. `e = tagged_hash_to_scalar("P521/BIP340/challenge", xbytes(R) || xbytes(P) || msg)`.
  6. `s = (k + e * d) mod n`.
  7. Return `xbytes(R) || bytes(s)`.
- **Verify `(sig[132], msg, pk[66])`**:
  1. Lift `pk` to $P$ (even $y$). Parse `r = sig[0..65]` ($r < p$), `s = sig[66..131]` ($s < n$).
  2. `e = tagged_hash_to_scalar("P521/BIP340/challenge", r || pk || msg)`.
  3. $R = s \cdot G - e \cdot P$. Valid iff $R \ne \mathcal{O}$, $y(R)$ is even, and $x(R) = r$.

## 4. Key Tweaking

- **Plain tweak**: $Q = P + t \cdot G$, $d' = (d + t) \bmod n$.
- **X-only tweak**: Lift $P$ to even $y$ (negating $d$ if $y(dG)$ is odd), compute $Q = P + t \cdot G$, output `xbytes(Q)` and `y_parity = y(Q) & 1`.

## 5. MuSig2 (BIP327-Adapted)

- `KeyAgg`: accepts 67-byte compressed public keys, computes `L = tagged_shake256("P521/KeyAgg list", pk_0 || ... || pk_{u-1}, 64)`, applies the BIP327 second-unique-key optimization ($a_i = 1$ for `pk2`), and aggregates $Q = \sum a_i P_i$.
- `KeyAggTweak`: supports chained plain and x-only tweaks tracking `(gacc, tacc)`.
- `NonceGen`: mixes 64 bytes of fresh CSPRNG entropy with optional `session_rand[64]` (`rand = csprng XOR session_rand`), computes `rand' = seckey XOR tagged_shake256("P521/MuSig/aux", rand, 66)` (if `seckey` provided) or `0x0000 || rand` (if `seckey` omitted), and for `idx` in `{0, 1}` derives:
  `k_{idx+1} = tagged_hash_to_scalar("P521/MuSig/nonce", rand'[66] || uint8(67) || pk[67] || uint8(agg_pk ? 66 : 0) || agg_pk[0 or 66] || uint8(msg ? 1 : 0) || (be64(len(msg)) || msg if msg) || be32(len(extra_in)) || extra_in || uint8(idx))`.
  Secret nonces are one-shot and zeroized immediately upon `PartialSign`.
- `NonceProcess` / `PartialSign` / `PartialSigVerify` / `PartialSigAgg`: follows BIP327 parity handling (including `R = G` fallback if `R1 + b*R2 = O`), runs internal self-verification in `PartialSign`, and verifies the final 132-byte signature in `PartialSigAgg`.

## 6. FROST ($t$-of-$n$ Threshold Schnorr)

- Participant IDs: `uint32_t` in $[1, n - 1]$ (encoded as 4-byte big-endian in hashes).
- Supports both **Trusted Dealer** keygen and 2-round **Pedersen DKG** (with Schnorr PoK `tagged_hash_to_scalar("P521/FROST/dkg_pop", be32(id) || compress(C_0) || compress(R))`, self-package verification, and Feldman VSS verification).
- `NonceGen`: mixes 64 bytes of fresh CSPRNG entropy with optional `aux_rand[64]` (`rand = csprng XOR aux_rand`) and derives `(d_i, e_i)` for `idx` in `{0, 1}` as `tagged_hash_to_scalar("P521/FROST/nonce", rand[64] || secret_share[66] || uint8(idx))`.
- 2-round signing verifies the signer's own `(D_i, E_i)` appears unmodified in the commitment list (RFC 9591 §5.2) and computes binding factor $\rho_j = \text{tagged\_hash\_to\_scalar}(\text{"P521/FROST/rho"}, \text{compress}(Y) \| \text{be64}(\text{len}(m)) \| m \| B \| \text{be32}(j))$ where $Y$ is the 67-byte compressed group public key and $B$ is the ID-sorted concatenation of `be32(k) || compress(D_k) || compress(E_k)`.
- BIP340 parity adjustments on $R$ and group pubkey $Y$ yield a standard 132-byte BIP340 Schnorr signature.

## 7. BIP32 HD Derivation

- Extended keys carry a 64-byte chain code (`P521_BIP32_CHAINCODE_SIZE`).
- Master: `I = tagged_shake256("P521/BIP32/master", seed, 162)`; `sk = I[0..97] mod n`, `cc = I[98..161]`.
- Child: `I = tagged_shake256("P521/BIP32/child", parent_cc || data, 162)` where `data` is `0x00 || sk[66] || be32(idx)` (hardened) or `pk[67] || be32(idx)` (normal); `tweak = I[0..97] mod n`, `child_cc = I[98..161]`.
- Parent fingerprint: `tagged_shake256("P521/BIP32/fingerprint", parent_pk[67], 4)`.
