# p521-schnorr Specification (v2)

This document defines the exact wire formats, hash constructions, and protocol rules for `p521-schnorr` so that independent implementations produce bit-identical outputs.

**Compatibility.** Package 0.2.0 introduces C ABI 2 and FROST profile 2. Earlier drafts both claimed v1. Revision `2ba4d1c` put the participant ID first and omitted the group key from the binding factor. Revision `5e570cc` used the group-bound input defined below, without versioned announcements or envelopes. Profile 2 retains that calculation and requires explicit agreement and versioned messages. Neither draft may be identified as profile 2 by inference. The 132-byte final signature and standalone verification rules are unchanged.

**C ABI.** Recompile every consumer with the matching header. The MuSig2 session and secret nonce, FROST secret nonce, commitment and signature share layouts changed relative to the original draft. Native structures include padding and private state. Only the encodings specified below are wire formats.

**Local verification.** The signing procedures below generate Schnorr signatures, MuSig2 partial signatures and FROST shares. The `_and_verify` entry points additionally check the result locally and clear it if the check fails. The choice is local to each signer and changes no transcript, encoding or aggregation rule. Both modes perform the same one-shot nonce consumption.

## 1. Curve & Field Parameters

- Curve: **NIST P-521** (`secp521r1`, prime field $p = 2^{521} - 1$, $a = -3$, cofactor $h = 1$, prime order $n$).
- Field element encoding: **66 bytes**, big-endian unsigned integer in $[0, p - 1]$ (top 7 bits of byte 0 are `0`).
- Scalar encoding: **66 bytes**, big-endian unsigned integer in $[0, n - 1]$ (top 7 bits of byte 0 are `0`).
- **x-only public key**: **66 bytes** (`xbytes(P)`), representing the unique curve point $P = (x, y)$ with **even** $y$ ($y \bmod 2 = 0$).
- **Compressed public key (SEC1)**: **67 bytes**, `0x02 || xbytes(P)` if $y$ is even, `0x03 || xbytes(P)` if $y$ is odd.
- **Schnorr signature**: **132 bytes**, `xbytes(R) || bytes(s)` where $R$ has even $y$ and $0 \le s < n$.

## 2. Tagged SHAKE256 & Wide Hash-to-Scalar Reduction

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
| FROST local roster check | `P521/FROST/roster` | 64 bytes |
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

- `KeyAgg`: accepts $u \ge 1$ 67-byte compressed public keys $pk_0, \dots, pk_{u-1}$:
  1. `L = tagged_shake256("P521/KeyAgg list", pk_0 || ... || pk_{u-1}, 64)`.
  2. Let `pk2` be the first key in $pk_1, \dots, pk_{u-1}$ with `pk_i != pk_0` (or none if all keys equal `pk_0`).
  3. `KeyAggCoeff(L, pk2, pk_i)`: `1` if `pk2` exists and `pk_i == pk2`, else `tagged_hash_to_scalar("P521/KeyAgg coefficient", L || pk_i)`.
  4. $Q = \sum_{i=0}^{u-1} a_i P_i$ (fail if $Q = \mathcal{O}$), `gacc = 1`, `tacc = 0`.
- `KeyAggTweak(Q, gacc, tacc, t, is_xonly)`:
  1. If `is_xonly` and $y(Q)$ is odd: $Q \leftarrow -Q$, `gacc <- -gacc mod n`, `tacc <- -tacc mod n`.
  2. $Q \leftarrow Q + t \cdot G$ (fail if $Q = \mathcal{O}$), `tacc <- (tacc + t) mod n`.
- `NonceGen`: mixes 64 bytes of fresh CSPRNG entropy with optional `session_rand[64]` (`rand = csprng XOR session_rand`), computes `rand' = seckey XOR tagged_shake256("P521/MuSig/aux", rand, 66)` (if `seckey` provided) or `0x0000 || rand` (if `seckey` omitted), and for `idx` in `{0, 1}` derives:
  `k_{idx+1} = tagged_hash_to_scalar("P521/MuSig/nonce", rand'[66] || uint8(67) || pk[67] || uint8(agg_pk ? 66 : 0) || agg_pk[0 or 66] || uint8(msg ? 1 : 0) || (be64(len(msg)) || msg if msg) || be32(len(extra_in)) || extra_in || uint8(idx))`.
  Public nonce is `compress(k_1 * G) || compress(k_2 * G)` (134 bytes). Secret nonces are one-shot and zeroized immediately upon `PartialSign`.
- `NonceAgg`: sums $R_{1,\text{agg}} = \sum R_{i,1}$ and $R_{2,\text{agg}} = \sum R_{i,2}$, encoding $\mathcal{O}$ as 67 zero bytes (`0x00 * 67`).
- `NonceProcess(aggnonce[134], msg, Q)`:
  1. `b = tagged_hash_to_scalar("P521/MuSig/noncecoef", aggnonce || xbytes(Q) || msg)`.
  2. $R' = R_{1,\text{agg}} + b \cdot R_{2,\text{agg}}$; $R = R'$ if $R' \ne \mathcal{O}$ else $G$.
  3. `r_negated = (y(R) & 1)`, `e = tagged_hash_to_scalar("P521/BIP340/challenge", xbytes(R) || xbytes(Q) || msg)`.
- `PartialSign` / `PartialSigVerify` / `PartialSigAgg`:
  - Let $g_Q = 1$ if $y(Q)$ is even else $n - 1$, $d = (g_Q \cdot \text{gacc} \cdot d_{\text{raw}}) \bmod n$, and $(k_1', k_2') = (-k_1, -k_2) \bmod n$ if `r_negated` else $(k_1, k_2)$.
  - Partial signature: $s_i = (k_1' + b \cdot k_2' + e \cdot a_i \cdot d) \bmod n$ (66 bytes). The checked signer verifies it with the cached public nonce and derived public key.
  - Aggregate signature: $s = (\sum s_i + e \cdot g_Q \cdot \text{tacc}) \bmod n$, returning `xbytes(R) || bytes(s)` (verified against `xbytes(Q)` before return).

## 6. FROST (t-of-n Threshold Schnorr)

### Profile 2 framing and agreement

The profile identifier is the unsigned big-endian value `00 00 00 02` in the p521-schnorr FROST protocol. The following payloads are complete, fixed-length byte strings. The authenticated transport identifies the message type, sender and signing attempt. Reject truncated, unversioned or overlong payloads before decoding. The C API takes decoded fields.

| Payload | Encoding | Bytes |
|---|---|---:|
| Coordinator or signer announcement | `be32(profile)` | 4 |
| Signing commitment | `be32(profile) ‖ be32(id) ‖ compress(D) ‖ compress(E)` | 142 |
| Signature share | `be32(profile) ‖ be32(id) ‖ bytes(z)` | 74 |

1. Authenticate the coordinator and every selected signer. Bind their declarations to a common, fresh ceremony identifier, group public key, approved signer set and intended message in the application. Retain the exact selected IDs. Every party must see the same roster. Missing announcements must stop setup. Zero represents a missing declaration in the API.
2. Before asking for commitments, check the coordinator's declaration and one declaration for every selected signer in ascending ID order. Require profile 2 everywhere. Reject duplicate or zero IDs. Never downgrade or relabel an unversioned message. The coordinator can use `p521_frost_check_roster`. Each signer enforces this check in `p521_frost_nonce_gen` and also requires its own ID and a count within its threshold and group size.
3. Keep the roster fixed for that attempt. The signer caches `tagged_shake256("P521/FROST/roster", be32(2) ‖ compress(Y) ‖ be32(count) ‖ be32(id₁) ‖ … ‖ be32(idₖ), 64)` in its one-shot nonce. Before producing a share, recompute it using the group key and sorted commitment IDs. Reject changes and consume the nonce on every signing attempt.
4. Require the same profile on every commitment and share, including during aggregation without public shares. Profile fields are checked separately from the binding-factor input. The prefix is excluded from the canonical commitment list $B$ below. A failed agreement requires a new attempt. The library cannot authenticate transport messages, detect a peer that misstates its implementation, or ensure that all parties received identical announcements.

### Key setup and signing

- Participant IDs: non-zero 32-bit unsigned integers `uint32_t` in $[1, 2^{32} - 1]$ (encoded as 4-byte big-endian `be32(id)` in hashes; group size bounded by `P521_FROST_MAX_PARTICIPANTS = 65535`).
- **Trusted Dealer**: assigns participant IDs $1, 2, \dots, \text{max\_signers}$ and evaluates $f(x) = \sum_{k=0}^{t-1} a_k x^k \bmod n$.
- **Pedersen DKG (2-round)**:
  - Round 1 Schnorr PoK challenge: `c_pop = tagged_hash_to_scalar("P521/FROST/dkg_pop", be32(id) || compress(C_0) || compress(R))`, `z_pop = (k_pop + c_pop * a_{i,0}) mod n`. (Note: applications running concurrent DKG ceremonies should bind Round 1/2 transport messages to a unique ceremony ID at the transport layer.)
  - Round 2 and Finalize both verify all peer PoKs and check that the participant's own Round 1 commitments match its polynomial. Finalize also verifies every peer's Round 2 share via Feldman VSS ($\sum_{k=0}^{t-1} j^k C_{i,k} = f_i(j) \cdot G$).
- `NonceGen`: mixes 64 bytes of fresh CSPRNG entropy with optional `aux_rand[64]` (`rand = csprng XOR aux_rand`) and derives `(d_i, e_i)` for `idx` in `{0, 1}` as `tagged_hash_to_scalar("P521/FROST/nonce", rand[64] || secret_share[66] || uint8(idx))`.
- **2-round Signing & Aggregation**:
  1. Verify signer's own `(D_i, E_i)` appears unmodified in the commitment list (RFC 9591 §5.2).
  2. Sort commitments by ascending participant ID into $B = \text{be32}(k_0) \| D_{k_0} \| E_{k_0} \| \dots$.
  3. Binding factor: $\rho_j = \text{tagged\_hash\_to\_scalar}(\text{"P521/FROST/rho"}, \text{compress}(Y) \| \text{be64}(\text{len}(m)) \| m \| B \| \text{be32}(j))$ where $Y$ is the 67-byte compressed group public key; $R = \sum_j (D_j + \rho_j E_j)$ (fail if $R = \mathcal{O}$).
  4. Challenge: $c = \text{tagged\_hash\_to\_scalar}(\text{"P521/BIP340/challenge"}, \text{xbytes}(R) \| \text{xbytes}(Y) \| m)$.
  5. Let $(d_i', e_i') = (-d_i, -e_i) \bmod n$ if $y(R)$ is odd else $(d_i, e_i)$, $s_i' = -s_i \bmod n$ if $y(Y)$ is odd else $s_i$, and $\lambda_i = \prod_{j \ne i} \frac{j}{j - i} \bmod n$.
  6. Signature share: $z_i = (d_i' + \rho_i e_i' + \lambda_i s_i' c) \bmod n$; aggregate signature: `xbytes(R) || bytes(sum(z_i) mod n)`.
  7. The checked signer verifies its share against its public share. The coordinator always checks the final signature equation. Supplying public shares also enables a randomized batch check of the shares. Use `p521_frost_verify_share` for individual results.

## 7. BIP32 HD Derivation

- Seed length: at least **16 bytes** (128 bits); extended keys carry a 64-byte chain code (`P521_BIP32_CHAINCODE_SIZE`) and maximum depth `255`.
- Master: `I = tagged_shake256("P521/BIP32/master", seed, 162)`; `sk = I[0..97] mod n` (fail if `0`), `cc = I[98..161]`.
- Child: `I = tagged_shake256("P521/BIP32/child", parent_cc || data, 162)` where `data` is `0x00 || sk[66] || be32(idx)` (hardened, `idx >= 2^31`) or `pk[67] || be32(idx)` (normal, `idx < 2^31`); `tweak = I[0..97] mod n`, `child_sk = (parent_sk + tweak) mod n` (fail if `0`), `child_cc = I[98..161]`.
- Parent fingerprint: `tagged_shake256("P521/BIP32/fingerprint", parent_pk[67], 4)`.
