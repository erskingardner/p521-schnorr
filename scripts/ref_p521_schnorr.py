#!/usr/bin/env python3
"""
Independent pure-Python reference implementation of p521-schnorr (SPEC.md).
Uses ONLY Python's built-in big-int arithmetic and hashlib.sha512
so it independently verifies the C implementation and SHRINCSnet parity.
"""

import hashlib
import pathlib
import re
import struct
import sys

# NIST P-521 (secp521r1) parameters
P = (1 << 521) - 1
A = P - 3
B = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
N = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
Gx = 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66
Gy = 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650
G = (Gx, Gy)


def tagged_sha512(tag: str, msg: bytes, out_len: int = 64) -> bytes:
    assert 1 <= out_len <= 64
    th = hashlib.sha512(tag.encode("ascii")).digest()
    return hashlib.sha512(th + th + msg).digest()[:out_len]


def tagged_challenge(msg: bytes) -> int:
    # 2^512 < N, so no mod N reduction is needed (exact SHRINCSnet rule).
    return int.from_bytes(tagged_sha512("P521Schnorr/challenge", msg, 64), "big")


def tagged_wide_scalar(tag: str, msg: bytes) -> int:
    hi = tagged_sha512(tag, b"\x00" + msg, 64)
    lo = tagged_sha512(tag, b"\x01" + msg, 64)
    return int.from_bytes(hi + lo, "big") % N


def int_to_bytes66(v: int) -> bytes:
    return v.to_bytes(66, "big")


def point_add(P1, P2):
    if P1 is None:
        return P2
    if P2 is None:
        return P1
    x1, y1 = P1
    x2, y2 = P2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = ((3 * x1 * x1 + A) * pow(2 * y1, -1, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k: int, pt):
    # Keep the full multiplier so the order check really evaluates [N]G.
    if k < 0:
        return point_mul(-k, point_neg(pt))
    res = None
    addend = pt
    while k:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res


def point_neg(pt):
    if pt is None:
        return None
    return (pt[0], (P - pt[1]) % P)


def point_compress(pt) -> bytes:
    prefix = 0x03 if (pt[1] & 1) else 0x02
    return bytes([prefix]) + int_to_bytes66(pt[0])


def point_decompress(comp: bytes):
    assert len(comp) == 67 and comp[0] in (2, 3)
    pt = lift_x(comp[1:])
    if pt is None:
        return None
    if comp[0] == 3:
        pt = point_neg(pt)
    return pt


def lift_x(x_bytes: bytes):
    x = int.from_bytes(x_bytes, "big")
    if x >= P:
        return None
    y2 = (pow(x, 3, P) + A * x + B) % P
    # P = 2^521 - 1 == 3 (mod 4) => sqrt(y2) = y2^((P+1)//4) mod P
    y = pow(y2, (P + 1) >> 2, P)
    if (y * y) % P != y2:
        return None
    if y & 1:
        y = P - y
    return (x, y)


def schnorr_sign(seckey: int, msg: bytes, aux_rand: bytes) -> bytes:
    assert len(aux_rand) == 32
    P_pt = point_mul(seckey, G)
    d = (N - seckey) % N if (P_pt[1] & 1) else seckey
    pk_x = int_to_bytes66(P_pt[0])
    t = tagged_sha512("P521Schnorr/aux", int_to_bytes66(d) + aux_rand, 64)
    k_prime = tagged_wide_scalar("P521Schnorr/nonce", t + pk_x + msg)
    assert k_prime != 0
    R = point_mul(k_prime, G)
    k = (N - k_prime) % N if (R[1] & 1) else k_prime
    r_x = int_to_bytes66(R[0])
    e = tagged_challenge(r_x + pk_x + msg)
    s = (k + e * d) % N
    return r_x + int_to_bytes66(s)


def schnorr_verify(sig: bytes, msg: bytes, pk_x: bytes) -> bool:
    if len(sig) != 132 or len(pk_x) != 66:
        return False
    P_pt = lift_x(pk_x)
    if P_pt is None:
        return False
    r_bytes, s_bytes = sig[:66], sig[66:]
    r = int.from_bytes(r_bytes, "big")
    s = int.from_bytes(s_bytes, "big")
    if r >= P or s >= N:
        return False
    e = tagged_challenge(r_bytes + pk_x + msg)
    R = point_add(point_mul(s, G), point_mul((N - e) % N, P_pt))
    return R is not None and (R[1] & 1) == 0 and R[0] == r


def xonly_tweak_seckey(sk: int, tweak: int) -> int:
    P_pt = point_mul(sk, G)
    d = (N - sk) % N if (P_pt[1] & 1) else sk
    return (d + tweak) % N


def xonly_tweak_pubkey(pk_x: bytes, tweak: int):
    P_pt = lift_x(pk_x)
    Q = point_add(P_pt, point_mul(tweak, G))
    assert Q is not None
    return int_to_bytes66(Q[0]), (Q[1] & 1)


def bip32_master(seed: bytes):
    if len(seed) < 16:
        raise ValueError("A seed must contain at least 16 bytes")
    sk = tagged_wide_scalar("P521Schnorr/BIP32/master", seed)
    if sk == 0:
        raise ValueError("Invalid master key")
    cc = tagged_sha512("P521Schnorr/BIP32/master", b"\x02" + seed, 64)
    return sk, cc


def bip32_fingerprint(pk_comp: bytes) -> bytes:
    return tagged_sha512("P521Schnorr/BIP32/fingerprint", pk_comp, 4)


def bip32_child_priv(sk: int, cc: bytes, idx: int):
    pk = point_compress(point_mul(sk, G))
    fp = bip32_fingerprint(pk)
    if idx >= 0x80000000:
        data = b"\x00" + int_to_bytes66(sk) + struct.pack(">I", idx)
    else:
        data = pk + struct.pack(">I", idx)
    tweak = tagged_wide_scalar("P521Schnorr/BIP32/child", cc + data)
    child = (sk + tweak) % N
    if child == 0:
        raise ValueError("Invalid child key")
    child_cc = tagged_sha512("P521Schnorr/BIP32/child", b"\x02" + cc + data, 64)
    return child, child_cc, fp


def musig_keyagg_coef(L: bytes, pk2: bytes | None, pk: bytes) -> int:
    if pk2 is not None and pk == pk2:
        return 1
    return tagged_wide_scalar("P521Schnorr/KeyAgg coefficient", L + pk)


def musig_keyagg(pks: list[bytes]):
    L = tagged_sha512("P521Schnorr/KeyAgg list", b"".join(pks), 64)
    pk2 = None
    for pk in pks[1:]:
        if pk != pks[0]:
            pk2 = pk
            break
    Q = None
    for pk in pks:
        a = musig_keyagg_coef(L, pk2, pk)
        pt = point_decompress(pk)
        Q = point_add(Q, point_mul(a, pt))
    assert Q is not None
    return Q, L, pk2, 1, 0


def musig_tweak(Q, gacc: int, tacc: int, tweak: int, is_xonly: bool):
    if is_xonly and (Q[1] & 1):
        Q = point_neg(Q)
        gacc = (N - gacc) % N
        tacc = (N - tacc) % N
    Q = point_add(Q, point_mul(tweak, G))
    assert Q is not None
    tacc = (tacc + tweak) % N
    return Q, gacc, tacc


def musig_nonce_gen_det(rand32: bytes, seckey: int | None, pubkey: bytes,
                        agg_pk: bytes | None, msg: bytes | None, extra_in: bytes):
    assert len(rand32) == 32
    if seckey is not None:
        rand_prime = tagged_sha512("P521Schnorr/MuSig/aux", int_to_bytes66(seckey) + rand32, 64)
    else:
        rand_prime = (b"\x00" * 32) + rand32

    ks = []
    pubnonce = b""
    for idx in (0, 1):
        buf = rand_prime + bytes([67]) + pubkey
        if agg_pk is not None:
            buf += bytes([66]) + agg_pk
        else:
            buf += b"\x00"
        if msg is not None:
            buf += b"\x01" + struct.pack(">Q", len(msg)) + msg
        else:
            buf += b"\x00"
        buf += struct.pack(">I", len(extra_in)) + extra_in + bytes([idx])
        k = tagged_wide_scalar("P521Schnorr/MuSig/nonce", buf)
        assert k != 0
        ks.append(k)
        pubnonce += point_compress(point_mul(k, G))
    return ks[0], ks[1], pubnonce


def musig_nonce_agg(pubnonces: list[bytes]) -> bytes:
    out = b""
    for j in (0, 1):
        acc = None
        for pn in pubnonces:
            pt = point_decompress(pn[j * 67 : (j + 1) * 67])
            acc = point_add(acc, pt)
        out += (b"\x00" * 67) if acc is None else point_compress(acc)
    return out


def musig_sign_and_agg(pks: list[bytes], signers: list[tuple[int, int, int, bytes]],
                       Q, L: bytes, pk2: bytes | None, gacc: int, tacc: int, msg: bytes) -> tuple[list[bytes], bytes]:
    aggnonce = musig_nonce_agg([s[3] for s in signers])
    R1 = None if aggnonce[:67] == b"\x00" * 67 else point_decompress(aggnonce[:67])
    R2 = None if aggnonce[67:] == b"\x00" * 67 else point_decompress(aggnonce[67:])
    Q_x = int_to_bytes66(Q[0])
    b = tagged_wide_scalar("P521Schnorr/MuSig/noncecoef", aggnonce + Q_x + msg)
    R = R1 if R2 is None else point_add(R1, point_mul(b, R2))
    if R is None:
        R = G
    r_neg = (R[1] & 1) == 1
    R_x = int_to_bytes66(R[0])
    e = tagged_challenge(R_x + Q_x + msg)

    psigs = []
    s_sum = 0
    for sk, k1, k2, _ in signers:
        pk = point_compress(point_mul(sk, G))
        if r_neg:
            k1 = (N - k1) % N
            k2 = (N - k2) % N
        d = (N - sk) % N if (Q[1] & 1) else sk
        d = (d * gacc) % N
        a = musig_keyagg_coef(L, pk2, pk)
        ps = (k1 + b * k2 + e * a * d) % N
        psigs.append(int_to_bytes66(ps))
        s_sum = (s_sum + ps) % N

    tweak_term = (e * tacc) % N
    if Q[1] & 1:
        tweak_term = (N - tweak_term) % N
    s_final = (s_sum + tweak_term) % N
    return psigs, R_x + int_to_bytes66(s_final)


def frost_eval_poly(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % N
    return acc


def frost_nonce_gen_det(rand32: bytes, secret_share: int):
    assert len(rand32) == 32
    ss_bytes = int_to_bytes66(secret_share)
    d = tagged_wide_scalar("P521Schnorr/FROST/nonce", rand32 + ss_bytes + b"\x00")
    e = tagged_wide_scalar("P521Schnorr/FROST/nonce", rand32 + ss_bytes + b"\x01")
    D = point_compress(point_mul(d, G))
    E = point_compress(point_mul(e, G))
    return d, e, D, E


def frost_roster_hash(group_pk: bytes, signer_ids: list[int]) -> bytes:
    # Profile 3 uses SHA-512 with the group-bound rho formula below. Profile and
    # roster metadata stay outside the binding-factor input and final signature.
    ids = b"".join(struct.pack(">I", i) for i in sorted(signer_ids))
    data = struct.pack(">I", 3) + group_pk + struct.pack(">I", len(signer_ids)) + ids
    return tagged_sha512("P521Schnorr/FROST/roster", data, 64)


def frost_lagrange(target_id: int, ids: list[int]) -> int:
    num, den = 1, 1
    for j in ids:
        if j == target_id:
            continue
        num = (num * j) % N
        den = (den * (j - target_id)) % N
    return (num * pow(den, -1, N)) % N


def frost_session(group_pk: bytes, commitments: dict[int, tuple[bytes, bytes]], msg: bytes):
    ids = sorted(commitments)
    B_enc = b"".join(struct.pack(">I", i) + b"".join(commitments[i]) for i in ids)
    rhos = {}
    R = None
    for i in ids:
        rho_in = group_pk + struct.pack(">Q", len(msg)) + msg + B_enc + struct.pack(">I", i)
        rho = tagged_wide_scalar("P521Schnorr/FROST/rho", rho_in)
        rhos[i] = rho
        Di, Ei = map(point_decompress, commitments[i])
        R = point_add(R, point_add(Di, point_mul(rho, Ei)))
    assert R is not None
    r_odd = (R[1] & 1) == 1
    R_x = int_to_bytes66(R[0])
    c = tagged_challenge(R_x + group_pk[1:] + msg)
    return rhos, r_odd, R_x, c


def frost_sign_and_agg(group_pk: bytes, shares: dict[int, int],
                       nonces: dict[int, tuple[int, int, bytes, bytes]], msg: bytes):
    commitments = {i: (D, E) for i, (_, _, D, E) in nonces.items()}
    rhos, r_odd, R_x, c = frost_session(group_pk, commitments, msg)
    ids = sorted(nonces)
    z_shares = {}
    z_sum = 0
    for i in ids:
        d_i, e_i, _, _ = nonces[i]
        s_i = shares[i]
        if r_odd:
            d_i = (N - d_i) % N
            e_i = (N - e_i) % N
        if group_pk[0] == 3:
            s_i = (N - s_i) % N
        lam = frost_lagrange(i, ids)
        z_i = (d_i + rhos[i] * e_i + lam * s_i * c) % N
        z_shares[i] = int_to_bytes66(z_i)
        z_sum = (z_sum + z_i) % N

    return z_shares, R_x + int_to_bytes66(z_sum), r_odd


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O so reference assertions are enabled")
    assert (Gy * Gy - Gx**3 - A * Gx - B) % P == 0
    assert point_mul(N, G) is None
    assert point_mul(N - 1, G) == point_neg(G)

    # Vector 1: Schnorr
    sk1 = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0
    aux1 = bytes(range(32))
    msg1 = b"p521-schnorr test vector 1"
    pk1_comp = point_compress(point_mul(sk1, G))
    sig1 = schnorr_sign(sk1, msg1, aux1)
    assert schnorr_verify(sig1, msg1, pk1_comp[1:])
    # Non-canonical signature/pubkey lengths must be rejected
    assert not schnorr_verify(sig1[:66] + b"\x00" + sig1[66:], msg1, pk1_comp[1:])
    assert not schnorr_verify(sig1, msg1, b"\x00" + pk1_comp[1:])

    # Independent cross-check against published SHRINCSnet vectors (bitcoin-dev)
    shrincsnet_vectors = [
        (1, bytes.fromhex("8b88b43905a9709b2866ba9d1360f5455357966d7b37bfe25d40d5b6b52f1454"),
         "01c69a48c43c52bfddb33b32cb5a87b507de5b33f8c8c6af72f3feb0794464979e63241c9e82c8f1fb99e21121ba66d5868a812e8df5cb0001224d0ae118d25442f000efdbdd3d58d2d3b488254bddb7e448c2f2e63ef44e4abc039728315a3332b3ca710d5e7486a8f367d04a2eb52605d93abd3a07316c5c66dabd1c9ac70cdee22762"),
        (1, b"",
         "00acc7b18d8798ff1069d22a3756927795672695db0b83cee6d96c82c6ebc717097a6bb531069d3ec158470e986a97c324fe94395d231943d40445ce50b92f4576ab0062ac57490374fc357fd8009d36430bd0602f35d53bba69d5f3064233ece250aea755c1fb792a5083130679d4cac95827c05982bf802a2f150c9bd64f2b9c87f975"),
        (1, bytes.fromhex(
            "1144eaee067d5082c955c1f5e090f7decd02b2765020fdc19545561e442d5cf8"
            "d2ec2850284951155047235e853023401ef0fc8db7cd2442d63214c4b3faa879"
            "fea7ea085babfae9de65b88f093e76e898822fa3e905521730fb6741fd95d483"
            "4b38cadb59c692627eb1a79a6a820a001753719452ac15752cc79052b777fbaa"
            "756dc44ae9e236c3b22ba634e9b3e0203299f20bcdb7e5ff221d9ec97395cfe4"
            "aa48a1eb4742513afd07a6a5b965f820ab0549cd6863561762adfb65225c2339"
            "023ed03b53417ef1"),
         "0018ad3a7d5d182ea40d070a7948a926ad1c23a98068a34a179f9f6dfebe9a55f70ef64504783dbf90080c100e56c33bdc6ea4375de56f1e2afa4872290a9b4eb509016659a8caa5d1b4519a1efcbd903e323ca539bcca8681c75062761b18a1971148741351a53ac265d11c70693fa336f008075e57ddfb61ec59e629d6e0d6d2f56119"),
        (N - 1, bytes.fromhex("06bec24cf4d2418e5322cf077f1485b837171baf9b7141ca23e990584b161ad4"),
         "0196bfd1c8f2649fc18f9c1e300d33bcd96d67175b37e4f2b4305d27fb89a9cf03aa4fa784e9464a475cdd7b47881a876b08c2afa74a093be7d206731276eec066b90048321b7971dab9403f6010d903350477d1fb439d5394f386cc8c9c0700ffad8912dddb52c11f77e70bf974cc2b23254f7e46ab63b8c1a46433429b01341faeb6f6"),
    ]
    for sh_sk, sh_msg, sh_exp_hex in shrincsnet_vectors:
        sh_sig = schnorr_sign(sh_sk, sh_msg, bytes(32))
        assert sh_sig.hex() == sh_exp_hex
        assert schnorr_verify(sh_sig, sh_msg, int_to_bytes66(point_mul(sh_sk, G)[0]))

    # Vector 2: BIP32 m/44'/0'/0'/0/0
    seed = bytes(range(32))
    m_sk, m_cc = bip32_master(seed)
    c_sk, c_cc, c_fp = m_sk, m_cc, b"\x00" * 4
    for idx in [0x80000000 + 44, 0x80000000 + 0, 0x80000000 + 0, 0, 0]:
        c_sk, c_cc, c_fp = bip32_child_priv(c_sk, c_cc, idx)

    # Vector 3: X-only tweak on an ODD-y secret key (sk2 has 0x03 compressed prefix!)
    sk2 = 0xFEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
    pk2_comp = point_compress(point_mul(sk2, G))
    assert pk2_comp[0] == 0x03  # exercises odd-y negation!
    tw_scalar = 0x0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20
    tw_sk2 = xonly_tweak_seckey(sk2, tw_scalar)
    tw_xpk2, tw_par2 = xonly_tweak_pubkey(pk2_comp[1:], tw_scalar)
    assert point_compress(point_mul(tw_sk2, G)) == bytes([0x03 if tw_par2 else 0x02]) + tw_xpk2

    # Vector 4: MuSig2 KeyAgg (2-key) + full 3-signer duplicate-key [pk1, pk1, pk2] tweaked KAT
    Q_2, _, _, _, _ = musig_keyagg([pk1_comp, pk2_comp])

    pks_dup = [pk1_comp, pk1_comp, pk2_comp]
    Q_m, L_m, pk2_m, gacc_m, tacc_m = musig_keyagg(pks_dup)
    tw_plain = 0x1111111111111111111111111111111111111111111111111111111111111111
    tw_xonly = 0x2222222222222222222222222222222222222222222222222222222222222222
    Q_m, gacc_m, tacc_m = musig_tweak(Q_m, gacc_m, tacc_m, tw_plain, False)
    Q_m, gacc_m, tacc_m = musig_tweak(Q_m, gacc_m, tacc_m, tw_xonly, True)
    musig_msg = b"MuSig2 duplicate-key tweaked KAT"
    agg_xpk_m = int_to_bytes66(Q_m[0])
    r0 = bytes([0x10 + i for i in range(32)])
    r1 = bytes([0x50 + i for i in range(32)])
    r2 = bytes([0x90 + i for i in range(32)])
    k1_0, k2_0, pn0 = musig_nonce_gen_det(r0, sk1, pk1_comp, agg_xpk_m, musig_msg, b"")
    k1_1, k2_1, pn1 = musig_nonce_gen_det(r1, None, pk1_comp, None, None, b"ctx")
    k1_2, k2_2, pn2 = musig_nonce_gen_det(r2, sk2, pk2_comp, agg_xpk_m, musig_msg, b"ctx2")
    musig_psigs, musig_sig = musig_sign_and_agg(
        pks_dup,
        [(sk1, k1_0, k2_0, pn0), (sk1, k1_1, k2_1, pn1), (sk2, k1_2, k2_2, pn2)],
        Q_m, L_m, pk2_m, gacc_m, tacc_m, musig_msg,
    )
    assert schnorr_verify(musig_sig, musig_msg, agg_xpk_m)

    # Vector 5: FROST 2-of-3 KAT with ODD-y group pubkey (a0 = sk2 -> Y has prefix 0x03) and EVEN R
    a0 = sk2
    a1 = 0x3333333333333333333333333333333333333333333333333333333333333333
    frost_group_pk = point_compress(point_mul(a0, G))
    assert frost_group_pk[0] == 0x03
    frost_shares = {i: frost_eval_poly([a0, a1], i) for i in (1, 2, 3)}
    fn1 = frost_nonce_gen_det(bytes([0xA0 + i for i in range(32)]), frost_shares[1])
    fn3 = frost_nonce_gen_det(bytes([0xC0 + i for i in range(32)]), frost_shares[3])
    frost_msg = b"FROST 2-of-3 odd-Y KAT vector"
    frost_zshares, frost_sig, frost_rodd = frost_sign_and_agg(
        frost_group_pk, frost_shares, {1: fn1, 3: fn3}, frost_msg
    )
    assert not frost_rodd
    assert schnorr_verify(frost_sig, frost_msg, frost_group_pk[1:])

    # Vector 6: FROST 2-of-3 KAT with EVEN-y group pubkey (a0 = sk1 -> Y has prefix 0x02) and ODD R
    b0 = sk1
    b1 = 0x3333333333333333333333333333333333333333333333333333333333333333
    frost2_group_pk = point_compress(point_mul(b0, G))
    assert frost2_group_pk[0] == 0x02
    frost2_shares = {i: frost_eval_poly([b0, b1], i) for i in (1, 2, 3)}
    f2n1 = frost_nonce_gen_det(bytes([1]) * 32, frost2_shares[1])
    f2n2 = frost_nonce_gen_det(bytes([2]) * 32, frost2_shares[2])
    frost2_msg = b"FROST even-Y odd-R KAT"
    frost2_zshares, frost2_sig, frost2_rodd = frost_sign_and_agg(
        frost2_group_pk, frost2_shares, {1: f2n1, 2: f2n2}, frost2_msg
    )
    assert frost2_rodd
    assert schnorr_verify(frost2_sig, frost2_msg, frost2_group_pk[1:])

    # Vector 7: BIP32 canonical 140-byte xpub serialization for m/44'/0'/0'/0/0
    c_pk_comp = point_compress(point_mul(c_sk, G))
    bip32_child_xpub_ser = bytes([5]) + c_fp + struct.pack(">I", 0) + c_cc + c_pk_comp
    assert len(bip32_child_xpub_ser) == 140

    # Vector 8: FROST x-only tweak on odd-y group key (Vector 5) by tw_scalar
    assert frost_group_pk[0] == 0x03
    frost_tw_group_pt = point_add(point_neg(point_decompress(frost_group_pk)), point_mul(tw_scalar, G))
    frost_tw_group_pk = point_compress(frost_tw_group_pt)
    frost_tw_share1 = (-frost_shares[1] + tw_scalar) % N

    # Vector 9: Schnorr boundary KAT (empty message, all-zero aux_rand)
    sig_zero_aux = schnorr_sign(sk1, b"", bytes(32))
    assert schnorr_verify(sig_zero_aux, b"", pk1_comp[1:])

    vectors = {
        "SCHNORR_SK1": int_to_bytes66(sk1).hex(),
        "SCHNORR_PK1_COMP": pk1_comp.hex(),
        "SCHNORR_SIG1": sig1.hex(),
        "SCHNORR_ZERO_AUX_SIG": sig_zero_aux.hex(),
        "BIP32_MASTER_SK": int_to_bytes66(m_sk).hex(),
        "BIP32_MASTER_CC": m_cc.hex(),
        "BIP32_CHILD_SK": int_to_bytes66(c_sk).hex(),
        "BIP32_CHILD_CC": c_cc.hex(),
        "BIP32_CHILD_FP": c_fp.hex(),
        "BIP32_CHILD_XPUB_SER": bip32_child_xpub_ser.hex(),
        "TWEAK_SK2_OUT": int_to_bytes66(tw_sk2).hex(),
        "TWEAK_XPK2_OUT": tw_xpk2.hex(),
        "MUSIG_AGG_Q_COMP": point_compress(Q_2).hex(),
        "MUSIG_DUP_TW_Q": point_compress(Q_m).hex(),
        "MUSIG_DUP_PSIG0": musig_psigs[0].hex(),
        "MUSIG_DUP_PSIG1": musig_psigs[1].hex(),
        "MUSIG_DUP_PSIG2": musig_psigs[2].hex(),
        "MUSIG_DUP_SIG": musig_sig.hex(),
        "FROST_ROSTER": frost_roster_hash(frost_group_pk, [1, 3]).hex(),
        "FROST_SHARE1": int_to_bytes66(frost_shares[1]).hex(),
        "FROST_SHARE3": int_to_bytes66(frost_shares[3]).hex(),
        "FROST_Z1": frost_zshares[1].hex(),
        "FROST_Z3": frost_zshares[3].hex(),
        "FROST_SIG": frost_sig.hex(),
        "FROST_TW_GROUP_PK": frost_tw_group_pk.hex(),
        "FROST_TW_SHARE1": int_to_bytes66(frost_tw_share1).hex(),
        "FROST2_SHARE1": int_to_bytes66(frost2_shares[1]).hex(),
        "FROST2_SHARE2": int_to_bytes66(frost2_shares[2]).hex(),
        "FROST2_Z1": frost2_zshares[1].hex(),
        "FROST2_Z2": frost2_zshares[2].hex(),
        "FROST2_SIG": frost2_sig.hex(),
    }
    for k, v in vectors.items():
        print(f"{k} = {v}")
    print("TWEAK_PAR2 =", tw_par2)
    print("FROST_R_ODD =", frost_rodd)
    print("FROST2_R_ODD =", frost2_rodd)

    if "--verify-c-tests" in sys.argv[1:]:
        repo_root = pathlib.Path(__file__).resolve().parent.parent
        c_src = (repo_root / "tests" / "test_all.c").read_text(encoding="utf-8")
        # Count complete fixture values only. CTest checks the results at runtime.
        joined = re.sub(r'"\s+"', "", c_src)
        fixtures = {v.lower() for v in re.findall(
            r'hex_to_bytes\([^;]+?,\s*"([0-9a-fA-F]+)"\s*\);', joined)}
        missing = [name for name, hexval in vectors.items() if hexval.lower() not in fixtures]
        if missing:
            raise SystemExit(f"KAT drift: vectors missing from tests/test_all.c: {missing}")
        print(f"Found all {len(vectors)} KAT hex values in C fixtures.")
