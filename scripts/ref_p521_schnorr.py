#!/usr/bin/env python3
"""
Independent pure-Python reference implementation of p521-schnorr (SPEC.md).
Uses ONLY Python's built-in big-int arithmetic and hashlib.shake_256
(no OpenSSL EC calls) so it independently verifies the C implementation.
"""

import hashlib
import struct

# NIST P-521 (secp521r1) parameters
P = (1 << 521) - 1
A = P - 3
B = 0x0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B503F00
N = 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
Gx = 0x00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5BD66
Gy = 0x011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD16650
G = (Gx, Gy)


def tagged_shake256(tag: str, msg: bytes, out_len: int) -> bytes:
    th = hashlib.shake_256(tag.encode("ascii")).digest(64)
    return hashlib.shake_256(th + th + msg).digest(out_len)


def tagged_hash_to_scalar(tag: str, msg: bytes) -> int:
    return int.from_bytes(tagged_shake256(tag, msg, 98), "big") % N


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
    k %= N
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
    P_pt = point_mul(seckey, G)
    d = (N - seckey) % N if (P_pt[1] & 1) else seckey
    pk_x = int_to_bytes66(P_pt[0])
    aux_h = tagged_shake256("P521/BIP340/aux", aux_rand, 66)
    t = bytes(a ^ b for a, b in zip(int_to_bytes66(d), aux_h))
    k_prime = tagged_hash_to_scalar("P521/BIP340/nonce", t + pk_x + msg)
    assert k_prime != 0
    R = point_mul(k_prime, G)
    k = (N - k_prime) % N if (R[1] & 1) else k_prime
    r_x = int_to_bytes66(R[0])
    e = tagged_hash_to_scalar("P521/BIP340/challenge", r_x + pk_x + msg)
    s = (k + e * d) % N
    return r_x + int_to_bytes66(s)


def schnorr_verify(sig: bytes, msg: bytes, pk_x: bytes) -> bool:
    P_pt = lift_x(pk_x)
    if P_pt is None:
        return False
    r_bytes, s_bytes = sig[:66], sig[66:]
    r = int.from_bytes(r_bytes, "big")
    s = int.from_bytes(s_bytes, "big")
    if r >= P or s >= N:
        return False
    e = tagged_hash_to_scalar("P521/BIP340/challenge", r_bytes + pk_x + msg)
    R = point_add(point_mul(s, G), point_mul((N - e) % N, P_pt))
    return R is not None and (R[1] & 1) == 0 and R[0] == r


def bip32_master(seed: bytes):
    I = tagged_shake256("P521/BIP32/master", seed, 162)
    sk = int.from_bytes(I[:98], "big") % N
    cc = I[98:]
    return sk, cc


def bip32_child_priv(sk: int, cc: bytes, idx: int):
    pk = point_compress(point_mul(sk, G))
    if idx >= 0x80000000:
        data = b"\x00" + int_to_bytes66(sk) + struct.pack(">I", idx)
    else:
        data = pk + struct.pack(">I", idx)
    I = tagged_shake256("P521/BIP32/child", cc + data, 162)
    tweak = int.from_bytes(I[:98], "big") % N
    return (sk + tweak) % N, I[98:]


def musig_keyagg(pks: list[bytes]):
    L = tagged_shake256("P521/KeyAgg list", b"".join(pks), 64)
    pk2 = None
    for pk in pks[1:]:
        if pk != pks[0]:
            pk2 = pk
            break
    Q = None
    for pk in pks:
        a = 1 if (pk2 is not None and pk == pk2) else tagged_hash_to_scalar("P521/KeyAgg coefficient", L + pk)
        pt = lift_x(pk[1:])
        if pk[0] == 0x03:
            pt = point_neg(pt)
        Q = point_add(Q, point_mul(a, pt))
    return Q, L, pk2


if __name__ == "__main__":
    # Vector 1: Schnorr
    sk1 = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0
    aux1 = bytes(range(64))
    msg1 = b"p521-schnorr test vector 1"
    pk1_comp = point_compress(point_mul(sk1, G))
    sig1 = schnorr_sign(sk1, msg1, aux1)
    assert schnorr_verify(sig1, msg1, pk1_comp[1:])

    # Vector 2: BIP32 m/44'/0'/0'/0/0
    seed = bytes(range(32))
    m_sk, m_cc = bip32_master(seed)
    c_sk, c_cc = m_sk, m_cc
    for idx in [0x80000000 + 44, 0x80000000 + 0, 0x80000000 + 0, 0, 0]:
        c_sk, c_cc = bip32_child_priv(c_sk, c_cc, idx)

    # Vector 3: MuSig2 KeyAgg of sk1 and sk2
    sk2 = 0xFEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210
    pk2_comp = point_compress(point_mul(sk2, G))
    Q, _, _ = musig_keyagg([pk1_comp, pk2_comp])

    print("SCHNORR_SK1 =", int_to_bytes66(sk1).hex())
    print("SCHNORR_PK1_COMP =", pk1_comp.hex())
    print("SCHNORR_SIG1 =", sig1.hex())
    print("BIP32_MASTER_SK =", int_to_bytes66(m_sk).hex())
    print("BIP32_MASTER_CC =", m_cc.hex())
    print("BIP32_CHILD_SK =", int_to_bytes66(c_sk).hex())
    print("BIP32_CHILD_CC =", c_cc.hex())
    print("MUSIG_SK2 =", int_to_bytes66(sk2).hex())
    print("MUSIG_AGG_Q_COMP =", point_compress(Q).hex())
