"""Compare bytes from the production archive with Python integers and affine P-521."""
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ref_p521_schnorr as ref


def check_constants():
    """Link the reduction model and reference to the C constants. This is not a C proof."""
    source = (ROOT / "src/scalar.c").read_text()
    model = (ROOT / "verification/Scalar.lean").read_text()
    for name, value in (("order", ref.N), ("delta", 2**521 - ref.N)):
        literal = re.search(rf"^def {name} : Nat := (0x[0-9A-F]+)$", model, re.M)
        if not literal or int(literal[1], 16) != value:
            raise ValueError(f"Lean {name} differs from reference")
    for name, value, size in (("P521_N", ref.N, 9), ("P521_DELTA", 2**521 - ref.N, 5)):
        definition = re.search(rf"\b{name}\[{size}\] = \{{([^}}]+)\}};", source)
        if not definition:
            raise ValueError(f"Cannot read {name}")
        words = [int(x.strip().removesuffix("ULL"), 16) for x in definition[1].split(",")]
        if len(words) != size or sum(v << (64 * i) for i, v in enumerate(words)) != value:
            raise ValueError(f"C {name} differs from reference")
    sg = (ROOT / "src/safegcd_internal.h").read_text()
    for name, value, size, shift in (
        ("SG_P62", ref.P, 9, 62),
        ("SG_N62", ref.N, 9, 62),
        ("SG_DELTA62", 2**521 - ref.N, 5, 62),
        ("SG_P64", ref.P, 9, 64),
        ("SG_N64", ref.N, 9, 64),
    ):
        definition = re.search(rf"\b{name}\[{size}\] = \{{([^}}]+)\}};", sg)
        if not definition:
            raise ValueError(f"Cannot read {name}")
        words = [int(re.sub(r"(?:ULL|LL)$", "", x.strip()), 0) for x in definition[1].split(",")]
        if len(words) != size or sum(v << (shift * i) for i, v in enumerate(words)) != value:
            raise ValueError(f"C {name} differs from reference")
    n_inv62 = re.search(r"#define\s+SG_N_INV62\s+(0x[0-9A-Fa-f]+)ULL", sg)
    if not n_inv62 or (int(n_inv62[1], 16) * ref.N) % (1 << 62) != 1:
        raise ValueError("C SG_N_INV62 differs from reference")

    # Verify SHA-512 IV, K[80], and all 15 precomputed 128-byte tag midstates in src/hash.c
    hash_src = (ROOT / "src/hash.c").read_text()
    iv_m = re.search(r"SHA512_IV\[8\] = \{([^}]+)\};", hash_src)
    k_m = re.search(r"SHA512_K\[80\] = \{([^}]+)\};", hash_src)
    if not iv_m or not k_m:
        raise ValueError("Cannot read SHA512_IV / SHA512_K from src/hash.c")
    iv = [int(x.strip().removesuffix("ULL"), 16) for x in iv_m[1].split(",")]
    ks = [int(x.strip().removesuffix("ULL"), 16) for x in k_m[1].split(",")]
    if len(iv) != 8 or len(ks) != 80:
        raise ValueError("Unexpected SHA512 constant array length")
    mask64 = (1 << 64) - 1

    def rotr(x, n):
        return ((x >> n) | (x << (64 - n))) & mask64

    def compress(state, block):
        w = [int.from_bytes(block[8 * j : 8 * j + 8], "big") for j in range(16)]
        for j in range(16, 80):
            s0 = rotr(w[j - 15], 1) ^ rotr(w[j - 15], 8) ^ (w[j - 15] >> 7)
            s1 = rotr(w[j - 2], 19) ^ rotr(w[j - 2], 61) ^ (w[j - 2] >> 6)
            w.append((w[j - 16] + s0 + w[j - 7] + s1) & mask64)
        a, b, c, d, e, f, g, h = state
        for j in range(80):
            ep1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41)
            ch = (e & f) ^ ((~e & mask64) & g)
            t1 = (h + ep1 + ch + ks[j] + w[j]) & mask64
            ep0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (ep0 + maj) & mask64
            h, g, f, e, d, c, b, a = g, f, e, (d + t1) & mask64, c, b, a, (t1 + t2) & mask64
        return [(s + x) & mask64 for s, x in zip(state, (a, b, c, d, e, f, g, h))]

    ms_entries = re.findall(r'\{\s*"([^"]+)",\s*\{([^}]+)\}\s*\}', hash_src)
    if len(ms_entries) != 15:
        raise ValueError(f"Expected 15 precomputed SHA-512 midstates, found {len(ms_entries)}")
    pad128 = b"\x80" + b"\x00" * 111 + (128 * 8).to_bytes(16, "big")
    for tag, body in ms_entries:
        words = [int(x.strip().removesuffix("ULL"), 16) for x in body.split(",")]
        th = hashlib.sha512(tag.encode("ascii")).digest()
        expected_ms = compress(iv, th + th)
        if words != expected_ms:
            raise ValueError(f"Precomputed SHA-512 midstate mismatch for tag {tag!r}")
        fin = b"".join(x.to_bytes(8, "big") for x in compress(words, pad128))
        if fin != hashlib.sha512(th + th).digest():
            raise ValueError(f"SHA-512 IV/K constants failed empty-suffix cross-check for {tag!r}")


def run(executable):
    check_constants()
    inputs = bytearray()
    expected = []

    def reduce_case(data, b):
        inputs.extend(b"R" + bytes([len(data)]) + data + ref.int_to_bytes66(b))
        a = int.from_bytes(data, "big") % ref.N
        for op, value in (("reduce", a), ("add", a + b), ("sub", a - b),
                          ("mul", a * b), ("inverse", pow(b, -1, ref.N))):
            expected.append((op, ref.int_to_bytes66(value % ref.N)))

    for a in (0, 1, ref.N - 1, ref.N, ref.N + 1, 2 * ref.N - 1, 2**521,
              2**784 - 1, 2**1152 - 1):
        reduce_case(a.to_bytes(144, "big"), ref.N - 1)
    for i in range(128):
        length = (0, 1, 32, 64, 66, 98, 128, 143, 144, 145, 192, 255)[i % 12]
        needed = length + 128
        block = b"".join(
            hashlib.sha512(b"archive" + bytes([i, ctr])).digest()
            for ctr in range((needed + 63) // 64)
        )[:needed]
        reduce_case(block[:length], 1 + int.from_bytes(block[length:], "big") % (ref.N - 1))

    for i, length in enumerate((0, 1, 31, 32, 64, 127, 128, 129, 255)):
        key = (1, 2, ref.N - 1, 2**520, 2**512 - 1, ref.N - 2,
               2**256 + 1, 2**519 - 1, ref.N // 3)[i]
        msg = bytes(range(length))
        inputs.extend(b"S" + bytes([length]) + msg + ref.int_to_bytes66(key))
        expected.append(("compressed key", ref.point_compress(ref.point_mul(key, ref.G))))
        sig = ref.schnorr_sign(key, msg, bytes(32))
        for label in ("raw", "keypair", "raw checked", "keypair checked"):
            expected.append((label, sig))

    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "inputs.bin"
        path.write_bytes(inputs)
        actual = subprocess.check_output([executable, str(path)], text=True).splitlines()
    if len(actual) != len(expected):
        raise ValueError(f"Expected {len(expected)} output rows, received {len(actual)}")
    for i, ((op, value), result) in enumerate(zip(expected, actual)):
        if result != value.hex():
            raise ValueError(f"Mismatch on output row {i + 1} ({op})")
    print(f"Verified {len(expected)} outputs against independent arithmetic and signature calculations.")


if __name__ == "__main__":
    run(sys.argv[1])
