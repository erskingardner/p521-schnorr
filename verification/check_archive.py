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
        length = (0, 1, 32, 64, 66, 98, 143, 144, 145, 192, 255)[i % 11]
        block = hashlib.shake_256(b"archive" + bytes([i])).digest(length + 98)
        reduce_case(block[:length], 1 + int.from_bytes(block[length:], "big") % (ref.N - 1))

    for i, length in enumerate((0, 1, 31, 32, 64, 135, 136, 137, 255)):
        key = (1, 2, ref.N - 1, 2**520, 2**512 - 1, ref.N - 2,
               2**256 + 1, 2**519 - 1, ref.N // 3)[i]
        msg = bytes(range(length))
        inputs.extend(b"S" + bytes([length]) + msg + ref.int_to_bytes66(key))
        expected.append(("compressed key", ref.point_compress(ref.point_mul(key, ref.G))))
        sig = ref.schnorr_sign(key, msg, bytes(64))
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
