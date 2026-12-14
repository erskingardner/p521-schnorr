"""Install a tests-off build, exercise its C ABI and sign with a Python peer."""
from pathlib import Path
import os
import re
import shlex
import struct
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ref_p521_schnorr as ref


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def check_install(work):
    build, prefix = work / "build", work / "install"
    sp.run(["cmake", "-S", ROOT, "-B", build, "-DCMAKE_BUILD_TYPE=Release",
            "-DP521_BUILD_TESTS=OFF", "-DCMAKE_INSTALL_LIBDIR=lib"], check=True)
    sp.run(["cmake", "--build", build, "--parallel", "4"], check=True)
    sp.run(["cmake", "--install", build, "--prefix", prefix], check=True)

    include = prefix / "include"
    header = (include / "p521_schnorr.h").read_text()
    archive = prefix / "lib/libp521_schnorr.a"
    listing = sp.check_output(["nm", "-g", archive], text=True)
    symbols = set(re.findall(r"\bT _?(p521_\w+)$", listing, re.M))
    api = set(re.findall(r"^(?:p521_status_t |p521_ctx_t \*|void )(p521_\w+)\(", header, re.M))
    expected = {name + "_abi3" for name in api}
    require(api and expected <= symbols, f"Missing ABI 3 symbols: {expected - symbols}")
    require(not api.intersection(symbols), "Unversioned public symbols in archive")
    require(not any(s.endswith("_abi2") for s in symbols), "Stale ABI 2 symbols in archive")
    require(not any("_test_" in s or "_internal_det" in s for s in symbols), "Test hooks in archive")

    # Verify zero OpenSSL / libcrypto symbol references in the shipped static archive.
    undef = sp.check_output(["nm", "-u", archive], text=True)
    openssl_refs = re.findall(r"\b_?(?:RAND_|EVP_|OPENSSL_|CRYPTO_|ERR_set_mark)\w*", undef)
    require(not openssl_refs, f"Unexpected OpenSSL symbols in zero-dependency archive: {openssl_refs}")

    cc = shlex.split(os.environ.get("CC", "cc")) + ["-std=c11", "-Wall", "-Wextra", "-Werror"]
    libs = [archive]
    peer = work / "peer"
    sp.run([*cc, "-I", include, ROOT / "tests/frost_peer.c", *libs, "-o", peer], check=True)

    # Compile callers with both unversioned and ABI 2 declarations. Fail only
    # for the missing symbol, never treat a compiler or dependency error as success.
    for old_sym in ("p521_ctx_create", "p521_ctx_create_abi2"):
        old = work / f"{old_sym}.c"
        old.write_text(f"struct p521_ctx;\nstruct p521_ctx *{old_sym}(void);\n"
                       f"int main(void) {{ return !{old_sym}(); }}\n")
        obj = work / f"{old_sym}.o"
        sp.run([*cc, "-c", old, "-o", obj], check=True)
        link = sp.run([*cc, obj, *libs, "-o", work / old_sym], capture_output=True, text=True)
        require(link.returncode != 0 and old_sym in link.stderr, f"Expected link failure for {old_sym}")
    print(f"Checked {len(api)} installed ABI 3 functions (zero external deps) and rejected legacy callers.")
    return peer


def exchange(peer, mode):
    # Synthetic f(x) = 1 + x. Exchange public data only.
    group = ref.point_compress(ref.G)
    msg = b"FROST interoperability"
    with sp.Popen([peer, mode], stdin=sp.PIPE, stdout=sp.PIPE) as proc:
        try:
            require(proc.stdout.read(4) == struct.pack(">I", 3), "Missing profile 3 announcement")
            proc.stdin.write(struct.pack(">II", 3, 3))  # Coordinator and signer 2 both announce profile 3
            proc.stdin.flush()
            cm = proc.stdout.read(142)
            require(len(cm) == 142 and cm[:8] == struct.pack(">II", 3, 1), "Bad commitment header")
            d, e, D, E = ref.frost_nonce_gen_det(os.urandom(32), 3)
            rhos, odd, rx, challenge = ref.frost_session(group, {1: (cm[8:75], cm[75:]), 2: (D, E)}, msg)
            nonce = d + rhos[2] * e
            # Participant 2 has Lagrange coefficient -1 and secret share 3.
            key = -3 if group[0] == 3 else 3
            z2 = ((-nonce if odd else nonce) - challenge * key) % ref.N
            metadata = struct.pack(">II", 3, 2)
            result, _ = proc.communicate(metadata + D + E + metadata + ref.int_to_bytes66(z2), timeout=15)
            require(proc.returncode == 0 and len(result) == 74 + 132, "C aggregation failed")
            require(result[:8] == struct.pack(">II", 3, 1), "Bad share header")
            z1 = int.from_bytes(result[8:74], "big")
            sig = rx + ref.int_to_bytes66((z1 + z2) % ref.N)
            require(z1 < ref.N and result[74:] == sig and ref.schnorr_verify(sig, msg, group[1:]),
                    "Python and C disagree on the aggregate")
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        consumer = check_install(Path(tmp))
        for coordinator, signer in ((3, 0), (1, 3), (2, 3), (3, 2), (3, 4)):
            attempt = sp.run([consumer, "default"], input=struct.pack(">II", coordinator, signer),
                             stdout=sp.PIPE, timeout=15)
            require(attempt.returncode == 12 and attempt.stdout == struct.pack(">I", 3),
                    "Expected profile mismatch before any commitment")
        for mode in ("default", "checked"):
            exchange(consumer, mode)
        print("Rejected incompatible profiles before commitments. Both C signer modes agreed with Python.")
