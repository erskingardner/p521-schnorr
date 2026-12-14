# AGENTS.md

Guide for coding agents working in `p521-schnorr` — a C11 static library implementing Bitcoin-style Schnorr protocols (BIP340-style Schnorr, key tweaking, MuSig2, FROST, and BIP32-style HD derivation) over NIST P-521 (`secp521r1`).

## Repository Layout

- `include/p521_schnorr.h` — Single public C11 header: API declarations, wire sizes, status codes, public structs, version macros (`P521_SCHNORR_VERSION`, `P521_SCHNORR_ABI_VERSION`, `P521_FROST_PROFILE_ID`), and `P521_API(...)` ABI symbol remapping.
- `src/backend.h` — Internal crypto primitive interface. **All protocol modules must depend only on `backend.h` and never touch OpenSSL directly.**
- `src/backend_openssl.c` — OpenSSL `libcrypto` glue (SHAKE256 XOF, CSPRNG, `OPENSSL_cleanse`) plus custom constant-time 9-limb 58-bit field arithmetic ($p = 2^{521} - 1$), Renes–Costello–Batina (RCB) projective point operations, fixed-schedule scalar multiplication, and Pippenger MSM.
- `src/scalar.c` — Constant-time 9-limb scalar arithmetic modulo $n$ (supports a portable 32-bit fallback via `-DP521_FORCE_PORTABLE_SCALAR`).
- `src/hash.c` — Tagged SHAKE256 and 98-byte wide hash-to-scalar reduction.
- `src/schnorr.c` — BIP340-style x-only Schnorr signing, verification, keypairs, and batch verification.
- `src/tweak.c` — Plain, x-only, and keypair tweaking.
- `src/musig2.c` — BIP327-adapted MuSig2 key aggregation, one-shot nonces, partial signing/verification, and aggregation.
- `src/frost.c` — $t$-of-$n$ FROST trusted dealer, 2-round Pedersen DKG, roster/profile checks, one-shot nonces, share signing/verification, and aggregation.
- `src/bip32.c` — BIP32-style HD key derivation.
- `tests/test_all.c` — Main unit, protocol, thread-safety, and fault-injection test suite. Compiled with `P521_INTERNAL_TESTING=1` against separate test object files (`p521_schnorr_test_objs`) so deterministic test hooks never enter `libp521_schnorr.a`.
- `tests/archive_vectors.c` — Links against the production static archive `libp521_schnorr.a`; driven by `verification/check_archive.py`.
- `tests/frost_peer.c` — Clean consumer compiled against an installed header + archive by `verification/check_release.py` to test ABI symbols, pinned struct sizes, and FROST interop with the Python reference.
- `tests/fuzz_verify.c` & `tests/fuzz_corpus/` — Clang libFuzzer target.
- `scripts/ref_p521_schnorr.py` — Independent pure-Python reference implementation and KAT checker.
- `verification/` — Arithmetic, archive, release, and formal checks:
  - `check_field.py` / `check_points.py` — Symbolic checks against `src/backend_openssl.c`.
  - `check_archive.py` — Cross-checks `p521_archive_vectors` against Python.
  - `check_release.py` — Builds/installs a release, verifies ABI symbols, link-failure of legacy names, and C/Python FROST interop.
  - `Scalar.lean` — Lean 4 proof of `scalar_reduce_18` in `src/scalar.c`.
  - `Frost.tla`, `Frost.cfg`, `Mixed.cfg` — TLA+ model of FROST profile agreement.
  - `check_formal.sh` — Runs Lean and TLC checks.
- `SPEC.md` — Authoritative specification of wire formats, domain separation tags, and protocol rules.
- `.github/workflows/ci.yml` — Full CI matrix (GCC/Clang, ASan/UBSan, TSan, portable scalar, libFuzzer, macOS, Python checks, Lean/TLC).

## Build, Test, and Verification

Run commands from the repository root. On macOS with Homebrew OpenSSL, set `OPENSSL_PREFIX="$(brew --prefix openssl@3)"` and pass `PKG_CONFIG_PATH="${OPENSSL_PREFIX}/lib/pkgconfig"` and `-DOPENSSL_ROOT_DIR="${OPENSSL_PREFIX}"` if CMake does not find OpenSSL automatically.

```sh
# Standard build with ASan + UBSan and full CTest (unit tests + Python archive cross-check)
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo -DP521_ENABLE_SANITIZERS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure

# Pure-Python reference KAT check and symbolic field/point checks
python3 scripts/ref_p521_schnorr.py --verify-c-tests
python3 verification/check_field.py
python3 verification/check_points.py

# Installed ABI, symbol hygiene, and C/Python FROST interop check
python3 -B verification/check_release.py
```

Additional targeted checks matching CI:

```sh
# Strict warnings as errors (CI uses -Werror everywhere)
CFLAGS="-Werror" cmake -S . -B build-strict -DCMAKE_BUILD_TYPE=Release && cmake --build build-strict -j

# Portable 32-bit scalar arithmetic path
CFLAGS="-Werror -DP521_FORCE_PORTABLE_SCALAR" cmake -S . -B build-portable -DP521_ENABLE_SANITIZERS=ON
cmake --build build-portable -j && ctest --test-dir build-portable --output-on-failure

# Clang libFuzzer smoke test
CC=clang cmake -S . -B build-fuzz -DP521_BUILD_FUZZERS=ON -DP521_ENABLE_SANITIZERS=ON
cmake --build build-fuzz -j
./build-fuzz/fuzz_p521_verify tests/fuzz_corpus -runs=2500 -max_len=256

# Formal checks (requires Lean 4.36.0 on PATH and TLA2TOOLS_JAR pointing to tla2tools.jar 1.7.4)
./verification/check_formal.sh
```

## Key Conventions & Gotchas

- **Strict C11 & warnings:** Built with `-std=c11` (no GNU extensions) and `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes -Wvla -Wformat=2 -fno-strict-overflow -fstack-protector-strong`. CI compiles with `-Werror`.
- **Backend boundary:** Keep all OpenSSL calls inside `src/backend_openssl.c`. Protocol code in `src/` should only call functions declared in `src/backend.h`.
- **Constant-time & secret hygiene:** Do not introduce secret-dependent branches or memory accesses in scalar/field/signing paths. Zeroize temporary secret buffers (`p521_memzero` / `p521_scalar_clear`). Keep MuSig2 and FROST secret nonces strictly one-shot—consume/zeroize them even on error paths.
- **No test hooks in production:** Deterministic nonce overrides and allocation fault-injection hooks must stay behind `#ifdef P521_INTERNAL_TESTING` so `libp521_schnorr.a` never exports them.
- **Version synchronization:** `CMakeLists.txt` enforces that `project(p521_schnorr VERSION ...)` matches `#define P521_SCHNORR_VERSION` in `include/p521_schnorr.h` at configure time.
- **ABI & protocol versioning:** Public C functions are remapped to `p521_<name>_abi<N>` via `P521_API` in `include/p521_schnorr.h`. Any ABI-breaking layout or signature change requires bumping `P521_SCHNORR_ABI_VERSION` and updating `tests/frost_peer.c` and `verification/check_release.py`. FROST wire/transcript compatibility is versioned independently via `P521_FROST_PROFILE_ID`.
- **Spec & reference parity:** Changes to wire encodings, hash tags, or protocol formulas must stay in sync across `SPEC.md`, `scripts/ref_p521_schnorr.py`, and C test vectors (verified by `--verify-c-tests` and `p521_archive_crosscheck`).
- **Symbolic & formal coupling:** `verification/check_field.py` and `verification/check_points.py` inspect formulas in `src/backend_openssl.c`, and `verification/Scalar.lean` corresponds to `scalar_reduce_18` in `src/scalar.c`. Re-run those checks after touching arithmetic code.
- **Allocation fault-injection tests:** `tests/test_all.c` injects point-allocation failures at specific call counts; reordering `p521_point_new` calls in protocol functions may require updating those test expectations.
