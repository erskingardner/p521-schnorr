# Verification scope

Run from the repository root. The C library has no runtime dependency on Python, Lean, or TLC.

## Runtime checks

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DP521_ENABLE_SANITIZERS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
python3 scripts/ref_p521_schnorr.py --verify-c-tests
python3 verification/check_field.py
python3 verification/check_points.py
```

With Python 3.10 or later available at configuration, CTest runs both tests.

- `p521_schnorr_unit` runs the protocol tests with deterministic nonce fixtures and a thread-local point allocation failure hook enabled only in the test objects. It exercises mixed signer modes, failed self-checks, one-shot state, DKG message ordering, and aggregate verification. All group signing attempts use fresh nonce objects. The allocation tests target specific calls and need updating if point allocation order changes.
- `p521_archive_crosscheck` links the production static library. Python verifies the C order, delta, `safegcd`, and SHA-512 constants/precomputed midstates, then generates deterministic synthetic inputs and compares actual C outputs against integer arithmetic, `hashlib.sha512`, and affine curve calculations. It includes the 144-byte reduction boundary, long-input reduction, modular arithmetic, compressed keys, and all four single-party signing calls.
- The Python reference checks the curve equation and computes the generator multiplied by the declared order without first reducing the multiplier. It checks the presence of complete hex fixture values in the C tests. CTest is responsible for exercising the assertions that use them.

## Installed library and profile compatibility

Run `python3 -B verification/check_release.py` on macOS or Linux with Python 3.10+, CMake, a C11 compiler, and `nm` (no external crypto libraries required). The check builds a release without test hooks and installs the public header and archive under a temporary prefix. It checks the exported ABI 3 names, verifies zero OpenSSL/libcrypto symbol references in the archive, requires link failures for legacy unversioned and ABI 2 callers, and compiles [a clean consumer](../tests/frost_peer.c) against only the installed files. The consumer pins the affected structure sizes and protocol constants.

The consumer and a Python peer use the synthetic two-of-two polynomial $f(x)=1+x$. Each generates its own fresh nonce. They exchange framed profile 3 commitments and shares, independently aggregate, and verify identical signature bytes in both C signing modes. Incompatible declarations must stop the C peer before it emits a commitment. This is a local interoperability test. The Python reference is maintained in this repository and the test pipes do not provide a production transport.

For an incompatible C layout or call signature, bump `P521_SCHNORR_ABI_VERSION`, update the package version in CMake and the header, and review the pinned layouts and symbol tests. Version any incompatible FROST wire or transcript change independently. Require new byte vectors, explicit profile agreement and regression tests rejecting old inputs.

## Arithmetic

`check_field.py` expands the sequential-carry multiplication and squaring statements in [the backend](../src/backend.c). It checks the coefficients of each column against convolution in radix 2⁵⁸, using 2⁵²² ≡ 2 modulo the field prime. It bounds every intermediate 128-bit sum, column sum, carry, and final wrap for lazy-reduced operands up to 8× normalized limb bounds (normalized limbs 0 and 2–7 fit in 58 bits, limb 8 fits in 57 bits, and limb 1 is at most 2⁵⁸ + 2048). It also verifies the 519-squaring square-root exponent, the `safegcd` 62-bit/64-bit modulus constants in [safegcd_internal.h](../src/safegcd_internal.h), and that `sg_divsteps_62_ct` runs 62 $\delta=1$ divsteps per batch across 25 fixed batches (strictly exceeding Bernstein–Yang Theorem 11.2's bound for 521-bit moduli). The C helper implementations, limb splitting, and bounds on inputs from the rest of the implementation remain assumptions.

`check_points.py` interprets the C projective (complete RCB add, dbl, and mixed add), Jacobian ($a = -3$ dbl, incomplete/vartime/CT mixed add including exact mask/cmov selection, and general add), extended Jacobian XYZZ (dbl, mixed add, general add including $ZZ^3 = ZZZ^2$, and the `ZZ == 1 && ZZZ == 1` affine predicate), and Co-Z (DBLU and Meloni ZADDU) formulas symbolically. It checks cross-multiplied affine addition, doubling, and rescaling identities with independent scales, reducing polynomial terms by both curve equations, and checks static limb-magnitude upper bounds and subtraction non-negativity across lazy-reduced helpers. For RCB it also checks coordinate identities for equal points, inverses, and infinity. It additionally verifies the unconditional exception-free interval proof for the $33 \cdot 2^{500} G$ comb offset and all 550 precomputed affine points in [p521_tables.h](../src/p521_tables.h) against the Python reference. A nonzero polynomial can vanish at particular points. Completeness, nonvanishing of every output triple, special-case guards, the field helpers, and the Python interpreters remain outside this check.

[Scalar.lean](Scalar.lean) proves that the four mathematical folds in [scalar_reduce_18](../src/scalar.c) and a single conditional subtraction compute the canonical remainder for every integer in [0, 2¹¹⁵²). It bounds all intermediate folds. The archive test checks the C order, delta, and `safegcd` constants against Python and the relevant Lean constants. The proof assumes exact limb splitting and arithmetic. It does not derive the C implementation from the theorem.

## FROST coordination

[Frost.tla](Frost.tla) models a single 2-of-3 attempt, every choice of optional self-checks, and participant scheduling under weak fairness. The coordinator and each selected signer independently announce missing, legacy (profiles 1 and 2), current (profile 3) or unknown profiles. The model assumes honest participants, a common authenticated view of the roster, successful local calculations and communication. The C tests also exercise all 125 combinations of these profile classes.

[Frost.cfg](Frost.cfg) requires profile 3 before commitments. TLC checks at most one attempt per signer, compatibility, no commitments for any incompatible roster, and eventual completion or decline as appropriate. [Mixed.cfg](Mixed.cfg) removes agreement. The runner requires the specific counterexample where local self-checks succeed but different profiles prevent aggregation. Transcript incompatibility is an input assumption. The model omits DKG, retries, crashes, hostile participants and cryptographic primitives.

## Formal replay

Use Lean 4.36.0, Java and the TLA+ 1.7.4 tools jar. [CI](../.github/workflows/ci.yml) pins both tool downloads by SHA-256. No Mathlib checkout is required.

```sh
export TLA2TOOLS_JAR=/absolute/path/to/tla2tools.jar
./verification/check_formal.sh
```

The runner checks the Lean theorem's reported axioms and the exact TLC negative-control result. The checks do not establish C memory safety, compiler-level constant-time behavior, protocol security or production suitability.
