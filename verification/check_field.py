"""Check the unrolled P-521 column formulas, lazy carry bounds, and safegcd constants.

This interprets a restricted statement grammar over integers. It assumes
the helper operations, limb splitting and the C carry schedule work as named.
"""
import ast
from collections import Counter
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/backend_openssl.c"
SAFEGCD_HEADER = ROOT / "src/safegcd_internal.h"
SCALAR_SOURCE = ROOT / "src/scalar.c"

sys.path.insert(0, str(ROOT / "scripts"))
import ref_p521_schnorr as ref

RADIX = 1 << 58
# Normalized output limbs have limb 1 at most RADIX + 2048; unreduced lazy-add
# inputs into fe521_mul / fe521_sqr may have limb magnitudes up to 8x normalized.
MAX_LAZY_MAG = 8
NORM_LIMITS = [RADIX - 1, RADIX + 2048] + [RADIX - 1] * 6 + [RADIX // 2 - 1]
LAZY_LIMITS = [MAX_LAZY_MAG * lim for lim in NORM_LIMITS]


def function(source, name):
    bodies = re.findall(
        rf"static (?:inline )?(?:void|int|int64_t) {name}\([^)]*\) \{{\n(.*?)\n\}}",
        source,
        re.S,
    )
    if len(bodies) != 1:
        raise ValueError(f"Expected one definition of {name}")
    return bodies[0]


def _product_counter(a_expr, b_expr, factors, square):
    lhs, i, u = factors[ast.unparse(a_expr)]
    rhs, j, v = factors[ast.unparse(b_expr)]
    if (lhs, rhs) != ("a", "a" if square else "b"):
        raise ValueError("Unexpected multiplication operands")
    return Counter({(min(i, j), max(i, j)) if square else (i, j): u * v})


def _eval_u128_expr(expr, env, factors, square):
    """Evaluate a 128-bit accumulator expression into (limb-pair Counter, carry_bound)."""
    if isinstance(expr, ast.Name):
        if expr.id not in env:
            raise ValueError(f"Unbound accumulator {expr.id}")
        return Counter(env[expr.id][0]), env[expr.id][1]
    if not isinstance(expr, ast.Call) or expr.keywords:
        raise ValueError(f"Unexpected expression: {ast.unparse(expr)}")
    op = expr.func.id
    if op == "fe_u128_mul" and len(expr.args) == 2:
        return _product_counter(expr.args[0], expr.args[1], factors, square), 0
    if op == "fe_u128_madd" and len(expr.args) == 3:
        c0, b0 = _eval_u128_expr(expr.args[0], env, factors, square)
        c1 = _product_counter(expr.args[1], expr.args[2], factors, square)
        return c0 + c1, b0
    if op == "fe_u128_add" and len(expr.args) == 2:
        c0, b0 = _eval_u128_expr(expr.args[0], env, factors, square)
        c1, b1 = _eval_u128_expr(expr.args[1], env, factors, square)
        return c0 + c1, b0 + b1
    if op == "fe_u128_shl1" and len(expr.args) == 1:
        c0, b0 = _eval_u128_expr(expr.args[0], env, factors, square)
        return Counter({k: 2 * v for k, v in c0.items()}), 2 * b0
    raise ValueError(f"Unexpected 128-bit operation: {ast.unparse(expr)}")


def _bound_u128(pairs, carry_in):
    return carry_in + sum(c * LAZY_LIMITS[i] * LAZY_LIMITS[j] for (i, j), c in pairs.items())


def check_columns(source, square):
    name = "fe521_sqr" if square else "fe521_mul"
    body = function(source, name)
    stmts = [s.strip() for s in body.split(";") if s.strip()]

    factors = {}
    idx = 0
    # Parse local limb loads and optional constant-shifted limb declarations.
    while idx < len(stmts):
        s = stmts[idx]
        if s.startswith("uint64_t "):
            items = [x.strip() for x in s.removeprefix("uint64_t ").split(",")]
            if items == ["r0", "r1"]:
                idx += 1
                continue
            for item in items:
                m_load = re.fullmatch(r"([ab])([0-8]) = \1->d\[\2\]", item)
                if m_load:
                    arg, limb = m_load.group(1), int(m_load.group(2))
                    label = f"{arg}{limb}"
                    if label in factors or (square and arg != "a"):
                        raise ValueError(f"Invalid limb load {item} in {name}")
                    factors[label] = (arg, limb, 1)
                    continue
                m_shift = re.fullmatch(r"(\w+) = ([ab][0-8]) << ([12])", item)
                if m_shift:
                    label, src, sh = m_shift.group(1), m_shift.group(2), int(m_shift.group(3))
                    arg, limb, mult = factors[src]
                    if label in factors or mult != 1 or (LAZY_LIMITS[limb] << sh) >= 2**64:
                        raise ValueError(f"Invalid scaled limb {item} in {name}")
                    factors[label] = (arg, limb, 1 << sh)
                    continue
                raise ValueError(f"Unexpected declaration {item} in {name}")
            idx += 1
            continue
        if re.fullmatch(r"fe_u128_t (?:t|t, w)", s):
            idx += 1
            continue
        break

    expected = [Counter() for _ in range(9)]
    # RADIX^9 = 2^522 = 2 (mod 2^521 - 1).
    for i in range(9):
        for j in range(9):
            pair = (min(i, j), max(i, j)) if square else (i, j)
            expected[(i + j) % 9][pair] += 2 if i + j >= 9 else 1

    env = {}
    col = 0
    final_carry = None
    while idx < len(stmts) and col < 9:
        s = stmts[idx]
        idx += 1
        m_acc = re.fullmatch(r"([tw]) = (.+)", s)
        if m_acc:
            var, rhs = m_acc.group(1), m_acc.group(2)
            if var == "t" and rhs in ("fe_u128_shr58_u128(t)", "fe_u128_shr57_u128(t)"):
                raise ValueError(f"Unexpected shift before limb extraction in {name} col {col}")
            pairs, carry_in = _eval_u128_expr(ast.parse(rhs, mode="eval").body, env, factors, square)
            if _bound_u128(pairs, carry_in) >= 2**128:
                raise ValueError(f"{name} column {col} intermediate {var} exceeds 128 bits")
            env[var] = (pairs, carry_in)
            continue

        expected_lhs = f"r{col}" if col < 2 else f"r->d[{col}]"
        expected_lo = "fe_u128_lo57(t)" if col == 8 else "fe_u128_lo58(t)"
        if s != f"{expected_lhs} = {expected_lo}":
            raise ValueError(f"{name} column {col}: unexpected statement {s}")
        if idx >= len(stmts):
            raise ValueError(f"{name} column {col}: missing carry shift")
        expected_sh = "t = fe_u128_shr57_u128(t)" if col == 8 else "t = fe_u128_shr58_u128(t)"
        if stmts[idx] != expected_sh:
            raise ValueError(f"{name} column {col}: expected {expected_sh}, got {stmts[idx]}")
        idx += 1

        actual_pairs, carry_in = env["t"]
        if actual_pairs != expected[col]:
            raise ValueError(f"{name} column {col} differs from modular convolution")
        total = _bound_u128(actual_pairs, carry_in)
        if total >= 2**128:
            raise ValueError(f"{name} column {col} exceeds the 128-bit accumulator width")
        carry_out = total >> (57 if col == 8 else 58)
        env["t"] = (Counter(), carry_out)
        if col == 8:
            final_carry = carry_out
        col += 1

    if col != 9 or final_carry is None:
        raise ValueError(f"{name} did not extract all 9 columns")

    expected_tail = [
        "r0 += fe_u128_lo58(t)",
        "r->d[0] = r0 & FE521_MASK58",
        "r->d[1] = r1 + fe_u128_shr58(t) + (r0 >> 58)",
    ]
    if stmts[idx:] != expected_tail:
        raise ValueError(f"{name} unexpected final wrap statements: {stmts[idx:]}")

    # Final wrap splits 128-bit carry into lo58 (added to r0) and shr58 (added to r1).
    # Bound lo58(carry) monotonically by RADIX - 1 (masking an upper bound is non-monotone).
    r0 = (RADIX - 1) + (RADIX - 1)
    r1 = (RADIX - 1) + (final_carry >> 58) + (r0 >> 58)
    if r0 >= 2**64 or (final_carry >> 58) >= 2**64 or r1 > NORM_LIMITS[1]:
        raise ValueError(f"{name} final wrap exceeds normalized limb bounds")


def check_sqrt_and_safegcd(backend_src, sg_src, scalar_src):
    # Verify square-root exponent (p + 1) / 4 = 2^519 via 519 squarings in point decompression.
    if "fe521_sqr_n(&y, &rhs, 519U);" not in backend_src:
        raise ValueError("p521_point_from_compressed does not compute rhs^(2^519)")

    # Verify inversion wrappers dispatch to safegcd.
    if "sg_inv_p_ct(" not in function(backend_src, "fe521_inv_ct"):
        raise ValueError("fe521_inv_ct does not invoke sg_inv_p_ct")
    if "sg_inv_p_var(" not in function(backend_src, "fe521_inv_vartime"):
        raise ValueError("fe521_inv_vartime does not invoke sg_inv_p_var")
    if "sg_inv_n_ct(" not in scalar_src:
        raise ValueError("scalar.c does not invoke sg_inv_n_ct")

    # Verify all safegcd 62-bit and 64-bit modulus constants.
    for name, value, size, shift in (
        ("SG_P62", ref.P, 9, 62),
        ("SG_N62", ref.N, 9, 62),
        ("SG_DELTA62", 2**521 - ref.N, 5, 62),
        ("SG_P64", ref.P, 9, 64),
        ("SG_N64", ref.N, 9, 64),
    ):
        m = re.search(rf"\b{name}\[{size}\] = \{{([^}}]+)\}};", sg_src)
        if not m:
            raise ValueError(f"Cannot find {name} in safegcd_internal.h")
        words = [int(re.sub(r"(?:ULL|LL)$", "", x.strip()), 0) for x in m[1].split(",")]
        if len(words) != size or sum(v << (shift * i) for i, v in enumerate(words)) != value:
            raise ValueError(f"{name} differs from P-521 reference constant")

    n_inv62 = re.search(r"#define\s+SG_N_INV62\s+(0x[0-9A-Fa-f]+)ULL", sg_src)
    if not n_inv62 or (int(n_inv62[1], 16) * ref.N) % (1 << 62) != 1:
        raise ValueError("SG_N_INV62 is not N^(-1) mod 2^62")

    # Verify Bernstein-Yang Theorem 11.2 divstep count & core step structure:
    # For d = 521 bits, required iterations <= floor((49*521 + 57) / 17) = 1505.
    core_body = function(sg_src, "sg_divsteps_62_ct")
    m_core = re.search(r"for \(int \w+ = 0; \w+ < (\d+); \+\+\w+\)", core_body)
    if not m_core:
        raise ValueError("Cannot find step loop in sg_divsteps_62_ct")
    core_steps = int(m_core[1])
    if core_steps != 62:
        raise ValueError(f"sg_divsteps_62_ct runs {core_steps} steps, expected 62")
    if "z = ((z ^ m) - m) - 1ULL;" not in core_body:
        raise ValueError("sg_divsteps_62_ct missing Bernstein-Yang delta=1 zeta update")

    min_divsteps = (49 * 521 + 57) // 17
    for fn in ("sg_inv_p_ct", "sg_inv_n_ct"):
        body = function(sg_src, fn)
        if "int64_t zeta = -1;" not in body:
            raise ValueError(f"{fn} does not initialize zeta = -1 (delta = 1)")
        m = re.search(r"for \(int \w+ = 0; \w+ < (\d+); \+\+\w+\)", body)
        if not m:
            raise ValueError(f"Cannot find fixed batch loop in {fn}")
        if "zeta = sg_divsteps_62_ct(zeta," not in body:
            raise ValueError(f"{fn} does not invoke sg_divsteps_62_ct")
        batches = int(m[1])
        if batches * core_steps <= min_divsteps:
            raise ValueError(
                f"{fn} runs {batches * core_steps} divsteps <= required {min_divsteps}"
            )


if __name__ == "__main__":
    source = SOURCE.read_text()
    check_columns(source, square=False)
    check_columns(source, square=True)
    check_sqrt_and_safegcd(source, SAFEGCD_HEADER.read_text(), SCALAR_SOURCE.read_text())
    print("Verified 18 field columns, 8x lazy carry bounds, sqrt exponent, and safegcd constants/bounds.")
