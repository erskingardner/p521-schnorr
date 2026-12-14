"""Check the unrolled P-521 column formulas and inversion chain in the C source.

This interprets a restricted expression grammar over integers. It assumes
the helper operations, limb splitting and the C carry schedule work as named.
"""
import ast
from collections import Counter
from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parents[1] / "src/backend_openssl.c"
RADIX = 1 << 58
# Normalized output limbs have limb 1 at most RADIX + 2048; unreduced lazy-add
# inputs into fe521_mul / fe521_sqr may have limb magnitudes up to 8x normalized.
MAX_LAZY_MAG = 8
NORM_LIMITS = [RADIX - 1, RADIX + 2048] + [RADIX - 1] * 6 + [RADIX // 2 - 1]
LAZY_LIMITS = [MAX_LAZY_MAG * lim for lim in NORM_LIMITS]


def function(source, name):
    bodies = re.findall(rf"static (?:inline )?void {name}\([^)]*\) \{{\n(.*?)\n\}}", source, re.S)
    if len(bodies) != 1:
        raise ValueError(f"Expected one definition of {name}")
    return bodies[0]


def column(expr, factors, square):
    """Expand a sum of products into a coefficient for each pair of input limbs."""
    if not isinstance(expr, ast.Call) or len(expr.args) != 2 or expr.keywords:
        raise ValueError("Unexpected column expression")
    op = expr.func.id
    a, b = expr.args
    if op == "fe_u128_add":
        return column(a, factors, square) + column(b, factors, square)
    if op != "fe_u128_mul":
        raise ValueError(f"Unexpected operation {op}")
    lhs, i, u = factors[ast.unparse(a)]
    rhs, j, v = factors[ast.unparse(b)]
    if (lhs, rhs) != ("a", "a" if square else "b"):
        raise ValueError("Unexpected multiplication operands")
    return Counter({(min(i, j), max(i, j)) if square else (i, j): u * v})


def check_columns(source, square):
    name = "fe521_sqr" if square else "fe521_mul"
    body = function(source, name)
    declarations, formulas = body.split("fe_u128_t t0 =", 1)
    factors = {}
    for arg in ("a" if square else "ab"):
        declarations = declarations.replace(f"const uint64_t *{arg}d = {arg}->d;", "", 1)
        for i in range(9):
            factors[f"{arg}d[{i}]"] = (arg, i, 1)
    for statement in declarations.strip().split(";"):
        if not statement.strip():
            continue
        for item in statement.strip().removeprefix("uint64_t ").split(","):
            label, arg, index, shift = re.fullmatch(
                r"(\w+) = ([ab])d\[([0-8])\] << ([12])", item.strip()).groups()
            if label in factors or (LAZY_LIMITS[int(index)] << int(shift)) >= 2**64:
                raise ValueError(f"Invalid scaled limb {label}")
            factors[label] = (arg, int(index), 1 << int(shift))

    rows = ("fe_u128_t t0 =" + formulas).split("fe_u128_t c;", 1)[0].strip().split(";")
    if len(rows) != 10 or rows[-1]:
        raise ValueError(f"{name} must have nine columns")
    expected = [Counter() for _ in range(9)]
    # RADIX^9 = 2^522 = 2 (mod 2^521 - 1).
    for i in range(9):
        for j in range(9):
            pair = (min(i, j), max(i, j)) if square else (i, j)
            expected[(i + j) % 9][pair] += 2 if i + j >= 9 else 1

    carry = 0
    for k, row in enumerate(rows[:-1]):
        lhs, rhs = row.strip().split(" = ")
        if lhs != f"fe_u128_t t{k}":
            raise ValueError(f"Unexpected column {lhs}")
        actual = column(ast.parse(rhs, mode="eval").body, factors, square)
        if actual != expected[k]:
            raise ValueError(f"{name} column {k} differs from modular convolution")
        # Products and intermediate sums are nonnegative, so the final sum bounds each.
        total = carry + sum(c * LAZY_LIMITS[i] * LAZY_LIMITS[j] for (i, j), c in actual.items())
        carry = total >> (57 if k == 8 else 58)
        if total >= 2**128:
            raise ValueError(f"{name} column {k} exceeds the 128-bit accumulator width")
    # Final wrap splits 128-bit carry c into lo58 (added to r->d[0]) and shr58 (added to r->d[1]).
    # Bound lo58(c) monotonically by RADIX - 1 (masking carry itself is non-monotone).
    r0 = (RADIX - 1) + (RADIX - 1)
    r1 = (RADIX - 1) + (carry >> 58) + (r0 >> 58)
    if r0 >= 2**64 or (carry >> 58) >= 2**64 or r1 > NORM_LIMITS[1]:
        raise ValueError(f"{name} final wrap exceeds normalized limb bounds")


def check_inverse(source):
    body = function(source, "fe521_inv_ct").split(";", 1)[1]
    exponents = {"z": 1}
    for line in body.strip().splitlines():
        base, count, dst, factor = re.fullmatch(
            r"fe521_sqr_n\(&t, &?(\w+), (\d+)\);\s+fe521_mul\(&?(\w+), &t, &?(\w+)\);",
            line.strip()).groups()
        exponents["t"] = exponents[base] << int(count)
        exponents[dst] = exponents["t"] + exponents[factor]
    if exponents["r"] != 2**521 - 3:
        raise ValueError("Inversion chain does not compute exponent p - 2")


if __name__ == "__main__":
    source = SOURCE.read_text()
    check_columns(source, square=False)
    check_columns(source, square=True)
    check_inverse(source)
    print("Verified 18 field columns, 8x lazy carry bounds and the inversion exponent.")
