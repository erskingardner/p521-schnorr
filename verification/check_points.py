"""Check projective and Jacobian coordinate identities with exact polynomial arithmetic.

The two affine points are (x,y) and (u,v), with common curve constant b.
The independent projective/Jacobian scales are r and s. Monomials are sorted strings,
e.g. "rrx" represents r²x. Coefficients are signed, unbounded integers.
Also tracks static limb-magnitude upper bounds through lazy-reduced field helpers.
"""
from collections import defaultdict
import re

from check_field import MAX_LAZY_MAG, SOURCE, function


class Polynomial(dict):
    def __init__(self, terms):
        super().__init__((k, v) for k, v in terms.items() if v)

    def __add__(self, other):
        result = defaultdict(int, self)
        for key, coefficient in other.items():
            result[key] += coefficient
        return Polynomial(result)

    def __neg__(self):
        return Polynomial({k: -v for k, v in self.items()})

    def __sub__(self, other):
        return self + (-other)

    @staticmethod
    def reduce_square(terms, x, y):
        # Each factor has y-degree at most one. A product needs one substitution.
        for term, c in terms:
            if term.count(y) < 2:
                yield term, c
            else:
                rest = term.replace(y, "", 2)
                yield rest + x * 3, c
                yield rest + x, -3 * c
                yield rest + "b", c

    def __mul__(self, other):
        result = defaultdict(int)
        for a, ca in self.items():
            for b, cb in other.items():
                terms = self.reduce_square([(a + b, ca * cb)], "x", "y")
                for term, c in self.reduce_square(terms, "u", "v"):
                    result["".join(sorted(term))] += c
        return Polynomial(result)


def strip_vartime_guards(lines, func_name):
    """Strip explicit special-case if (...) { ... return; } guards in variable-time Jacobian ops.

    Validates that every stripped block is an early-return special-case guard
    (infinity/doubling/inverse) so normal-case arithmetic cannot be silently skipped.
    """
    allowed_guard_re = re.compile(
        r"^(?:"
        r"if \(fe521_is_zero_vartime_wr\(&[\w>-]+\)\) \{"
        r"|\} else \{"
        r"|\}"
        r"|return;"
        r"|\*r = \*p[12];"
        r"|r->[XYZ] = (?:p[12]->[XY]|FE521_ONE);"
        r"|fe521_sub2\(&rr, &S2, &(?:p1->Y|S1)\);"
        r"|pt521_jac_dbl\(r, p1\);"
        r"|pt521_jac_set_inf\(r\);"
        r")$"
    )
    out = []
    depth = 0
    in_guard = False
    guard_lines = []
    for line in lines:
        if not in_guard:
            if line.startswith("if (fe521_is_zero_vartime_wr("):
                in_guard = True
                guard_lines = [line]
                depth = line.count("{") - line.count("}")
                if not allowed_guard_re.fullmatch(line):
                    raise ValueError(f"Unexpected guard header in {func_name}: {line}")
                if depth == 0:
                    raise ValueError(f"Single-line guard without return in {func_name}: {line}")
                continue
            out.append(line)
        else:
            if not allowed_guard_re.fullmatch(line):
                raise ValueError(f"Unexpected statement inside guard in {func_name}: {line}")
            guard_lines.append(line)
            depth += line.count("{") - line.count("}")
            if depth <= 0:
                if len(guard_lines) < 3 or guard_lines[-2] != "return;":
                    raise ValueError(f"Guard block in {func_name} does not end with return;")
                in_guard = False
    if in_guard:
        raise ValueError(f"Unterminated guard block in {func_name}")
    return out


def evaluate(source, func_name, first, second=None, allow_guards=False):
    """Interpret straight-line field ops and check static limb-magnitude bounds."""
    lines = [line.strip() for line in function(source, func_name).splitlines()
             if line.strip()]
    if allow_guards:
        lines = strip_vartime_guards(lines, func_name)
    if not re.fullmatch(r"fe521_t [\w, ]+;", lines[0]) or lines[-3:] != [
            f"r->{c} = {c}3;" for c in "XYZ"]:
        raise ValueError(f"Unexpected declarations or outputs in {func_name}")
    env = {"FE521_B": Polynomial({"b": 1})}
    mag = {"FE521_B": 1}
    for key, point in (("p1", first), ("p2", second)):
        if point is not None:
            for c, value in zip("XYZ", point):
                env[key + "->" + c] = value
                mag[key + "->" + c] = 1

    const_scale = {
        "mul2_nr": 2,
        "mul3_nr": 3,
        "mul4_nr": 4,
        "mul8_nr": 8,
    }
    sub_bias = {
        "sub": (4, True),
        "sub2": (2, True),
        "sub4": (4, True),
        "sub8": (8, True),
        "sub16": (16, True),
        "sub_nr2": (2, False),
        "sub_nr4": (4, False),
    }

    for line in lines[1:-3]:
        call = re.fullmatch(
            r"fe521_(\w+)\(&(\w+), &([\w>-]+)(?:, &([\w>-]+))?\);", line)
        if not call:
            raise ValueError(f"Unexpected field statement in {func_name}: {line}")
        op, dst, a, other = call.groups()

        if op == "mul":
            if not other:
                raise ValueError(f"Expected 2 args for mul: {line}")
            if mag[a] > MAX_LAZY_MAG or mag[other] > MAX_LAZY_MAG:
                raise ValueError(f"{func_name}: mul operand exceeds {MAX_LAZY_MAG}x bound: {line}")
            env[dst] = env[a] * env[other]
            mag[dst] = 1
        elif op == "sqr":
            if other:
                raise ValueError(f"Expected 1 arg for sqr: {line}")
            if mag[a] > MAX_LAZY_MAG:
                raise ValueError(f"{func_name}: sqr operand exceeds {MAX_LAZY_MAG}x bound: {line}")
            env[dst] = env[a] * env[a]
            mag[dst] = 1
        elif op in ("add", "add_nr"):
            if not other:
                raise ValueError(f"Expected 2 args for {op}: {line}")
            m = mag[a] + mag[other]
            if m > 32:
                raise ValueError(f"{func_name}: add overflow risk ({m}x): {line}")
            env[dst] = env[a] + env[other]
            mag[dst] = 1 if op == "add" else m
        elif op in sub_bias:
            if not other:
                raise ValueError(f"Expected 2 args for {op}: {line}")
            bias, reduces = sub_bias[op]
            # Strict non-negativity: bias*p - b must stay positive even with limb-1 excess.
            if mag[other] >= bias:
                raise ValueError(f"{func_name}: sub underflow risk ({mag[other]} >= {bias}): {line}")
            m = bias + mag[a]
            if m > 32:
                raise ValueError(f"{func_name}: sub overflow risk ({m}x): {line}")
            env[dst] = env[a] - env[other]
            mag[dst] = 1 if reduces else m
        elif op in const_scale:
            if other:
                raise ValueError(f"Expected 1 arg for {op}: {line}")
            k = const_scale[op]
            m = mag[a] * k
            if m > 32:
                raise ValueError(f"{func_name}: scale overflow risk ({m}x): {line}")
            env[dst] = env[a] * Polynomial({"": k})
            mag[dst] = m
        else:
            raise ValueError(f"Unexpected op {op} in {func_name}: {line}")

    for c in "XYZ":
        if mag[c + "3"] != 1:
            raise ValueError(f"{func_name}: output {c}3 is not weakly reduced (mag={mag[c + '3']})")
    return tuple(env[c + "3"] for c in "XYZ")


def check(source):
    x, y, u, v, r, s = (Polynomial({c: 1}) for c in "xyuvrs")
    zero, one, three = Polynomial({}), Polynomial({"": 1}), Polynomial({"": 3})
    p_proj = (r * x, r * y, r)
    q_proj = (s * u, s * v, s)
    q_aff = (u, v)
    p_aff = (x, y)
    inf_proj = (zero, one, zero)

    def check_proj_slope(name, output, num, den, x2):
        # Homogeneous projective (X/Z, Y/Z)
        X, Y, Z = output
        if not Z or X * den * den != Z * (num * num - (x + x2) * den * den):
            raise ValueError(f"{name} x-coordinate identity failed")
        if Y * den != num * (Z * x - X) - y * Z * den:
            raise ValueError(f"{name} y-coordinate identity failed")

    def check_jac_slope(name, output, num, den, x2):
        # Jacobian (X/Z^2, Y/Z^3)
        X, Y, Z = output
        Z2 = Z * Z
        Z3 = Z2 * Z
        if not Z or X * den * den != Z2 * (num * num - (x + x2) * den * den):
            raise ValueError(f"{name} Jacobian x-coordinate identity failed")
        if Y * den != num * (Z2 * x - X) * Z - y * Z3 * den:
            raise ValueError(f"{name} Jacobian y-coordinate identity failed")

    # 1. Complete RCB homogeneous addition & doubling
    check_proj_slope("rcb addition", evaluate(source, "pt521_rcb_add", p_proj, q_proj),
                     v - y, u - x, u)
    check_proj_slope("rcb doubling", evaluate(source, "pt521_rcb_dbl", p_proj),
                     three * x * x - three, y + y, x)
    check_proj_slope("rcb equal points", evaluate(source, "pt521_rcb_add", p_proj, (s * x, s * y, s)),
                     three * x * x - three, y + y, x)
    for left, right in ((inf_proj, p_proj), (p_proj, inf_proj)):
        X, Y, Z = evaluate(source, "pt521_rcb_add", left, right)
        if not Z or X != Z * x or Y != Z * y:
            raise ValueError("RCB identity addition failed")
    for X, Y, Z in (evaluate(source, "pt521_rcb_add", p_proj, (s * x, -(s * y), s)),
                    evaluate(source, "pt521_rcb_add", inf_proj, inf_proj),
                    evaluate(source, "pt521_rcb_dbl", inf_proj)):
        if X or Z or not Y:
            raise ValueError("Expected projective infinity coordinates")

    # 2. Complete RCB mixed addition (Algorithm 5, Z2 = 1)
    check_proj_slope("rcb mixed addition", evaluate(source, "pt521_rcb_madd", p_proj, q_aff),
                     v - y, u - x, u)
    check_proj_slope("rcb mixed equal points", evaluate(source, "pt521_rcb_madd", p_proj, p_aff),
                     three * x * x - three, y + y, x)
    X, Y, Z = evaluate(source, "pt521_rcb_madd", inf_proj, p_aff)
    if not Z or X != Z * x or Y != Z * y:
        raise ValueError("RCB mixed identity addition failed")
    X, Y, Z = evaluate(source, "pt521_rcb_madd", p_proj, (x, -y))
    if X or Z or not Y:
        raise ValueError("RCB mixed inverse addition failed")

    # 3. Jacobian (a = -3) doubling, mixed addition, and general addition
    p_jac = (r * r * x, r * r * r * y, r)
    q_jac = (s * s * u, s * s * s * v, s)
    check_jac_slope("jacobian doubling", evaluate(source, "pt521_jac_dbl", p_jac),
                    three * x * x - three, y + y, x)
    check_jac_slope("jacobian mixed addition",
                    evaluate(source, "pt521_jac_madd", p_jac, q_aff, allow_guards=True),
                    v - y, u - x, u)
    check_jac_slope("jacobian general addition",
                    evaluate(source, "pt521_jac_add", p_jac, q_jac, allow_guards=True),
                    v - y, u - x, u)


if __name__ == "__main__":
    check(SOURCE.read_text())
    print("Verified RCB (add/dbl/madd), Jacobian (dbl/madd/add), and lazy limb bounds.")
