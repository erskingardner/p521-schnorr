"""Check projective, Jacobian, XYZZ, Co-Z coordinate identities and static .rodata tables.

The two affine points are (x,y) and (u,v), with common curve constant b.
The independent projective/Jacobian scales are r and s. Monomials are sorted strings,
e.g. "rrx" represents r²x. Coefficients are signed, unbounded integers.
Also tracks static limb-magnitude upper bounds through lazy-reduced field helpers,
and verifies every precomputed affine point in src/p521_tables.h against ref_p521_schnorr.
"""
from collections import defaultdict
from pathlib import Path
import re
import sys

from check_field import MAX_LAZY_MAG, ROOT, SOURCE, function

sys.path.insert(0, str(ROOT / "scripts"))
import ref_p521_schnorr as ref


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
    """Strip explicit special-case if (...) { ... return ...; } guards in variable-time ops.

    Validates that every stripped block is an early-return special-case guard
    (infinity/doubling/inverse/H==0) so normal-case arithmetic cannot be silently skipped.
    """
    allowed_guard_re = re.compile(
        r"^(?:"
        r"if \(fe521_is_zero_vartime_wr\(&[\w>-]+\)\) \{"
        r"|\} else \{"
        r"|\}"
        r"|return(?: 0)?;"
        r"|\*r = \*p[12];"
        r"|r->(?:X|Y|Z|ZZ|ZZZ) = (?:p[12]->[XY]|FE521_ONE);"
        r"|fe521_sub2\(&rr, &S2, &(?:p1->Y|S1)\);"
        r"|pt521_(?:jac|xyzz)_dbl\(r, p1\);"
        r"|pt521_(?:jac|xyzz)_set_inf\(r\);"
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
                if len(guard_lines) < 3 or not re.fullmatch(r"return(?: 0)?;", guard_lines[-2]):
                    raise ValueError(f"Guard block in {func_name} does not end with return;")
                in_guard = False
    if in_guard:
        raise ValueError(f"Unterminated guard block in {func_name}")
    return out


def _step_field_lines(lines, func_name, env, mag):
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

    for line in lines:
        copy = re.fullmatch(r"(\w+) = (\w+);", line)
        if copy:
            dst, src = copy.groups()
            env[dst] = env[src]
            mag[dst] = mag[src]
            continue

        call = re.fullmatch(
            r"fe521_(\w+)\(&([\w.>-]+)(?:, &([\w.>-]+))?(?:, &([\w.>-]+))?\);", line)
        if not call:
            raise ValueError(f"Unexpected field statement in {func_name}: {line}")
        op, dst, a, other = call.groups()

        if op == "weak_reduce":
            if a is not None or other is not None:
                raise ValueError(f"Expected 1 arg for weak_reduce: {line}")
            if mag[dst] > 32:
                raise ValueError(f"{func_name}: weak_reduce input too large ({mag[dst]}x): {line}")
            mag[dst] = 1
        elif op == "mul":
            if not a or not other:
                raise ValueError(f"Expected 2 args for mul: {line}")
            if mag[a] > MAX_LAZY_MAG or mag[other] > MAX_LAZY_MAG:
                raise ValueError(f"{func_name}: mul operand exceeds {MAX_LAZY_MAG}x bound: {line}")
            env[dst] = env[a] * env[other]
            mag[dst] = 1
        elif op == "sqr":
            if not a or other:
                raise ValueError(f"Expected 1 arg for sqr: {line}")
            if mag[a] > MAX_LAZY_MAG:
                raise ValueError(f"{func_name}: sqr operand exceeds {MAX_LAZY_MAG}x bound: {line}")
            env[dst] = env[a] * env[a]
            mag[dst] = 1
        elif op in ("add", "add_nr"):
            if not a or not other:
                raise ValueError(f"Expected 2 args for {op}: {line}")
            m = mag[a] + mag[other]
            if m > 32:
                raise ValueError(f"{func_name}: add overflow risk ({m}x): {line}")
            env[dst] = env[a] + env[other]
            mag[dst] = 1 if op == "add" else m
        elif op in sub_bias:
            if not a or not other:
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
            if not a or other:
                raise ValueError(f"Expected 1 arg for {op}: {line}")
            k = const_scale[op]
            m = mag[a] * k
            if m > 32:
                raise ValueError(f"{func_name}: scale overflow risk ({m}x): {line}")
            env[dst] = env[a] * Polynomial({"": k})
            mag[dst] = m
        else:
            raise ValueError(f"Unexpected op {op} in {func_name}: {line}")


def _init_env(bindings):
    env = {"FE521_B": Polynomial({"b": 1})}
    mag = {"FE521_B": 1}
    for name, value in bindings.items():
        env[name] = value
        mag[name] = 1
    return env, mag


def evaluate(source, func_name, first, second=None, allow_guards=False,
             coords=("X", "Y", "Z")):
    """Interpret straight-line field ops and check static limb-magnitude bounds."""
    lines = [line.strip() for line in function(source, func_name).splitlines()
             if line.strip()]
    if allow_guards:
        lines = strip_vartime_guards(lines, func_name)
    n_out = len(coords)
    if not re.fullmatch(r"fe521_t [\w, ]+;", lines[0]) or lines[-n_out:] != [
            f"r->{c} = {c}3;" for c in coords]:
        raise ValueError(f"Unexpected declarations or outputs in {func_name}")
    bindings = {}
    for key, point in (("p1", first), ("p2", second)):
        if point is not None:
            for c, value in zip(coords, point):
                bindings[key + "->" + c] = value
    env, mag = _init_env(bindings)
    _step_field_lines(lines[1:-n_out], func_name, env, mag)

    for c in coords:
        if mag[c + "3"] != 1:
            raise ValueError(f"{func_name}: output {c}3 is not weakly reduced (mag={mag[c + '3']})")
    return tuple(env[c + "3"] for c in coords)


def evaluate_jac_madd_ct(source, p_jac, q_aff):
    """Verify the mixed-add path, lazy bounds, and exact mask/cmov selection in pt521_jac_madd_ct."""
    lines = [line.strip() for line in function(source, "pt521_jac_madd_ct").splitlines()
             if line.strip()]
    if not re.fullmatch(r"fe521_t [\w, ]+;", lines[0]):
        raise ValueError("Unexpected declarations in pt521_jac_madd_ct")
    expected_masks = [
        "uint64_t z1_zero = fe521_is_zero_mask(&p1->Z);",
        "uint64_t h_zero  = fe521_is_zero_mask(&H);",
        "uint64_t r_zero  = fe521_is_zero_mask(&r_raw);",
    ]
    seen_masks = []
    field_lines = []
    dbl_idx = None
    for idx in range(2, len(lines)):
        line = lines[idx]
        if line == "pt521_jac_dbl(&dbl_res, p1);":
            dbl_idx = idx
            break
        if line.startswith("uint64_t "):
            seen_masks.append(line)
            continue
        field_lines.append(line)
    if dbl_idx is None:
        raise ValueError("Missing pt521_jac_dbl in pt521_jac_madd_ct")
    if seen_masks != expected_masks:
        raise ValueError(f"Unexpected mask computations in pt521_jac_madd_ct: {seen_masks}")

    expected_select = [
        "pt521_jac_dbl(&dbl_res, p1);",
        "pt521_jac_set_inf(&inf_jac);",
        "p2_jac.X = p2->X;",
        "p2_jac.Y = p2->Y;",
        "p2_jac.Z = FE521_ONE;",
        "uint64_t is_dbl = ~z1_zero & h_zero & r_zero;",
        "uint64_t is_inf = ~z1_zero & h_zero & ~r_zero;",
        "pt521_cmov_jac_ct(&add_res, &dbl_res, is_dbl);",
        "pt521_cmov_jac_ct(&add_res, &inf_jac, is_inf);",
        "pt521_cmov_jac_ct(&add_res, &p2_jac, z1_zero);",
        "*r = add_res;",
    ]
    tail_non_memzero = [
        line for line in lines[dbl_idx:] if not line.startswith("p521_backend_memzero(")
    ]
    if tail_non_memzero != expected_select:
        raise ValueError(f"Unexpected special-case selection in pt521_jac_madd_ct: {tail_non_memzero}")

    env, mag = _init_env({
        "p1->X": p_jac[0], "p1->Y": p_jac[1], "p1->Z": p_jac[2],
        "p2->X": q_aff[0], "p2->Y": q_aff[1],
    })
    _step_field_lines(field_lines, "pt521_jac_madd_ct", env, mag)
    for c in "XYZ":
        key = f"add_res.{c}"
        if mag[key] != 1:
            raise ValueError(f"pt521_jac_madd_ct: {key} not weakly reduced (mag={mag[key]})")
    return env["add_res.X"], env["add_res.Y"], env["add_res.Z"]


def evaluate_coz_dblu(source, p_jac):
    lines = [line.strip() for line in function(source, "pt521_coz_dblu").splitlines()
             if line.strip()]
    expected_tail = [
        "dbl_xy->X = X3;",
        "dbl_xy->Y = Y3;",
        "p1_xy->X = X1p;",
        "p1_xy->Y = Y1p;",
        "*z2_out = Z3;",
    ]
    if not re.fullmatch(r"fe521_t [\w, ]+;", lines[0]) or lines[-5:] != expected_tail:
        raise ValueError("Unexpected declarations or outputs in pt521_coz_dblu")
    env, mag = _init_env({"p1->X": p_jac[0], "p1->Y": p_jac[1], "p1->Z": p_jac[2]})
    _step_field_lines(lines[1:-5], "pt521_coz_dblu", env, mag)
    for key in ("X3", "Y3", "X1p", "Y1p", "Z3"):
        if mag[key] != 1:
            raise ValueError(f"pt521_coz_dblu: {key} not weakly reduced (mag={mag[key]})")
    return (env["X3"], env["Y3"], env["Z3"]), (env["X1p"], env["Y1p"], env["Z3"])


def evaluate_coz_zaddu(source, p1_xy, p2_xy):
    lines = [line.strip() for line in function(source, "pt521_coz_zaddu").splitlines()
             if line.strip()]
    lines = strip_vartime_guards(lines, "pt521_coz_zaddu")
    expected_tail = [
        "sum_xy->X = X3;",
        "sum_xy->Y = Y3;",
        "p1_upd->X = B;",
        "p1_upd->Y = Y1p;",
        "*h_out = H;",
        "return 1;",
    ]
    if not re.fullmatch(r"fe521_t [\w, ]+;", lines[0]) or lines[-6:] != expected_tail:
        raise ValueError("Unexpected declarations or outputs in pt521_coz_zaddu")
    env, mag = _init_env({
        "p1->X": p1_xy[0], "p1->Y": p1_xy[1],
        "p2->X": p2_xy[0], "p2->Y": p2_xy[1],
    })
    _step_field_lines(lines[1:-6], "pt521_coz_zaddu", env, mag)
    for key in ("X3", "Y3", "B", "Y1p", "H"):
        if mag[key] != 1:
            raise ValueError(f"pt521_coz_zaddu: {key} not weakly reduced (mag={mag[key]})")
    return (env["X3"], env["Y3"]), (env["B"], env["Y1p"]), env["H"]


def _parse_table_points(text, name):
    m = re.search(rf"\b{name}\b[^=]*=\s*\{{([^;]+)\}};", text, re.S)
    if not m:
        raise ValueError(f"Cannot find {name} in src/p521_tables.h")
    fe_blocks = re.findall(r"\{\{\s*([^}]+?)\s*\}\}", m[1])
    if len(fe_blocks) % 2 != 0:
        raise ValueError(f"Odd number of field elements in {name}")
    pts = []
    for i in range(0, len(fe_blocks), 2):
        coords = []
        for blk in (fe_blocks[i], fe_blocks[i + 1]):
            limbs = [int(x.strip().removesuffix("ULL"), 16) for x in blk.split(",")]
            if len(limbs) != 9:
                raise ValueError(f"Expected 9 limbs in {name}")
            for k in range(8):
                if not (0 <= limbs[k] < (1 << 58)):
                    raise ValueError(f"Non-canonical limb {k} in {name}")
            if not (0 <= limbs[8] < (1 << 57)):
                raise ValueError(f"Non-canonical top limb in {name}")
            val = sum(limbs[k] << (58 * k) for k in range(9))
            if val >= ref.P:
                raise ValueError(f"Coordinate >= p in {name}")
            coords.append(val)
        pts.append((coords[0], coords[1]))
    return pts


def check_tables():
    """Verify every precomputed affine point in src/p521_tables.h against ref_p521_schnorr."""
    text = (ROOT / "src/p521_tables.h").read_text()

    comb = _parse_table_points(text, "P521_G_COMB")
    if len(comb) != 26 * 16:
        raise ValueError(f"Expected 416 comb points, found {len(comb)}")
    base = ref.G
    for j in range(26):
        cur = base
        for d in range(16):
            if comb[j * 16 + d] != cur:
                raise ValueError(f"P521_G_COMB[{j}][{d}] mismatch")
            cur = ref.point_add(cur, base)
        for _ in range(20):
            base = ref.point_add(base, base)

    top = _parse_table_points(text, "P521_G_COMB_TOP")
    if len(top) != 2 or top[0] != base or top[1] != ref.point_add(base, base):
        raise ValueError("P521_G_COMB_TOP mismatch")

    offset = _parse_table_points(text, "P521_COMB_OFFSET")
    comb_final = _parse_table_points(text, "P521_COMB_FINAL")
    if len(offset) != 1 or len(comb_final) != 3:
        raise ValueError("Expected single P521_COMB_OFFSET and 3-entry P521_COMB_FINAL")
    # Unconditional exception-free comb offset C = 33 * 2^500:
    # Prove that across all 4 passes x 26 teeth (d in [-15, 16]), every accumulator
    # scalar A satisfies 0 < A - |T| <= A + |T| < n (even for dummy d == 0 adds).
    comb_offset_scalar = 33 * (1 << 500)
    min_s, max_s = comb_offset_scalar, comb_offset_scalar
    for s_pass in (3, 2, 1, 0):
        if s_pass < 3:
            min_s *= 32
            max_s *= 32
        for j in range(26):
            tooth_max = 16 * (1 << (20 * j))
            if min_s - tooth_max <= 0 or max_s + tooth_max >= ref.N:
                raise ValueError(f"Comb offset interval proof failed at s={s_pass}, j={j}")
            min_s += -15 * (1 << (20 * j))
            max_s += 16 * (1 << (20 * j))
    if min_s <= 0 or max_s >= ref.N:
        raise ValueError("Final comb accumulator interval does not exclude infinity")

    if offset[0] != ref.point_mul(comb_offset_scalar, ref.G):
        raise ValueError("P521_COMB_OFFSET does not equal (33 * 2^500) * G")
    for top_d in range(3):
        final_scalar = (top_d * (1 << 520) - (comb_offset_scalar << 15)) % ref.N
        if final_scalar == 0 or comb_final[top_d] != ref.point_mul(final_scalar, ref.G):
            raise ValueError(f"P521_COMB_FINAL[{top_d}] mismatch")

    wnaf = _parse_table_points(text, "P521_G_WNAF")
    wnaf_hi = _parse_table_points(text, "P521_G_WNAF_HI")
    if len(wnaf) != 64 or len(wnaf_hi) != 64:
        raise ValueError("Expected 64 entries in P521_G_WNAF and P521_G_WNAF_HI")
    two_g = ref.point_add(ref.G, ref.G)
    cur = ref.G
    for k in range(64):
        if wnaf[k] != cur:
            raise ValueError(f"P521_G_WNAF[{k}] mismatch")
        cur = ref.point_add(cur, two_g)

    g_hi = ref.G
    for _ in range(261):
        g_hi = ref.point_add(g_hi, g_hi)
    two_g_hi = ref.point_add(g_hi, g_hi)
    cur = g_hi
    for k in range(64):
        if wnaf_hi[k] != cur:
            raise ValueError(f"P521_G_WNAF_HI[{k}] mismatch")
        cur = ref.point_add(cur, two_g_hi)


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

    def check_xyzz_slope(name, output, num, den, x2):
        # Extended Jacobian (X/ZZ, Y/ZZZ) with ZZ^3 == ZZZ^2
        X, Y, ZZ, ZZZ = output
        if not ZZ or not ZZZ or ZZ * ZZ * ZZ != ZZZ * ZZZ:
            raise ValueError(f"{name} XYZZ ZZ^3 == ZZZ^2 invariant failed")
        if X * den * den != ZZ * (num * num - (x + x2) * den * den):
            raise ValueError(f"{name} XYZZ x-coordinate identity failed")
        if Y * ZZ * den != num * (ZZ * x - X) * ZZZ - y * ZZ * ZZZ * den:
            raise ValueError(f"{name} XYZZ y-coordinate identity failed")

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

    # 3. Jacobian (a = -3) doubling, mixed addition (incomplete, vartime, CT), and general addition
    p_jac = (r * r * x, r * r * r * y, r)
    q_jac = (s * s * u, s * s * s * v, s)
    check_jac_slope("jacobian doubling", evaluate(source, "pt521_jac_dbl", p_jac),
                    three * x * x - three, y + y, x)
    check_jac_slope("jacobian incomplete mixed addition",
                    evaluate(source, "pt521_jac_madd_incomplete", p_jac, q_aff),
                    v - y, u - x, u)
    check_jac_slope("jacobian mixed addition",
                    evaluate(source, "pt521_jac_madd", p_jac, q_aff, allow_guards=True),
                    v - y, u - x, u)
    check_jac_slope("jacobian CT mixed addition",
                    evaluate_jac_madd_ct(source, p_jac, q_aff),
                    v - y, u - x, u)
    check_jac_slope("jacobian general addition",
                    evaluate(source, "pt521_jac_add", p_jac, q_jac, allow_guards=True),
                    v - y, u - x, u)

    # 4. Extended Jacobian (XYZZ) doubling, mixed addition, general addition, and affine predicate
    xyzz_aff_body = function(source, "pt521_xyzz_is_affine")
    if "return fe521_is_literal_one(&p->ZZ) && fe521_is_literal_one(&p->ZZZ);" not in xyzz_aff_body:
        raise ValueError("pt521_xyzz_is_affine must check both ZZ == 1 and ZZZ == 1")
    p_xyzz = (r * r * x, r * r * r * y, r * r, r * r * r)
    q_xyzz = (s * s * u, s * s * s * v, s * s, s * s * s)
    xyzz_coords = ("X", "Y", "ZZ", "ZZZ")
    check_xyzz_slope("xyzz doubling",
                     evaluate(source, "pt521_xyzz_dbl", p_xyzz, coords=xyzz_coords),
                     three * x * x - three, y + y, x)
    check_xyzz_slope("xyzz mixed addition",
                     evaluate(source, "pt521_xyzz_madd", p_xyzz, q_aff, allow_guards=True, coords=xyzz_coords),
                     v - y, u - x, u)
    check_xyzz_slope("xyzz general addition",
                     evaluate(source, "pt521_xyzz_add", p_xyzz, q_xyzz, allow_guards=True, coords=xyzz_coords),
                     v - y, u - x, u)

    # 5. Co-Z DBLU and Meloni ZADDU
    dbl_jac, p1_rescaled = evaluate_coz_dblu(source, p_jac)
    check_jac_slope("co-Z DBLU doubling", dbl_jac, three * x * x - three, y + y, x)
    X1p, Y1p, Z3 = p1_rescaled
    if X1p != Z3 * Z3 * x or Y1p != Z3 * Z3 * Z3 * y:
        raise ValueError("co-Z DBLU rescaled p1 identity failed")

    # Inputs share common scale r: P1 = (r^2 x, r^3 y), P2 = (r^2 u, r^3 v).
    sum_xy, p1_upd, H = evaluate_coz_zaddu(
        source, (r * r * x, r * r * r * y), (r * r * u, r * r * r * v)
    )
    Z_new = r * H
    check_jac_slope("co-Z ZADDU sum", (sum_xy[0], sum_xy[1], Z_new), v - y, u - x, u)
    if p1_upd[0] != Z_new * Z_new * x or p1_upd[1] != Z_new * Z_new * Z_new * y:
        raise ValueError("co-Z ZADDU rescaled p1 identity failed")


if __name__ == "__main__":
    check(SOURCE.read_text())
    check_tables()
    print("Verified RCB, Jacobian (dbl/madd/madd_incomplete/madd_ct/add), XYZZ (dbl/madd/add/is_affine), Co-Z (DBLU/ZADDU), comb offset invariant, lazy bounds, and all 550 .rodata table points.")
