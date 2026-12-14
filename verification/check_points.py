"""Check projective coordinate identities with exact polynomial arithmetic.

The two affine points are (x,y) and (u,v), with common curve constant b.
The independent projective scales are r and s. Monomials are sorted strings,
e.g. "rrx" represents r²x. Coefficients are signed, unbounded integers.
"""
from collections import defaultdict
import re

from check_field import SOURCE, function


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


def evaluate(source, name, first, second=None):
    """Interpret only the straight-line field operations in the two RCB functions."""
    lines = [line.strip() for line in function(source, "pt521_rcb_" + name).splitlines()
             if line.strip()]
    if not re.fullmatch(r"fe521_t [\w, ]+;", lines[0]) or lines[-3:] != [
            f"r->{c} = {c}3;" for c in "XYZ"]:
        raise ValueError(f"Unexpected declarations or outputs in {name}")
    env = {"FE521_B": Polynomial({"b": 1})}
    for key, point in (("p1", first), ("p2", second)):
        if point is not None:
            for c, value in zip("XYZ", point):
                env[key + "->" + c] = value
    ops = {"add": Polynomial.__add__, "sub": Polynomial.__sub__,
           "mul": Polynomial.__mul__, "sqr": Polynomial.__mul__}
    for line in lines[1:-3]:
        call = re.fullmatch(r"fe521_(mul|add|sub|sqr)\(&(\w+), &([\w>-]+)(?:, &([\w>-]+))?\);", line)
        if not call or bool(call[4]) != (call[1] != "sqr"):
            raise ValueError(f"Unexpected field statement {line}")
        op, dst, a, other = call.groups()
        env[dst] = ops[op](env[a], env[other or a])
    return tuple(env[c + "3"] for c in "XYZ")


def check(source):
    x, y, u, v, r, s = (Polynomial({c: 1}) for c in "xyuvrs")
    zero, one, three = Polynomial({}), Polynomial({"": 1}), Polynomial({"": 3})
    p = (r * x, r * y, r)
    q = (s * u, s * v, s)
    infinity = (zero, one, zero)

    def slope(name, output, num, den, x2):
        # Cross-multiply the two affine coordinate formulas, without division.
        X, Y, Z = output
        if not Z or X * den * den != Z * (num * num - (x + x2) * den * den):
            raise ValueError(f"{name} x-coordinate identity failed")
        if Y * den != num * (Z * x - X) - y * Z * den:
            raise ValueError(f"{name} y-coordinate identity failed")

    slope("addition", evaluate(source, "add", p, q), v - y, u - x, u)
    slope("doubling", evaluate(source, "dbl", p), three * x * x - three, y + y, x)
    slope("equal points", evaluate(source, "add", p, (s * x, s * y, s)),
          three * x * x - three, y + y, x)
    for left, right in ((infinity, p), (p, infinity)):
        X, Y, Z = evaluate(source, "add", left, right)
        if not Z or X != Z * x or Y != Z * y:
            raise ValueError("Identity addition failed")
    for X, Y, Z in (evaluate(source, "add", p, (s * x, -(s * y), s)),
                    evaluate(source, "add", infinity, infinity),
                    evaluate(source, "dbl", infinity)):
        if X or Z or not Y:
            raise ValueError("Expected projective infinity coordinates")


if __name__ == "__main__":
    check(SOURCE.read_text())
    print("Verified projective addition and doubling identities over the curve equations.")
