import Std

set_option exponentiation.threshold 1200

/- Mathematical model of scalar_reduce_18 in src/scalar.c.
   The input is an arbitrary unsigned 18-word integer, including values
   larger than products of canonical scalars. The model assumes exact
   splitting, multiplication and carry propagation in the C implementation. -/
namespace P521

def radix : Nat := 2^521
def order : Nat := 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409
def delta : Nat := 0x05AE79787C40D069948033FEB708F65A2FC44A36477663B851449048E16EC79BF7

def fold (x : Nat) : Nat := x % radix + delta * (x / radix)
def finish (x : Nat) : Nat := if x < order then x else x - order

theorem fold_mod (x : Nat) : fold x % order = x % order := by
  have split : fold x + order * (x / radix) = x := by
    unfold fold
    rw [Nat.add_assoc, ← Nat.add_mul, show delta + order = radix by decide]
    exact Nat.mod_add_div x radix
  exact (Nat.add_mul_mod_self_left (fold x) order (x / radix)).symm.trans
    (congrArg (· % order) split)

theorem fold_bound {x upper high bound : Nat} (hx : x < upper)
    (hdiv : upper ≤ high * radix) (hsize : radix + delta * (high - 1) ≤ bound) :
    fold x < bound := by
  have hh : x / radix < high :=
    (Nat.div_lt_iff_lt_mul (by decide : 0 < radix)).mpr (Nat.lt_of_lt_of_le hx hdiv)
  exact Nat.lt_of_lt_of_le
    (Nat.add_lt_add_of_lt_of_le (Nat.mod_lt x (by decide : 0 < radix))
      (Nat.mul_le_mul_left delta (show x / radix ≤ high - 1 by omega))) hsize

theorem bounds {x : Nat} (hx : x < 2^1152) :
    fold x < 2^891 ∧ fold (fold x) < 2^630 ∧
    fold (fold (fold x)) < 2^522 ∧ fold (fold (fold (fold x))) < 2 * order := by
  have a : fold x < 2^891 := fold_bound (high := 2^631) hx (by decide) (by decide)
  have b : fold (fold x) < 2^630 := fold_bound (high := 2^370) a (by decide) (by decide)
  have c : fold (fold (fold x)) < 2^522 := fold_bound (high := 2^109) b (by decide) (by decide)
  exact ⟨a, b, c, fold_bound (high := 2) c (by decide) (by decide)⟩

theorem finish_mod {x : Nat} (hx : x < 2 * order) : finish x = x % order := by
  unfold finish
  split
  · exact (Nat.mod_eq_of_lt (by assumption)).symm
  · rw [Nat.mod_eq_sub_mod (show x ≥ order by omega), Nat.mod_eq_of_lt (by omega)]

theorem reduction {x : Nat} (hx : x < 2^1152) :
    finish (fold (fold (fold (fold x)))) = x % order := by
  rw [finish_mod (bounds hx).2.2.2, fold_mod, fold_mod, fold_mod, fold_mod]

#print axioms reduction
end P521
