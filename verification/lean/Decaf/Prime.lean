module

public import Decaf.RoundTrip
public import Mathlib.FieldTheory.Finite.Basic

/-! Discharge the round-trip obligations for p = 3 mod 4. -/
public section
namespace Decaf
variable {p m : ℕ} [Fact p.Prime]

def evenRoot (x : ZMod p) := if x.val % 2 = 0 then x else -x

theorem evenRoot_sq (x : ZMod p) : (evenRoot x)^2 = x^2 := by
  unfold evenRoot
  split <;> simp

theorem evenRoot_unique (hp : p = 4*m + 3) (x y : ZMod p) (h : x^2 = y^2) :
    evenRoot x = evenRoot y := by
  rcases sq_eq_sq_iff_eq_or_eq_neg.mp h with rfl | rfl
  · rfl
  by_cases zero : y = 0
  · simp [zero]
  have lt := y.val_lt
  unfold evenRoot
  rw [ZMod.neg_val, ite_eq_right zero, neg_neg]
  split <;> split <;> first | rfl | omega

/-- Fermat applied to a witness for an inverse square. This is the exponent
computed by Fe::pow_p_minus_3_div_4 with u = 1. -/
theorem inverse_sqrt (hp : p = 4*m + 3) (z w : ZMod p) (witness : z*w^2 = 1) :
    z * (evenRoot (z^m))^2 = 1 := by
  have wn : w ≠ 0 := by
    intro hz
    simp [hz] at witness
  have hz : z = (w⁻¹)^2 := by
    rw [inv_pow]
    exact eq_inv_of_mul_eq_one_left witness
  rw [evenRoot_sq, hz, ← pow_mul, ← pow_mul, ← pow_add]
  have he : 2 + 2*(m*2) = p - 1 := by omega
  rw [he]
  exact ZMod.pow_card_sub_one_eq_one (inv_ne_zero wn)

/-- A 112-byte input split in little-endian order at byte 56. This specifies
the modular arithmetic, independent of the Montgomery implementation. -/
theorem wide (lo hi : ℕ) :
    ((lo : ZMod p) + (hi : ZMod p) * ((2^448 % p : ℕ) : ZMod p)) =
      ((lo + hi * 2^448 : ℕ) : ZMod p) := by
  rw [ZMod.natCast_mod, Nat.cast_add, Nat.cast_mul]

/-- Combine the parity convention, exponent and both formulas. The decoder
checks the inverse-square witness before accepting an even input. -/
theorem prime_round_trip (hp : p = 4*m + 3) (s d q a inv : ZMod p)
    (two : (2 : ZMod p) ≠ 0) (different : 1 - d ≠ 0) (roots : a * inv = 1)
    (square : ((1+s^2)^2 - 4*d*s^2) * (1+s^2)^2 * q^2 = 1)
    (accepted : s.val % 2 = 0) :
    let v := 1+s^2
    let B := v^2 - 4*d*s^2
    let u := evenRoot (2*s*q*v*a)
    let x := u*q*B*inv
    let y := (1-s^2)*q*v
    let t := x*y
    let l := (x+t)*(x-t)
    let r := evenRoot ((l*(1-d)*x^2)^m)
    let ratio := evenRoot (r*l*a)
    evenRoot ((1-d)*r*x*(inv*ratio-t)) = s :=
  round_trip s d q a inv evenRoot (fun z => evenRoot (z^m)) two different roots square
    evenRoot_sq (evenRoot_unique hp) (by simp [evenRoot, accepted]) (inverse_sqrt hp)

end Decaf
