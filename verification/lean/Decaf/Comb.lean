module

public import Mathlib.Tactic.LinearCombination
public import Mathlib.Tactic.Ring
public import Mathlib.Algebra.Module.BigOperators
public import Mathlib.Algebra.BigOperators.Ring.Finset

/-! Connect the column invariant checked by Kani to the 14 × 8 comb. -/
public section
namespace Decaf
open Finset

theorem carries (n : ℕ) (u d c : ℕ → ℤ)
    (column : ∀ i < n, u i + c i = d i + 16 * c (i+1)) :
    (∑ i ∈ range n, (16:ℤ)^i * u i) + c 0 =
      (∑ i ∈ range n, (16:ℤ)^i * d i) + 16^n * c n := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [sum_range_succ, sum_range_succ, pow_succ]
    have prev := ih fun i hi => column i (Nat.lt_succ_of_lt hi)
    linear_combination prev + (16:ℤ)^n * column n (Nat.lt_succ_self _)

theorem comb_columns (n : ℕ) (d : ℕ → ℤ) :
    (∑ r ∈ range 8, (16:ℤ)^r * ∑ w ∈ range n, (2^32:ℤ)^w * d (8*w+r)) =
      ∑ i ∈ range (n*8), (16:ℤ)^i * d i := by
  simp_rw [mul_sum]
  rw [sum_comm]
  induction n with
  | zero => simp
  | succ n ih =>
    rw [sum_range_succ, ih, Nat.succ_mul n 8, sum_range_add]
    congr 1
    apply sum_congr rfl
    intro i _
    rw [Nat.mul_comm n 8, pow_add, pow_mul, show (16:ℤ)^8 = 2^32 by decide]
    ring

variable {V : Type*} [AddCommGroup V]

def horner (a : ℕ → V) : ℕ → V
  | 0 => 0
  | n+1 => a 0 + (16:ℤ) • horner (fun i => a (i+1)) n

theorem horner_sum (a : ℕ → V) (n : ℕ) :
    horner a n = ∑ r ∈ range n, ((16:ℤ)^r) • a r := by
  induction n generalizing a with
  | zero => simp [horner]
  | succ n ih =>
    rw [horner, ih, sum_range_succ', pow_zero, one_smul, add_comm, smul_sum]
    congr 1
    apply sum_congr rfl
    intro i _
    rw [pow_succ', mul_smul]

/-- Each accumulator is a sum of signed multiples of row bases 2^(32w) G.
This assumes correct table selection and group operations. -/
theorem fixed_base (G : V) (u d c : ℕ → ℤ)
    (column : ∀ i < 112, u i + c i = d i + 16 * c (i+1))
    (start : c 0 = 0) (stop : c 112 = 0) :
    horner (fun r => ∑ w ∈ range 14, d (8*w+r) • (((2^32:ℤ)^w) • G)) 8 =
      (∑ i ∈ range 112, (16:ℤ)^i * u i) • G := by
  have hd := carries 112 u d c column
  rw [start, stop, mul_zero, add_zero, add_zero] at hd
  rw [hd, horner_sum, ← show (∑ r ∈ range 8, (16:ℤ)^r *
      ∑ w ∈ range 14, (2^32:ℤ)^w * d (8*w+r)) =
      ∑ i ∈ range 112, (16:ℤ)^i * d i from comb_columns 14 d]
  simp only [sum_smul, mul_smul, smul_sum]
  apply sum_congr rfl
  intro r _
  apply sum_congr rfl
  intro w _
  rw [smul_comm (d _) _ G]

end Decaf
