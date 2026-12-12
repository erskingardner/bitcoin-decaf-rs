module

public import Mathlib.Tactic.Ring
public import Mathlib.Data.ZMod.Basic
public import Mathlib.Algebra.Order.Ring.Int

/-! A small integer semantics for Fiat's fully parenthesized unsigned arithmetic.
Every operation carries both endpoints. A cast or arithmetic instruction has to
fit the Rust word type before its result can be used. -/
public section
namespace Decaf
set_option exponentiation.threshold 512

@[expose] def P448 : ℕ := 2^448 - 2^224 - 1

theorem field_congruent (a b : ℤ) (h : (P448 : ℤ) ∣ a - b) :
    (a : ZMod P448) = (b : ZMod P448) :=
  ((ZMod.intCast_eq_intCast_iff_dvd_sub b a P448).mpr h).symm

structure Limb (lo hi : ℕ) where
  val : ℤ
  lower : (lo : ℤ) ≤ val
  upper : val ≤ (hi : ℤ)

namespace Limb
variable {l h a b : ℕ}

def lit (k : ℕ) : Limb k k := ⟨k, le_rfl, le_rfl⟩

def fit (max : ℕ) (x : Limb l h) (_ : h ≤ max) : Limb l h := x

def add (x : Limb l h) (y : Limb a b) : Limb (l+a) (h+b) :=
  ⟨x.val + y.val, by have := x.lower; have := y.lower; omega,
    by have := x.upper; have := y.upper; omega⟩

def sub (x : Limb l h) (y : Limb a b) (_ : b ≤ l) : Limb (l-b) (h-a) :=
  ⟨x.val - y.val, by have := x.lower; have := y.upper; omega,
    by have := x.upper; have := y.lower; omega⟩

def mul (x : Limb l h) (y : Limb a b) : Limb (l*a) (h*b) :=
  ⟨x.val * y.val, by
    rw [Nat.cast_mul]
    exact mul_le_mul x.lower y.lower (by omega) (by have := x.lower; omega),
   by
    rw [Nat.cast_mul]
    exact mul_le_mul x.upper y.upper (by have := y.lower; omega) (by omega)⟩

def high (r : ℕ) (x : Limb l h) (hr : 0 < r) : Limb 0 (h/r) :=
  ⟨x.val / r, by
    rw [Nat.cast_zero]
    exact Int.ediv_nonneg (by have := x.lower; omega) (by omega),
   by
    rw [Int.natCast_ediv]
    exact Int.ediv_le_ediv (by omega) x.upper⟩

-- For a low-bit mask modulo r, the polynomial form keeps the quotient shared
-- with the corresponding right shift. The identity holds even on the boundary.
def low (r : ℕ) (x : Limb l h) (hr : 0 < r) : Limb 0 (r-1) :=
  ⟨x.val - r * (x.val / r),
    by rw [← Int.emod_def]; exact_mod_cast Int.emod_nonneg x.val (by omega : (r:ℤ) ≠ 0),
    by rw [← Int.emod_def]; have := Int.emod_lt_of_pos x.val (by omega : 0 < (r:ℤ)); omega⟩

end Limb

theorem rust_shift {l h : ℕ} (x : Limb l h) (n : ℕ) :
    (Limb.high (2^n) x (Nat.two_pow_pos n)).val = ((x.val.toNat >>> n : ℕ) : ℤ) := by
  have nonneg : 0 ≤ x.val := by have := x.lower; omega
  rw [Nat.shiftRight_eq_div_pow, Int.natCast_ediv, Int.toNat_of_nonneg nonneg]
  rfl

theorem rust_mask {l h : ℕ} (x : Limb l h) (n : ℕ) :
    (Limb.low (2^n) x (Nat.two_pow_pos n)).val = ((x.val.toNat &&& (2^n - 1) : ℕ) : ℤ) := by
  have nonneg : 0 ≤ x.val := by have := x.lower; omega
  rw [Nat.and_two_pow_sub_one_eq_mod, Int.natCast_emod, Int.toNat_of_nonneg nonneg,
      Int.emod_def]
  rfl

end Decaf
