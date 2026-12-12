module

public import Mathlib.LinearAlgebra.Lagrange
public import Mathlib.Tactic.Module
public import Mathlib.Tactic.Ring

/-! Algebraic correctness in a group with scalar field F. No hash or secrecy assumptions. -/
public section
namespace Decaf
open Finset Polynomial
variable {F V I : Type*} [Field F] [AddCommGroup V] [Module F V]

theorem schnorr (G : V) (k c x : F) :
    (k + c * x) • G = k • G + c • (x • G) := by
  rw [add_smul, mul_smul]

theorem response (G : V) (d e b w x : F) :
    (d + b * e + w * x) • G = d • G + b • (e • G) + w • (x • G) := by
  simp only [add_smul, mul_smul]

/-- From checked partial equations, for any nonempty or empty index set,
including slots holding equal keys. No assumption that the signers acted honestly. -/
theorem musig (S : Finset I) (G : V) (D E P : I → V) (a z : I → F) (b c t : F)
    (checked : ∀ i ∈ S, z i • G = D i + b • E i + (c * a i) • P i) :
    ((∑ i ∈ S, z i) + c * t) • G =
      ((∑ i ∈ S, D i) + b • (∑ i ∈ S, E i)) +
        c • ((∑ i ∈ S, a i • P i) + t • G) := by
  rw [add_smul, sum_smul, sum_congr rfl checked]
  simp only [sum_add_distrib, smul_sum, smul_add, mul_smul, add_assoc]

section
variable [DecidableEq I]

/-- The numerator and denominator products used by frost::lagrange. -/
noncomputable def weight (S : Finset I) (x : I → F) (i : I) : F :=
  (∏ j ∈ S.erase i, x j) / (∏ j ∈ S.erase i, (x j - x i))

theorem weight_nonzero (S : Finset I) (x : I → F) (i : I)
    (inj : Set.InjOn x S) (nz : ∀ j ∈ S, x j ≠ 0) (hi : i ∈ S) :
    weight S x i ≠ 0 := by
  apply div_ne_zero
  · exact prod_ne_zero_iff.mpr fun j hj => nz j (mem_erase.mp hj).2
  · apply prod_ne_zero_iff.mpr
    intro j hj
    obtain ⟨hne, hj⟩ := mem_erase.mp hj
    exact sub_ne_zero.mpr (fun he => hne (inj hj hi he))

theorem weight_basis (S : Finset I) (x : I → F) (i : I) :
    weight S x i = eval 0 (Lagrange.basis S x i) := by
  rw [weight, ← prod_div_distrib, Lagrange.basis, eval_prod]
  apply prod_congr rfl
  intro j _
  simp only [Lagrange.basisDivisor, eval_mul, eval_C, eval_sub, eval_X, zero_sub]
  rw [← neg_sub (x j) (x i), inv_neg, neg_mul_neg, div_eq_mul_inv, mul_comm]

/-- Arbitrary distinct field identifiers and every subset larger than deg f.
Includes over-threshold signing. -/
theorem reconstruct (S : Finset I) (x : I → F) (f : F[X])
    (inj : Set.InjOn x S) (deg : f.degree < S.card) :
    ∑ i ∈ S, weight S x i * f.eval (x i) = f.eval 0 := by
  have h := congrArg (eval (0 : F)) (Lagrange.eq_interpolate inj deg)
  rw [Lagrange.interpolate_apply, eval_finsetSum] at h
  refine Eq.trans ?_ h.symm
  apply sum_congr rfl
  intro i _
  rw [weight_basis, eval_mul, eval_C, mul_comm]

theorem frost (S : Finset I) (G : V) (x : I → F) (f : F[X]) (D E : I → V)
    (b z : I → F) (c : F) (inj : Set.InjOn x S) (deg : f.degree < S.card)
    (checked : ∀ i ∈ S, z i • G =
      D i + b i • E i + (c * weight S x i) • (f.eval (x i) • G)) :
    (∑ i ∈ S, z i) • G = (∑ i ∈ S, (D i + b i • E i)) + c • (f.eval 0 • G) := by
  rw [sum_smul, sum_congr rfl checked, sum_add_distrib, ← reconstruct S x f inj deg]
  simp only [sum_smul, smul_sum, mul_smul]

/-- A signer whose share is zero adds nothing: the other signers' weighted shares already
sum to the secret. The library refuses such a share where it is used, not at package import. -/
theorem public_zero (S : Finset I) (x : I → F) (f : F[X])
    (inj : Set.InjOn x S) (deg : f.degree < S.card) (i : I) (hi : i ∈ S)
    (zero : f.eval (x i) = 0) :
    ∑ j ∈ S.erase i, weight S x j * f.eval (x j) = f.eval 0 := by
  have h := reconstruct S x f inj deg
  rw [← add_sum_erase _ _ hi, zero, mul_zero, zero_add] at h
  exact h

end

theorem batch (S : Finset I) (G : V) (R P : I → V) (u z c : I → F)
    (valid : ∀ i ∈ S, z i • G = R i + c i • P i) :
    (∑ i ∈ S, u i * z i) • G =
      ∑ i ∈ S, (u i • R i + (u i * c i) • P i) := by
  rw [sum_smul]
  apply sum_congr rfl
  intro i hi
  rw [mul_smul, valid i hi, smul_add, mul_smul]

/-- With one nonzero residual and a nonzero weight, cancellation is impossible. -/
theorem batch_single_error (S : Finset I) (u : I → F) (err : I → V) (i : I)
    (hi : i ∈ S) (hu : u i ≠ 0) (bad : err i ≠ 0)
    (others : ∀ j ∈ S, j ≠ i → err j = 0) :
    ∑ j ∈ S, u j • err j ≠ 0 := by
  rw [sum_eq_single_of_mem i hi (fun j hj h => by rw [others j hj h, smul_zero])]
  exact smul_ne_zero hu bad

/-- When the other residuals are fixed there is at most one cancelling weight.
No assumption or conclusion about the hash distribution is made here. -/
theorem batch_unique_weight (r rest : V) (a b : F) (bad : r ≠ 0)
    (ha : a • r + rest = 0) (hb : b • r + rest = 0) : a = b := by
  by_contra h
  apply smul_ne_zero (sub_ne_zero.mpr h) bad
  rw [sub_smul, sub_eq_zero]
  exact add_right_cancel (ha.trans hb.symm)

/-- In an abstract prime-order group, verification shares binding the same
nonzero generator bind the same scalar. This also applies after negation. -/
theorem binding (G : V) (x y : F) (g : G ≠ 0) (eq : x • G = y • G) : x = y := by
  by_contra h
  apply smul_ne_zero (sub_ne_zero.mpr h) g
  rw [sub_smul, eq, sub_self]

/-- Public coefficient evaluation matches the scalar polynomial. -/
theorem verification_share (G : V) (x : F) (a : ℕ → F) (t : ℕ) :
    (∑ i ∈ range t, x^i * a i) • G = ∑ i ∈ range t, x^i • (a i • G) := by
  simp only [sum_smul, mul_smul]

theorem agreement (G : V) (x y : F) : x • (y • G) = y • (x • G) := by
  rw [← mul_smul, ← mul_smul, mul_comm]

theorem tweaks (G : V) (x t : F) :
    (x + t) • G = x • G + t • G ∧ (x * t) • G = t • (x • G) := by
  rw [add_smul, mul_comm x t, mul_smul]
  exact ⟨rfl, rfl⟩

end Decaf
