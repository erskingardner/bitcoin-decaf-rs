module

public import Decaf.Edwards

/-! Round trip for every accepted field input, including zero. -/
public section
namespace Decaf
variable {F : Type*} [Field F]

set_option maxHeartbeats 1500000 in
/-- Canonical absolute value is constant on square-root pairs. Inverse square
root must be correct on nonzero squares only. No assumption on its sign. -/
theorem round_trip (s d q a inv : F) (norm isr : F → F)
    (two : (2 : F) ≠ 0) (different : 1 - d ≠ 0) (roots : a * inv = 1)
    (square : ((1+s^2)^2 - 4*d*s^2) * (1+s^2)^2 * q^2 = 1)
    (norm_sq : ∀ t, (norm t)^2 = t^2)
    (canonical : ∀ t w : F, t^2 = w^2 → norm t = norm w)
    (accepted : norm s = s)
    (isr_ok : ∀ z w : F, z*w^2 = 1 → z*(isr z)^2 = 1) :
    let v := 1+s^2
    let B := v^2 - 4*d*s^2
    let u := norm (2*s*q*v*a)
    let x := u*q*B*inv
    let y := (1-s^2)*q*v
    let t := x*y
    let m := (x+t)*(x-t)
    let r := isr (m*(1-d)*x^2)
    let ratio := norm (r*m*a)
    norm ((1-d)*r*x*(inv*ratio-t)) = s := by
  intro v B u x y t m r ratio
  change B*v^2*q^2 = 1 at square
  have hx : x = 0 ↔ s = 0 := (decode s d q a inv u two roots square (norm_sq _)).2
  by_cases zero : s = 0
  · rw [hx.mpr zero, mul_zero, zero_mul, ← zero, accepted]
  have xn := mt hx.mp zero
  have qn : q ≠ 0 := by
    intro hz
    simp [hz] at square
  have vn : v ≠ 0 := by
    intro hz
    simp [hz] at square
  let k := 2*s*q*v
  have kn : k ≠ 0 := mul_ne_zero (mul_ne_zero (mul_ne_zero two zero) qn) vn
  have hy : 1-y^2 = (1-d)*k^2 := by
    unfold y k
    calc
      _ = B*v^2*q^2 - ((1-s^2)*q*v)^2 := by rw [square]
      _ = _ := by unfold B v; ring
  have hm : m = x^2*(1-d)*k^2 := by
    calc
      _ = x^2*(1-y^2) := by unfold m t; ring
      _ = _ := by rw [hy]; ring
  have hr : m*(1-d)*x^2*r^2 = 1 := by
    apply isr_ok _ (x^2*(1-d)*k)⁻¹
    rw [hm, inv_pow]
    convert mul_inv_cancel₀ (pow_ne_zero 2 (mul_ne_zero (mul_ne_zero (pow_ne_zero 2 xn) different) kn)) using 1
    ring
  have hr' : r^2*x^4*(1-d)^2*k^2 = 1 := by rw [hm] at hr; linear_combination hr
  have ratio_eq : ratio = u := by
    apply canonical
    change (r*m*a)^2 = (k*a)^2
    rw [hm]
    linear_combination k^2*a^2*hr'
  have hu : inv*u = x*q*v^2 := by
    calc
      _ = inv*u*(B*v^2*q^2) := by rw [square, mul_one]
      _ = _ := by unfold x; ring
  have fold : inv*ratio-t = x*k*s := by
    rw [ratio_eq, hu]
    unfold t y k v
    ring
  refine Eq.trans (canonical _ s ?_) accepted
  rw [fold]
  linear_combination s^2*hr'

end Decaf
