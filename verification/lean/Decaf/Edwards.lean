module

public import Mathlib.Tactic.LinearCombination
public import Mathlib.Tactic.Ring

/-! Polynomial obligations for the Decaf448 decoder and a = 1 Edwards formulas. -/
public section
namespace Decaf
variable {F : Type*} [Field F]

@[expose] def onCurve (d x y : F) : Prop := x^2 + y^2 = 1 + d*x^2*y^2

/-- The decoder's only square root is checked via a multiplication witness.
The sign choice in abs may be either square root. -/
theorem decode (s d q a inv u : F) (two : (2 : F) ≠ 0)
    (roots : a * inv = 1)
    (square : ((1+s^2)^2 - 4*d*s^2) * (1+s^2)^2 * q^2 = 1)
    (abs : u^2 = (2*s*q*(1+s^2)*a)^2) :
    let x := u*q*((1+s^2)^2 - 4*d*s^2)*inv
    let y := (1-s^2)*q*(1+s^2)
    onCurve d x y ∧ (x = 0 ↔ s = 0) := by
  let A := (1+s^2)^2
  let B := A - 4*d*s^2
  let x := u*q*B*inv
  let y := (1-s^2)*q*(1+s^2)
  change B * A * q^2 = 1 at square
  have ha : A ≠ 0 := by
    intro hz
    rw [hz, mul_zero, zero_mul] at square
    exact zero_ne_one square
  have hb : B ≠ 0 := by
    intro hz
    rw [hz, zero_mul, zero_mul] at square
    exact zero_ne_one square
  have hx : x^2 * A = (2*s)^2 := by
    calc
      _ = (2*s)^2 * (B*A*q^2)^2 * (a*inv)^2 := by
        unfold x
        rw [mul_pow, mul_pow, mul_pow, abs]
        unfold A B
        unfold A
        ring
      _ = _ := by rw [square, roots]; ring
  have hy : y^2 * B = (1-s^2)^2 := by
    calc
      _ = (1-s^2)^2 * (B*A*q^2) := by unfold y A; ring
      _ = _ := by rw [square, mul_one]
  change onCurve d x y ∧ (x = 0 ↔ s = 0)
  constructor
  · unfold onCurve
    apply mul_right_cancel₀ (mul_ne_zero ha hb)
    calc
      _ = x^2*A*B + y^2*B*A := by ring
      _ = A*B + d*(x^2*A)*(y^2*B) := by rw [hx, hy]; unfold B A; ring
      _ = _ := by ring
  · have h := congrArg (fun z : F => z = 0) hx
    simpa [ha, two] using h

/-- The two affine denominators cannot vanish when d is a nonsquare.
Their product is the Z coordinate of an addition with normalized inputs. -/
theorem denominators (d x y u v : F) (ns : ∀ a : F, d*a^2 ≠ 1)
    (h : onCurve d x y) (k : onCurve d u v) :
    (1 - d*x*y*u*v) * (1 + d*x*y*u*v) ≠ 0 := by
  intro bad
  have hr : d^2*x^2*y^2*u^2*v^2 = 1 := by linear_combination -bad
  have hsum : x^2 + y^2 = d*x^2*y^2*(u^2+v^2) := by
    rw [h, k]
    linear_combination -hr
  have product : (x^2-d*x^2*y^2*u^2)*(x^2-d*x^2*y^2*v^2) = 0 := by
    linear_combination x^2 * hsum + x^2*y^2 * hr
  have hx : x ≠ 0 := by
    intro hz
    simp [hz] at hr
  rcases mul_eq_zero.mp product with left | right
  · apply ns (y*u)
    apply mul_left_cancel₀ (pow_ne_zero 2 hx)
    linear_combination -left
  · apply ns (y*v)
    apply mul_left_cancel₀ (pow_ne_zero 2 hx)
    linear_combination -right

set_option maxHeartbeats 1500000 in
/-- Addition satisfies the Edwards equation in homogeneous coordinates. -/
theorem addition (d x y u v : F) (h : onCurve d x y) (k : onCurve d u v) :
    let E := (x+y)*(u+v)-x*u-y*v
    let H := y*v-x*u
    let L := 1-d*x*y*u*v
    let R := 1+d*x*y*u*v
    (E*L)^2 + (R*H)^2 = (L*R)^2 + d*(E*H)^2 := by
  dsimp only
  apply sub_eq_zero.mp
  calc
    _ = (x^2+y^2)*(u^2+v^2)*(1+d^2*x^2*y^2*u^2*v^2)
        - (1-d^2*x^2*y^2*u^2*v^2)^2
        - d * (x^2*y^2*(u^2+v^2)^2 + u^2*v^2*(x^2+y^2)^2) := by ring
    _ = 0 := by rw [h,k]; ring

/-- Completed-to-extended conversion preserves XY = ZT. -/
theorem extended (e f g h : F) : (e*f)*(g*h) = (f*g)*(e*h) := by ring

/-- Specialized doubling agrees with addition to self, up to projective sign. -/
theorem double (d x y : F) (h : onCurve d x y) :
    let a := x^2
    let b := y^2
    let g := a+b
    let f := g-2
    let e := (x+y)^2-g
    let m := a-b
    let l := 1-d*x^2*y^2
    let r := 1+d*x^2*y^2
    (e*f, g*m, f*g, e*m) =
      (-(2*x*y*l), -(r*(b-a)), -(l*r), -(2*x*y*(b-a))) := by
  dsimp only
  have he : (x+y)^2-(x^2+y^2) = 2*x*y := by ring
  rw [he, h]
  exact Prod.ext (by ring) (Prod.ext (by ring) (Prod.ext (by ring) (by ring)))

/-- Cached addition accepts independently scaled, valid extended inputs.
The affine table case is w = 1. Its Z coordinate remains nonzero. -/
theorem projective_add (d x y u v z w : F) (ns : ∀ a : F, d*a^2 ≠ 1)
    (h : onCurve d x y) (k : onCurve d u v) (hz : z ≠ 0) (hw : w ≠ 0) :
    let a := (x*z)*(u*w)
    let b := (y*z)*(v*w)
    let c := (x*y*z)*(d*(u*v*w))
    let e := (x*z + y*z)*(u*w + v*w)-a-b
    let f := z*w-c
    let g := z*w+c
    let m := b-a
    let scale := z*w
    (e,f,g,m) = (scale*((x+y)*(u+v)-x*u-y*v), scale*(1-d*x*y*u*v),
      scale*(1+d*x*y*u*v), scale*(y*v-x*u)) ∧ f*g ≠ 0 := by
  intro a b c e f g m scale
  constructor
  · unfold e f g m a b c scale
    exact Prod.ext (by ring) (Prod.ext (by ring) (Prod.ext (by ring) (by ring)))
  · have eq : f*g = (z*w)^2 * ((1-d*x*y*u*v)*(1+d*x*y*u*v)) := by
      unfold f g c
      ring
    rw [eq]
    exact mul_ne_zero (pow_ne_zero 2 (mul_ne_zero hz hw)) (denominators d x y u v ns h k)

/-- The projective-only intermediate used by repeated doubling needs no T. -/
theorem projective_double (x y z : F) :
    let g := (x*z)^2 + (y*z)^2
    ((x*z+y*z)^2-g, g-2*z^2, g, (x*z)^2-(y*z)^2) =
      (z^2*((x+y)^2-(x^2+y^2)), z^2*(x^2+y^2-2), z^2*(x^2+y^2), z^2*(x^2-y^2)) := by
  dsimp only
  exact Prod.ext (by ring) (Prod.ext (by ring) (Prod.ext (by ring) (by ring)))

end Decaf
