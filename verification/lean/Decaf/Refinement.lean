module

public import Decaf.Rust
public import Decaf.Prime

/-! Equivalence and closure for the definitions generated from Rust. -/
public section
namespace Decaf
open Rust (Point)
variable {F : Type*} [Field F]

def exponent : ℕ := (2^448 - 2^224 - 1 - 3) / 4

set_option exponentiation.threshold 512
theorem modulus_shape : 2^448 - 2^224 - 1 = 4 * exponent + 3 := by decide

/-- Check each multiply and repeated square in the extracted addition chain. -/
theorem rust_chain (x : F) : Rust.chain x = x^exponent := by
  simp only [Rust.chain, ← pow_mul, ← pow_succ, ← pow_add]
  rfl

theorem rust_sqrt (norm : F → F) (z : F) :
    Rust.sqrtRatio norm 1 z = (z*(z^exponent)^2 = 1, norm (z^exponent)) := by
  simp only [Rust.sqrtRatio, one_mul, rust_chain]

noncomputable def scaled (x y z : F) : Point F := ⟨x*z, y*z, z, x*y*z⟩

def valid (d : F) (p : Point F) : Prop :=
  p.z ≠ 0 ∧ p.x * p.y = p.z * p.t ∧ p.x^2 + p.y^2 = p.z^2 + d*p.t^2

/-- Include the cache constructor, mixed products and all four output coordinates. -/
theorem rust_add (d x y u v z w : F) :
    let e := (x+y)*(u+v)-x*u-y*v
    let h := y*v-x*u
    let l := 1-d*x*y*u*v
    let r := 1+d*x*y*u*v
    let k := (z*w)^2
    Rust.add d (scaled x y z) (scaled u v w) =
      ⟨k*(e*l), k*(r*h), k*(l*r), k*(e*h)⟩ := by
  dsimp only [Rust.add, Rust.addCached, Rust.cached, Rust.parts, Rust.extended, scaled]
  congr 1 <;> ring

theorem rust_add_closed (d x y u v z w : F) (ns : ∀ a : F, d*a^2 ≠ 1)
    (h : onCurve d x y) (k : onCurve d u v) (hz : z ≠ 0) (hw : w ≠ 0) :
    valid d (Rust.add d (scaled x y z) (scaled u v w)) := by
  rw [rust_add]
  dsimp only [valid]
  refine ⟨mul_ne_zero (pow_ne_zero 2 (mul_ne_zero hz hw)) (denominators d x y u v ns h k), ?_, ?_⟩
  · ring
  · have eq := addition d x y u v h k
    dsimp only at eq
    linear_combination ((z*w)^2)^2 * eq

theorem rust_sub_cached (d : F) (p q : Point F) :
    Rust.subCached p (Rust.cached d q) = Rust.add d p (Rust.neg q) := by
  dsimp only [Rust.subCached, Rust.add, Rust.addCached, Rust.parts, Rust.cached, Rust.neg]
  rw [mul_neg d q.t, sub_eq_add_neg q.y, add_comm q.y]

theorem rust_affine (d x y : F) (p : Point F) :
    let a : Rust.Affine F := ⟨x,y,x+y,d*(x*y)⟩
    Rust.addAffine p a = Rust.add d p (Rust.asPoint a) := by
  dsimp only [Rust.addAffine, Rust.add, Rust.addCached, Rust.cached, Rust.parts, Rust.asPoint]
  rw [mul_one]

theorem rust_projective (c : Rust.Completed F) :
    Rust.projective c = ((Rust.extended c).x, (Rust.extended c).y, (Rust.extended c).z) := by
  rfl

/-- The projective minus sign scales all four coordinates. -/
theorem rust_double (d x y z : F) (h : onCurve d x y) :
    let p := scaled x y z
    let q := Rust.add d p p
    Rust.double p = ⟨-q.x,-q.y,-q.z,-q.t⟩ := by
  dsimp only
  rw [rust_add]
  dsimp only [Rust.double, Rust.extended, Rust.doubleXYZ, scaled]
  have g : (x*z)^2 + (y*z)^2 = z^2 * (1+d*x^2*y^2) := by rw [← h]; ring
  rw [g]
  have e : (x*z+y*z)^2 - z^2 * (1+d*x^2*y^2) = 2*x*y*z^2 := by rw [← h]; ring
  rw [e]
  congr 1 <;> ring

theorem rust_equal (x y u v z w : F) (hz : z ≠ 0) (hw : w ≠ 0) :
    Rust.equal (scaled x y z) (scaled u v w) ↔ x*v = y*u := by
  dsimp only [Rust.equal, scaled]
  rw [mul_mul_mul_comm x z v w, mul_mul_mul_comm y z u w,
      mul_left_inj' (mul_ne_zero hz hw)]

/-- Recover affine witnesses for any valid intermediate, including the T coordinate. -/
theorem rust_coordinates (d : F) (p : Point F) (hp : valid d p) :
    ∃ x y z : F, z ≠ 0 ∧ onCurve d x y ∧ p = scaled x y z := by
  obtain ⟨hz, hxy, hc⟩ := hp
  let x := p.x / p.z
  let y := p.y / p.z
  have hx : x * p.z = p.x := div_mul_cancel₀ _ hz
  have hy : y * p.z = p.y := div_mul_cancel₀ _ hz
  have ht : x*y*p.z = p.t := by
    apply mul_right_cancel₀ hz
    calc
      _ = (x*p.z)*(y*p.z) := by ring
      _ = p.t*p.z := by rw [hx, hy, hxy, mul_comm p.z]
  refine ⟨x, y, p.z, hz, ?_, ?_⟩
  · unfold onCurve
    apply mul_right_cancel₀ (pow_ne_zero 2 hz)
    calc
      _ = (x*p.z)^2 + (y*p.z)^2 := by ring
      _ = p.z^2 + d*(x*y*p.z)^2 := by rw [hx, hy, ht]; exact hc
      _ = _ := by ring
  · simp only [scaled, hx, hy, ht]

theorem rust_add_valid (d : F) (p q : Point F) (ns : ∀ a : F, d*a^2 ≠ 1)
    (hp : valid d p) (hq : valid d q) : valid d (Rust.add d p q) := by
  obtain ⟨x, y, z, hz, h, rfl⟩ := rust_coordinates d p hp
  obtain ⟨u, v, w, hw, k, rfl⟩ := rust_coordinates d q hq
  exact rust_add_closed d x y u v z w ns h k hz hw

theorem rust_double_valid (d : F) (p : Point F) (ns : ∀ a : F, d*a^2 ≠ 1)
    (hp : valid d p) : valid d (Rust.double p) := by
  have add := rust_add_valid d p p ns hp hp
  obtain ⟨x, y, z, _, h, rfl⟩ := rust_coordinates d p hp
  rw [rust_double d x y z h]
  simpa only [valid, neg_ne_zero, neg_mul_neg, neg_sq] using add

theorem rust_sub_valid (d : F) (p q : Point F) (ns : ∀ a : F, d*a^2 ≠ 1)
    (hp : valid d p) (hq : valid d q) :
    valid d (Rust.subCached p (Rust.cached d q)) := by
  rw [rust_sub_cached]
  apply rust_add_valid d p _ ns hp
  simpa only [Rust.neg, valid, neg_mul, mul_neg, neg_inj, neg_sq] using hq

theorem rust_sub_self (d : F) (p : Point F) :
    Rust.identity (Rust.subCached p (Rust.cached d p)) := by
  dsimp only [Rust.identity, Rust.subCached, Rust.cached, Rust.parts, Rust.extended]
  ring

/-- In the transitivity step a valid middle point cannot have X = Y = 0. -/
theorem rust_equal_equivalence (d : F) :
    Equivalence (fun p q : { v : Point F // valid d v } => Rust.equal p.val q.val) := by
  constructor
  · intro p
    exact mul_comm _ _
  · intro p q h
    dsimp only [Rust.equal] at *
    rw [mul_comm q.val.x, mul_comm q.val.y, h]
  · rintro ⟨p, _⟩ ⟨q, hq⟩ ⟨r, _⟩ a b
    dsimp only [Rust.equal] at a b ⊢
    by_cases x : q.x = 0
    · obtain ⟨hz, ht, hc⟩ := hq
      have t : q.t = 0 := (mul_eq_zero.mp (ht.symm.trans (by rw [x, zero_mul]))).resolve_left hz
      have y : q.y ≠ 0 := by
        intro zero
        simp [x, zero, t] at hc
        exact pow_ne_zero 2 hz hc.symm
      apply mul_left_cancel₀ y
      linear_combination r.y * a + p.y * b
    · apply mul_left_cancel₀ x
      linear_combination r.x * a + p.x * b

section Codec
variable {p : ℕ} [Fact p.Prime]

def negative (s : ZMod p) : Prop := s.val % 2 ≠ 0

/-- Exact accept predicate after canonical byte parsing, plus candidate coordinates. -/
theorem rust_decode (d a inv s : ZMod p) :
    let v := 1+s^2
    let b := v^2-4*d*s^2
    let q := evenRoot ((b*v^2)^exponent)
    let x := evenRoot (2*s*q*v*a)*q*b*inv
    let y := (1-s^2)*q*v
    Rust.decode evenRoot negative d a inv s =
      (b*v^2*q^2 = 1 ∧ s.val % 2 = 0, ⟨x, y, 1, x*y⟩) := by
  have factor (w : ZMod p) : w + w + (w + w) = 4*w := by ring
  simp only [Rust.decode, rust_sqrt, factor, two_mul, evenRoot_sq, negative,
    not_ne_iff, mul_assoc]

/-- No false accepts or rejects at the field-element boundary. -/
theorem rust_accept_iff (hp : p = 4*exponent + 3) (d a inv s : ZMod p) :
    let v := 1+s^2
    let z := (v^2-4*d*s^2)*v^2
    (Rust.decode evenRoot negative d a inv s).1 ↔
      (∃ w, z*w^2 = 1) ∧ s.val % 2 = 0 := by
  intro v z
  rw [rust_decode]
  constructor
  · intro h
    exact ⟨⟨evenRoot (z^exponent), h.1⟩, h.2⟩
  · rintro ⟨⟨w, hw⟩, even⟩
    exact ⟨inverse_sqrt hp z w hw, even⟩

theorem rust_decode_valid (d a inv s : ZMod p) (two : (2 : ZMod p) ≠ 0)
    (roots : a*inv = 1) :
    let result := Rust.decode evenRoot negative d a inv s
    result.1 → valid d result.2 ∧ (Rust.identity result.2 ↔ s = 0) := by
  rw [rust_decode]
  dsimp only [valid, Rust.identity]
  intro ok
  have h := decode s d _ a inv _ two roots ok.1 (evenRoot_sq _)
  dsimp only [onCurve] at h
  refine ⟨⟨one_ne_zero, (one_mul _).symm, ?_⟩, h.2⟩
  simpa only [one_pow, mul_pow, mul_assoc] using h.1

/-- Normalizing the inverse root, as in SQRT_RATIO_M1(1, v), leaves the encoder unchanged. -/
theorem rust_encode_normalized_root (hp : p = 4*exponent + 3) (d a inv : ZMod p)
    (q : Point (ZMod p)) :
    Rust.encode evenRoot d a inv q =
      let u := (q.x + q.t) * (q.x - q.t)
      let r := evenRoot ((u*(1-d)*q.x^2)^exponent)
      let ratio := evenRoot (r*u*a)
      evenRoot ((1-d)*r*q.x*(inv*ratio*q.z-q.t)) := by
  simp only [Rust.encode, rust_chain]
  let u := (q.x + q.t) * (q.x - q.t)
  let r := (u*(1-d)*q.x^2)^exponent
  have ratio : evenRoot (r*u*a) = evenRoot (evenRoot r*u*a) := by
    apply evenRoot_unique hp
    simp only [mul_pow, evenRoot_sq]
  change evenRoot ((1-d)*r*q.x*(inv*evenRoot (r*u*a)*q.z-q.t)) =
    evenRoot ((1-d)*evenRoot r*q.x*(inv*evenRoot (evenRoot r*u*a)*q.z-q.t))
  rw [ratio]
  apply evenRoot_unique hp
  simp only [mul_pow, evenRoot_sq]

theorem rust_round_trip (hp : p = 4*exponent + 3) (d a inv s : ZMod p)
    (two : (2 : ZMod p) ≠ 0) (different : 1-d ≠ 0) (roots : a*inv = 1) :
    let result := Rust.decode evenRoot negative d a inv s
    result.1 → Rust.encode evenRoot d a inv result.2 = s := by
  rw [rust_decode]
  dsimp only
  intro ok
  simp only [rust_encode_normalized_root hp, mul_one]
  exact prime_round_trip hp s d _ a inv two different roots ok.1 ok.2

/-- Adding the 2-torsion point (0, -1) gives the coset's other representative,
(-x, -y) with Z and T unchanged. Both encode alike. -/
theorem rust_encode_coset (hp : p = 4*exponent + 3) (d a inv : ZMod p) (q : Point (ZMod p)) :
    Rust.encode evenRoot d a inv ⟨-q.x, -q.y, q.z, q.t⟩ = Rust.encode evenRoot d a inv q := by
  simp only [Rust.encode]
  have m : (-q.x + q.t) * (-q.x - q.t) = (q.x + q.t) * (q.x - q.t) := by ring
  rw [m, neg_sq]
  apply evenRoot_unique hp
  ring

/-- A nonzero projective scale changes the inverse root by the inverse square of the scale. -/
theorem rust_encode_scaled (hp : p = 4*exponent + 3) (d a inv x y z : ZMod p)
    (hz : z ≠ 0) :
    Rust.encode evenRoot d a inv (scaled x y z) =
      Rust.encode evenRoot d a inv (scaled x y 1) := by
  let u := (x + x*y) * (x - x*y)
  let uz := (x*z + x*y*z) * (x*z - x*y*z)
  let r := (u*(1-d)*x^2)^exponent
  let rz := (uz*(1-d)*(x*z)^2)^exponent
  have hu : uz = u*z^2 := by dsimp [uz, u]; ring
  have hr : rz*z^2 = r := by
    have base : uz*(1-d)*(x*z)^2 = (u*(1-d)*x^2)*z^4 := by rw [hu]; ring
    have degree : 4*exponent + 2 = p - 1 := by omega
    dsimp only [rz, r]
    rw [base, mul_pow, ← pow_mul, mul_assoc, ← pow_add, degree,
      ZMod.pow_card_sub_one_eq_one hz, mul_one]
  have ratio : rz*uz*a = r*u*a := by
    calc
      rz*uz*a = (rz*z^2)*u*a := by rw [hu]; ring
      _ = r*u*a := by rw [hr]
  simp only [Rust.encode, scaled, rust_chain, mul_one]
  change evenRoot ((1-d)*rz*(x*z)*(inv*evenRoot (rz*uz*a)*z-x*y*z)) =
    evenRoot ((1-d)*r*x*(inv*evenRoot (r*u*a)-x*y))
  rw [ratio]
  congr 1
  calc
    _ = (1-d)*(rz*z^2)*x*(inv*evenRoot (r*u*a)-x*y) := by ring
    _ = _ := by rw [hr]

/-- Every extended representative with X = T = 0 encodes to zero. -/
theorem rust_encode_identity (d a inv : ZMod p) (q : Point (ZMod p))
    (hx : q.x = 0) (ht : q.t = 0) :
    Rust.encode evenRoot d a inv q = 0 := by
  have zero : evenRoot (0 : ZMod p) = 0 := by
    apply eq_zero_of_pow_eq_zero (n := 2)
    rw [evenRoot_sq, zero_pow (by decide : 2 ≠ 0)]
  simp [Rust.encode, hx, ht, zero]

end Codec
end Decaf
