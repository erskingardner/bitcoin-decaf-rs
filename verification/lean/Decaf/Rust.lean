module

public import Mathlib.Algebra.Field.Basic

/-! Generated from src/field.rs and src/point.rs by verification/extract.
    This file must match regeneration byte for byte. -/
@[expose] public section
namespace Decaf.Rust

structure Point (F : Type*) where
  x : F
  y : F
  z : F
  t : F

structure Completed (F : Type*) where
  e : F
  f : F
  g : F
  h : F

structure Cached (F : Type*) where
  x : F
  y : F
  xpy : F
  dt : F
  z : F

structure Affine (F : Type*) where
  x : F
  y : F
  xpy : F
  dt : F

variable {F : Type*} [Field F]

noncomputable def chain (this : F) : F :=
  let x1 := this
  let x2 := ((x1 ^ 2) * x1)
  let x3 := ((x2 ^ 2) * x1)
  let x6 := ((x3 ^ (2 ^ 3 : ℕ)) * x3)
  let x12 := ((x6 ^ (2 ^ 6 : ℕ)) * x6)
  let x24 := ((x12 ^ (2 ^ 12 : ℕ)) * x12)
  let x48 := ((x24 ^ (2 ^ 24 : ℕ)) * x24)
  let x96 := ((x48 ^ (2 ^ 48 : ℕ)) * x48)
  let x192 := ((x96 ^ (2 ^ 96 : ℕ)) * x96)
  let x216 := ((x192 ^ (2 ^ 24 : ℕ)) * x24)
  let x222 := ((x216 ^ (2 ^ 6 : ℕ)) * x6)
  let x223 := ((x222 ^ 2) * x1)
  ((x223 ^ (2 ^ 223 : ℕ)) * x222)

noncomputable def sqrtRatio (norm : F → F) (u v : F) : Prop × F :=
  let r := (u * (chain (u * v)))
  let check := (v * (r ^ 2))
  ((check = u), (norm r))

noncomputable def extended (this : Completed F) : Point F :=
  { x := (this.e * this.f), y := (this.g * this.h), z := (this.f * this.g), t := (this.e * this.h) : Point F }

noncomputable def projective (this : Completed F) : F × F × F :=
  ((this.e * this.f), (this.g * this.h), (this.f * this.g))

noncomputable def doubleXYZ (x y z : F) : Completed F :=
  let a := (x ^ 2)
  let b := (y ^ 2)
  let zz := (z ^ 2)
  let c := (zz + zz)
  let g := (a + b)
  let e := (((x + y) ^ 2) - g)
  { e := e, f := (g - c), g := g, h := (a - b) : Completed F }

noncomputable def double (this : Point F) : Point F :=
  (extended (doubleXYZ this.x this.y this.z))

noncomputable def cached (d : F) (this : Point F) : Cached F :=
  { x := this.x, y := this.y, xpy := (this.x + this.y), dt := (d * this.t), z := this.z : Cached F }

noncomputable def neg (this : Point F) : Point F :=
  { this with x := (-this.x), t := (-this.t) }

noncomputable def identity (this : Point F) : Prop :=
  (this.x = 0)

noncomputable def asPoint (this : Affine F) : Point F :=
  { x := this.x, y := this.y, z := (1 : F), t := (this.x * this.y) : Point F }

noncomputable def parts (this : Point F) (x2 y2 xpy2 dt2 : F) (z2 : Option F) : Point F :=
  let a := (this.x * x2)
  let b := (this.y * y2)
  let e := ((((this.x + this.y) * xpy2) - a) - b)
  let c := (this.t * dt2)
  let dd := (match z2 with | some z2 => (this.z * z2) | none => this.z)
  (extended { e := e, f := (dd - c), g := (dd + c), h := (b - a) : Completed F })

noncomputable def addCached (this : Point F) (q : Cached F) : Point F :=
  (parts this q.x q.y q.xpy q.dt (some q.z))

noncomputable def subCached (this : Point F) (q : Cached F) : Point F :=
  let (nx, ndt) := ((-q.x), (-q.dt))
  (parts this nx q.y (q.y - q.x) ndt (some q.z))

noncomputable def addAffine (this : Point F) (q : Affine F) : Point F :=
  (parts this q.x q.y q.xpy q.dt none)

noncomputable def add (d : F) (this other : Point F) : Point F :=
  (addCached this (cached d other))

noncomputable def equal (this other : Point F) : Prop :=
  ((this.x * other.y) = (this.y * other.x))

noncomputable def decode (norm : F → F) (negative : F → Prop) (d root invRoot s : F) : Prop × Point F :=
  let s_is_negative := (negative s)
  let ss := (s ^ 2)
  let u1 := ((1 : F) + ss)
  let u1_sq := (u1 ^ 2)
  let d_ss := (d * ss)
  let two_d_ss := (d_ss + d_ss)
  let four_d_ss := (two_d_ss + two_d_ss)
  let u2 := (u1_sq - four_d_ss)
  let (was_square, invsqrt) := (sqrtRatio norm (1 : F) (u2 * u1_sq))
  let inv_u1 := (invsqrt * u1)
  let u3 := (norm (((s + s) * inv_u1) * root))
  let x := (((u3 * invsqrt) * u2) * invRoot)
  let y := (((1 : F) - ss) * inv_u1)
  let ok := (was_square ∧ (¬ s_is_negative))
  (ok, { x := x, y := y, z := (1 : F), t := (x * y) : Point F })

noncomputable def encode (norm : F → F) (d root invRoot : F) (this : Point F) : F :=
  let (x0, z0, t0) := (this.x, this.z, this.t)
  let u1 := ((x0 + t0) * (x0 - t0))
  let invsqrt := (chain ((u1 * (1 - d)) * (x0 ^ 2)))
  let ratio := (norm ((invsqrt * u1) * root))
  let u2 := (((invRoot * ratio) * z0) - t0)
  (norm ((((1 - d) * invsqrt) * x0) * u2))

end Decaf.Rust
