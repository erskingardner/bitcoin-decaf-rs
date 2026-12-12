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
