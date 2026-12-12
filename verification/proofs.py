"""Build the Lean package and reject missing results or extra axioms."""
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

directory = Path(__file__).with_name("lean").resolve()
expected = set("""
    schnorr response musig weight_nonzero weight_basis reconstruct frost public_zero
    batch batch_single_error batch_unique_weight binding verification_share agreement tweaks
    decode denominators addition extended double projective_add projective_double round_trip
    evenRoot_sq evenRoot_unique inverse_sqrt wide prime_round_trip
    carries comb_columns horner_sum fixed_base
    field_congruent rust_shift rust_mask modulus_shape rust_chain rust_sqrt rust_add rust_add_closed
    rust_sub_cached rust_affine rust_projective rust_double rust_equal rust_decode
    rust_coordinates rust_add_valid rust_double_valid rust_sub_valid rust_sub_self rust_equal_equivalence
    rust_accept_iff rust_decode_valid rust_round_trip
""".split())
allowed = {"propext", "Classical.choice", "Quot.sound"}


def check_axioms(output, expected):
    checked = set()
    for name, axioms in re.findall(r"'Decaf\.(\w+)' depends on axioms: \[([^\]]*)\]", output):
        extra = {a.strip() for a in axioms.split(",") if a.strip()} - allowed
        if extra:
            raise SystemExit(f"Unexpected axioms in {name}: {extra}")
        checked.add(name)
    checked.update(re.findall(r"'Decaf\.(\w+)' does not depend on any axioms", output))
    if checked != expected:
        raise SystemExit(f"Missing proof checks: {expected - checked}\n{output}")
    print(f"Checked axiom dependencies ({len(checked)})", flush=True)


def extract(src, *, stderr=None):
    manifest = directory.parent / "extract/Cargo.toml"
    return subprocess.check_output(["cargo", "run", "--quiet", "--locked", "--manifest-path",
                                    str(manifest), "--", str(src)], stderr=stderr)


def build():
    if extract(directory.parents[1] / "src") != (directory / "Decaf/Rust.lean").read_bytes():
        raise SystemExit("Rust extraction changed. Review the diff, regenerate Rust.lean and reprove it.")

    found = set()
    for file in (directory / "Decaf").glob("*.lean"):
        found.update(re.findall(r"^theorem (\w+)", file.read_text(), re.M))
    if found != expected:
        raise SystemExit(f"Review changes to the proof inventory: {found ^ expected}")

    subprocess.run(["lake", "build"], cwd=directory, check=True)
    with tempfile.TemporaryDirectory() as tmp:
        audit = Path(tmp) / "Audit.lean"
        audit.write_text("import Decaf\n" + "".join(f"#print axioms Decaf.{name}\n" for name in sorted(found)))
        output = subprocess.check_output(["lake", "env", "lean", "-DwarningAsError=true", str(audit)],
                                         cwd=directory, text=True)
    check_axioms(output, expected)


def limb_module(program):
    code = "import Decaf.Limbs\nopen Decaf Decaf.Limb\nnamespace Decaf\n"
    code += "set_option exponentiation.threshold 512\nset_option maxHeartbeats 100000000\nset_option maxRecDepth 8000\n"
    return code + program + "\nend Decaf\n"


def check_program(program, names, name):
    """Elaborate one fresh translation, then inspect the resulting proof dependencies."""
    code = limb_module(program) + "".join(f"#print axioms Decaf.{n}\n" for n in names)
    path = directory / ".lake/build/refinement" / (name + ".lean")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(code)
    run = subprocess.run(["lake", "env", "lean", "-DwarningAsError=true", str(path)],
                         cwd=directory, text=True, capture_output=True, timeout=600)
    if run.returncode:
        raise SystemExit((run.stdout + run.stderr)[:4000] or f"Lean failed for {name}")
    check_axioms(run.stdout, set(names))


def check_field_constants():
    # These literals become field numerals in Lean. Reject changes to their
    # Rust definitions before the translation can hide the difference.
    src = directory.parents[1] / "src"
    field = (src / "field.rs").read_text()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "point.rs").write_bytes((src / "point.rs").read_bytes())
        for before, after, name in [
            ("Self::from_u64(1)", "Self::from_u64(2)", "Fe.ONE"),
            ("v.to_le_bytes()", "v.to_be_bytes()", "Fe.from_u64"),
        ]:
            if field.count(before) != 1:
                raise SystemExit(f"Review mutation site for {name}")
            (tmp / "field.rs").write_text(field.replace(before, after))
            try:
                extract(tmp, stderr=subprocess.PIPE)
            except subprocess.CalledProcessError as error:
                if f"{name} field boundary".encode() not in error.stderr:
                    raise
            else:
                raise SystemExit(f"Extractor accepted a changed {name}")
    print("Rejected changed field one and reversed small-integer encoding", flush=True)


def check_controls():
    # Re-extract the changed Rust, bypassing ONLY the stale-file check. Compile
    # the definitions and the actual proof bodies together in a fresh module.
    src = directory.parents[1] / "src"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        field = (src / "field.rs").read_text()
        point = (src / "point.rs").read_text()
        (tmp / "field.rs").write_text(field)
        (tmp / "point.rs").write_text(point.replace("h: b.sub(&a)", "h: b.add(&a)")
                                      .replace("was_square & !s_is_negative", "was_square & s_is_negative"))
        generated = extract(tmp).decode()
        proofs = (directory / "Decaf/Refinement.lean").read_text()
        combined = generated.replace("public import Mathlib.Algebra.Field.Basic",
                                     "public import Decaf.Prime") + "\nend\n" + proofs[proofs.index("public section"):]
        path = tmp / "Fault.lean"
        path.write_text(combined)
        run = subprocess.run(["lake", "env", "lean", str(path)], cwd=directory,
                             text=True, capture_output=True, timeout=180)
        failures = [int(x) for x in re.findall(r"Fault.lean:(\d+):\d+: error: unsolved goals", run.stdout)]
        for theorem in ("rust_add", "rust_decode"):
            start = combined.index("theorem " + theorem + " ")
            end = combined.index(":= by", start)
            lines = range(combined.count("\n", 0, start)+1, combined.count("\n", 0, end)+2)
            if not any(n in lines for n in failures):
                raise SystemExit(f"Missing proof failure for {theorem}\n" + (run.stdout + run.stderr)[:2000])
        if not run.returncode:
            raise SystemExit("Lean unexpectedly accepted mutated Rust")
        print("Lean rejected the changed addition sign and decoder parity", flush=True)


def check_limb_controls(backend, width, source, addition):
    # Mutate the already-authenticated source in memory. A wrong operand
    # stays in bounds, while a word-sized product cannot fit the result type.
    site = "((*IndexConst(arg1).index(0)) + (*IndexConst(arg2).index(0)))"
    if source.count(site) != 1:
        raise SystemExit("Review Fiat addition mutation site")
    for changed, expected_error in [
        (site.replace("arg2", "arg1"), "not congruent modulo p"),
        (site.replace(" + ", " * "), f"out of range for u{width}"),
    ]:
        routine = backend["Routine"](width, "add")
        try:
            routine.read(source.replace(site, changed))
            routine.lean()
        except ValueError as error:
            if not str(error).startswith(expected_error):
                raise
        else:
            raise SystemExit(f"Undetected Fiat mutation on u{width}")
    print(f"Rejected wrong summand and overflowing u{width} operation", flush=True)

    # Bypass the translator's own checks. Keep the original certificate but
    # corrupt its program, then independently impose an impossible word bound.
    wrong = addition.replace("(add a0 b0)", "(add a0 a0)")
    narrow = addition.replace(f"add{width}", f"narrow{width}").replace(
        f"fit {2**width-1} ", "fit 0 ", 1)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "BadLimb.lean"
        path.write_text(limb_module(wrong + narrow))
        run = subprocess.run(["lake", "env", "lean", str(path)], cwd=directory,
                             text=True, capture_output=True, timeout=180)
        if (not run.returncode or f"error: Type mismatch\n  add{width}_poly " not in run.stdout
                or "error: Tactic `decide` proved that the proposition" not in run.stdout
                or f"{2**(7*width//8 + 1)} ≤ 0\nis false" not in run.stdout):
            raise SystemExit(f"Missing Lean failures on u{width}\n" + (run.stdout + run.stderr)[:2000])
        print(f"Lean rejected a stale certificate and impossible u{width} bound", flush=True)


def check_limbs():
    # Keep Python isolated (-I). Load only the sibling translator by exact path.
    backend = runpy.run_path(str(directory.parent / "limbs.py"))
    for width, source in backend["sources"]():
        programs = {}
        for op in backend["OPS"]:
            routine = backend["Routine"](width, op)
            routine.read(source)
            programs[f"{op}{width}"] = routine.lean()
        check_limb_controls(backend, width, source, programs[f"add{width}"])
        print(f"Checking {width}-bit Fiat arithmetic", flush=True)
        for group in [["carry_mul"], ["carry_square"], ["relax", "add", "sub", "opp", "carry"]]:
            names = [f"{op}{width}" for op in group]
            check_program("".join(programs[n] for n in names), names, names[0])


if __name__ == "__main__":
    build()
    check_field_constants()
    check_controls()
    check_limbs()
