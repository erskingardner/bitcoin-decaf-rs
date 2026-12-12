"""Build the Lean package and reject missing results, changed statements or extra axioms."""
import difflib
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

directory = Path(__file__).with_name("lean").resolve()
allowed = {"propext", "Classical.choice", "Quot.sound"}
# Lean reports what each theorem says, so that no edit of a proof file can change
# or replace a statement unnoticed. The readable form hides implicit arguments,
# instances and the types of numerals. The explicit form is hashed for that reason.
STATEMENTS = r"""import Decaf

section
open Lean Meta Elab Command

/-- Rust.lean is generated. The driver compares it with the extractor's output instead. -/
def handwritten (module : Name) : Bool :=
  (`Decaf).isPrefixOf module && module != `Decaf.Rust

/-- Print a constant, then each hand-written definition that its statement relies on.
Proofs are neither printed nor followed: any proof of the same statement is as good. -/
partial def record (name : Name) : StateRefT NameSet MetaM Unit := do
  if (← get).contains name then return
  modify (·.insert name)
  let info ← getConstInfo name
  let (kind, terms) := match info with
    | .thmInfo _ => ("theorem", [info.type])
    | .defnInfo v => ("def", [info.type, v.value])
    | .inductInfo v => ("inductive", info.type :: v.ctors.map (mkConst ·))
    | .ctorInfo _ => ("constructor", [info.type])
    | .axiomInfo _ => ("axiom", [info.type])
    | _ => ("other", [info.type])
  let text ← withOptions (fun o => pp.funBinderTypes.set (pp.coercions.types.set o true) true) do
    let signature := s!"{kind} {(← PrettyPrinter.ppSignature name).fmt}"
    if let .defnInfo v := info then pure s!"{signature} :=\n{← ppExpr v.value}" else pure signature
  let explicit ← withOptions (fun o => pp.proofs.set (pp.all.set o true) false) <|
    terms.mapM fun term => (ppExpr term : MetaM Format)
  IO.println (toJson (text, s!"{explicit}")).compress
  let env ← getEnv
  for used in terms.foldl (· ++ ·.getUsedConstants) #[] do
    let some index := env.getModuleIdxFor? used | continue
    if handwritten env.header.moduleNames[index]! && !((← getConstInfo used) matches .thmInfo _) then
      record used

/-- Record the named theorems, then every definition written in a hand-written file.
The generated backend theorems use definitions that no theorem here mentions. -/
def recordAll (names : Array Name) : StateRefT NameSet MetaM Unit := do
  names.forM record
  let env ← getEnv
  for module in env.header.moduleNames, data in env.header.moduleData do
    if handwritten module then
      for name in data.constNames do
        if !((← getConstInfo name) matches .thmInfo _) && (← findDeclarationRangesCore? name).isSome then
          record name

elab "#statements " names:ident* : command =>
  liftTermElabM <| (recordAll (names.map (·.getId))).run' {}

end
"""


def check_statements(output):
    entries = []
    for line in output.splitlines():
        if line.startswith("["):
            text, explicit = json.loads(line)
            entries.append(f"{text}\n  sha256 {hashlib.sha256(explicit.encode()).hexdigest()}\n")
    current = ("What each theorem states and how each hand-written definition is defined, as Lean elaborated them.\n"
               "verification/proofs.py compares this record with the package on every run.\n\n"
               + "\n".join(sorted(entries)))
    record = directory / "statements.txt"
    reviewed = record.read_text()
    if current != reviewed:
        candidate = directory / ".lake/build/statements.txt"
        candidate.write_text(current)
        diff = "".join(difflib.unified_diff(reviewed.splitlines(True), current.splitlines(True),
                                            "statements.txt", "candidate"))
        raise SystemExit(f"Statements or definitions changed. Review the diff, then copy\n{candidate}\n"
                         f"to {record}\n{diff}")
    print(f"Checked statements and definitions ({len(entries)})", flush=True)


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
    names = [f"Decaf.{name}" for name in sorted(found)]

    subprocess.run(["lake", "build"], cwd=directory, check=True)
    with tempfile.TemporaryDirectory() as tmp:
        audit = Path(tmp) / "Audit.lean"
        audit.write_text(STATEMENTS + "#statements " + " ".join(names) + "\n"
                         + "".join(f"#print axioms {name}\n" for name in names))
        output = subprocess.check_output(["lake", "env", "lean", "-DwarningAsError=true", str(audit)],
                                         cwd=directory, text=True)
    check_statements(output)
    check_axioms(output, found)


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
