"""Check Rust recoding, table selection and field encodings, reach edge cases and reject faulty variants."""
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
harnesses = root / "verification"
cargo = ["cargo", "kani", "--lib", "--output-format", "terse"]

# An assumption narrows what a harness proves. Each one is listed here and no
# other is accepted, so a narrower input domain cannot pass unnoticed.
assumptions = {
    "recoding.rs": ["k[55] < 64", "carry == 0 || carry == 1", "i < 448", "i < 225"],
    "select.rs": ["limb <= 1 << 56", "(-8..=8).contains(&digit)"],
    "codec.rs": ["input[i] <= B"],
    "canonical.rs": [],
}
for name, listed in assumptions.items():
    text = (harnesses / name).read_text()
    if re.findall(r"kani::assume\((.*)\);", text) != listed or text.count("assume(") != len(listed):
        raise SystemExit(f"Review the assumptions in {name}")


def kani(command, cwd, expected, env=None):
    """Require this outcome for each harness: its count of witnesses, or the checks it fails."""
    # Explicit covers and negative controls check reachability at the proof boundaries.
    # Avoid a second solver pass for every internal assertion in the library and dependencies.
    proc = subprocess.run([*command, "--no-assertion-reach-checks"],
                          cwd=cwd, env=env, text=True, timeout=900, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT)
    print(proc.stdout, flush=True)
    # Kani prints each worker's harness name and result separately. Rejoin
    # those messages before matching the outcomes.
    serial, *messages = re.split(r"(?m)^Thread (\d+): ", proc.stdout)
    workers = {}
    for worker, message in zip(messages[::2], messages[1::2]):
        workers.setdefault(worker, []).append(message)
    reports = serial + "".join("".join(messages) for messages in workers.values())
    outcome = {}
    for report in reports.split("Checking harness ")[1:]:
        covers = re.search(r"(\d+) of (\d+) cover properties", report)
        reached, declared = covers.groups() if covers else ("0", "0")
        if "VERIFICATION:- SUCCESSFUL" in report and reached == declared:
            outcome[report.split("...")[0]] = int(reached)
        else:
            outcome[report.split("...")[0]] = sorted(re.findall("Failed Checks: (.*)", report))
    fails = any(isinstance(result, list) for result in expected.values())
    if outcome != expected or bool(proc.returncode) != fails:
        raise SystemExit(f"Expected {expected}, Kani reported {outcome}")


def reject(source, command, cwd, controls, env=None):
    """Break the copied source one way at a time. The named harness must fail that assertion and no other check."""
    code = source.read_text()
    for old, new, name, assertion in controls:
        if code.count(old) != 1:
            raise SystemExit(f"Review the negative control for {old}")
        source.write_text(code.replace(old, new))
        print(f"Negative control. Expect only `{assertion}` to fail in {name} below.", flush=True)
        kani([*command, "--harness", name], cwd, {name: [f"assertion failed: {assertion}"]}, env)
    source.write_text(code)


def package(directory, sources):
    """Copy the original manifest and lockfile, the example Cargo needs to resolve them, and these sources."""
    for name in ("Cargo.toml", "Cargo.lock", "examples/cooperative.rs", *sources):
        (directory / name).parent.mkdir(exist_ok=True)
        (directory / name).write_bytes((root / name).read_bytes())


def locked(directory):
    if (directory / "Cargo.lock").read_bytes() != (root / "Cargo.lock").read_bytes():
        raise SystemExit("Kani changed the dependency resolution")


# Each assertion in the recoding harness has one faulty recoder that fails it alone, so
# deleting or rewording an assertion fails this driver. The column equations and the last
# carry are the hypotheses of the Lean comb theorem. The step facts carry the induction
# over the loop in src/group.rs.
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    for name in ("src/recoding.rs", "verification/recoding.rs"):
        (directory / name).parent.mkdir()
        (directory / name).write_bytes((root / name).read_bytes())
    command = ["kani", "--target-dir", str(directory / "target"), "--output-format", "terse",
               "verification/recoding.rs"]
    kani([*command, "--jobs", "2"], directory,
         {"fixed_base_digits": 1, "public_full_step": 2, "public_half_step": 2})
    reject(directory / "src/recoding.rs", command, directory, [
        ("        d[i + 1] += carry;\n", "", "fixed_base_digits", "delta == 0 || delta == 16"),
        ("    for i in 0..111 {", "    d[111] -= 16;\n    for i in 0..111 {", "fixed_base_digits", "carry == 0"),
        ("d[i] + 8", "d[i] + 7", "fixed_base_digits", "(-8..=7).contains(&digit)"),
    ])
    for name, last_window in [("public_full_step", 444), ("public_half_step", 221)]:
        reject(directory / "src/recoding.rs", command, directory, [
            ("(0, carry, 1)", "(0, -carry, 1)", name, "next == 0 || next == 1"),
            ("(digit + 8) >> 4", f"((digit + 8) >> 4) | i8::from(i == {last_window})", name, "next == 0"),
            ("(0, carry, 1)", "(0, carry, 0)", name, "bits == 1"),
            ("next, 4)", "next, 3)", name, "bits == 4 && digit & 1 != 0"),
            ("(digit + 8) >> 4", "0", name, "digit.unsigned_abs() <= 7"),
            ("(0, carry, 1)", "(0, 0, 1)", name, "delta == i16::from(next) << bits"),
        ])

# Use the same resolved dependency and digest pins as the Lean driver. Compile
# both backends together even on a host that only uses one natively.
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    (directory / "codec.rs").write_bytes((harnesses / "codec.rs").read_bytes())
    for width, code in runpy.run_path(str(harnesses / "limbs.py"))["sources"]():
        (directory / f"fiat{width}.rs").write_text(code)
    kani(["kani", "--target-dir", str(directory / "target"), "--output-format", "terse", "--jobs", "2", "codec.rs"], directory,
         {"fiat32::unpack": 0, "fiat32::pack": 2, "fiat32::select": 0,
          "fiat64::unpack": 0, "fiat64::pack": 2, "fiat64::select": 0})

# Exercise the crate's field wrappers with real subtle and fiat-crypto.
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    package(directory, ["src/field.rs"])
    (directory / "src/lib.rs").write_bytes((harnesses / "canonical.rs").read_bytes())
    field = (directory / "src/field.rs").read_text()
    predicate = 'target_pointer_width = "32"'
    if field.count(predicate) != 3:
        raise SystemExit("Review the field backend selector")
    (directory / "src/alternate.rs").write_text(field.replace(predicate, f"not({predicate})"))
    kani([*cargo, "--jobs", "2"], directory, {"canonical": 3, "canonical_alternate": 3})
    locked(directory)

# Run table selection inside the whole crate. Only visibility changes, so that the
# harness module can call the selectors, build table entries and read limbs.
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    package(directory, [f"src/{path.name}" for path in (root / "src").glob("*.rs")])
    (directory / "src/select.rs").write_bytes((harnesses / "select.rs").read_bytes())
    for name, old, new in [
        ("lib.rs", "mod group;", "mod group;\nmod select;"),
        ("group.rs", "fn select(", "pub(crate) fn select("),
        ("group.rs", "fn select_cached(", "pub(crate) fn select_cached("),
        ("field.rs", "pub struct Fe(Tight);", "pub struct Fe(pub(crate) Tight);"),
        ("point.rs", "    x: Fe,\n    y: Fe,\n    xpy: Fe,\n    dt: Fe,\n}",
         "    pub(crate) x: Fe,\n    pub(crate) y: Fe,\n    pub(crate) xpy: Fe,\n    pub(crate) dt: Fe,\n}"),
        ("point.rs", "    x: Fe,\n    y: Fe,\n    xpy: Fe,\n    dt: Fe,\n    z: Fe,\n}",
         "    pub(crate) x: Fe,\n    pub(crate) y: Fe,\n    pub(crate) xpy: Fe,\n    pub(crate) dt: Fe,\n    pub(crate) z: Fe,\n}"),
    ]:
        code = (directory / "src" / name).read_text()
        if code.count(old) != 1:
            raise SystemExit(f"Review the visibility of {old}")
        (directory / "src" / name).write_text(code.replace(old, new))
    # MIR inlining and simplification reduce the size of the symbolic table
    # lookups without changing the source or disabling any safety checks.
    flags = f'{os.environ.get("RUSTFLAGS", "")} -Zmir-opt-level=3 -Zinline-mir=yes'.strip()
    mir = {**os.environ, "RUSTFLAGS": flags}
    kani([*cargo, "--jobs", "2"], directory, {"select::table_selection": 3, "select::cached_selection": 3}, mir)
    reject(directory / "src/group.rs", cargo, directory, [
        (".wrapping_sub(mask)", "", "select::table_selection", "a.0.0[i] == b.0.0[i]"),
        ("Cached::conditional_select(&out, &negated, neg)",
         "Cached::conditional_select(&out, &negated, !neg)", "select::cached_selection", "a.0.0[i] == b.0.0[i]"),
    ], mir)
    locked(directory)
