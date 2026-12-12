"""Check Rust recoding and field encodings, reach edge cases and reject faulty variants."""
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
source = root / "src/recoding.rs"
harness = root / "verification/recoding.rs"


def verify(path, target):
    proc = subprocess.run(["kani", "--target-dir", str(target), "--output-format", "terse", str(path)],
                          text=True, timeout=600, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(proc.stdout, flush=True)
    return proc.returncode, proc.stdout


with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    status, log = verify(harness, directory / "good")
    if (status or "2 successfully verified harnesses, 0 failures, 2 total" not in log
            or "2 of 2 cover properties satisfied" not in log
            or "1 of 1 cover properties satisfied" not in log):
        raise SystemExit("Expected both proofs and all edge witnesses")
    # Keep both the source and build products of the deliberately broken
    # program separate. Only the two intended assertion failures count.
    (directory / "src").mkdir()
    (directory / "verification").mkdir()
    bad = source.read_text().replace("d[i] + 8", "d[i] + 7").replace(
        "i8::from(digit >= 1 << (WIDTH - 1))", "0")
    (directory / "src/recoding.rs").write_text(bad)
    copy = directory / "verification/recoding.rs"
    copy.write_text(harness.read_text())
    print("Negative controls. Expect two assertion failures below.", flush=True)
    status, log = verify(copy, directory / "bad")
    if (not status or "2 failures, 2 total" not in log
            or "assertion failed: digit.unsigned_abs() / 2 < 8" not in log
            or "assertion failed: (-8..=7).contains(&digit)" not in log):
        raise SystemExit("Missing Kani counterexamples")
    print("Both negative controls detected")

# Use the same resolved dependency and digest pins as the Lean driver. Compile
# both backends together even on a host that only uses one natively.
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    codec = directory / "codec.rs"
    codec.write_bytes(harness.with_name("codec.rs").read_bytes())
    for width, code in runpy.run_path(str(harness.with_name("limbs.py")))["sources"]():
        (directory / f"fiat{width}.rs").write_text(code)
    status, log = verify(codec, directory / "codec")
    if (status or "6 successfully verified harnesses, 0 failures, 6 total" not in log
            or log.count("2 of 2 cover properties satisfied") != 2):
        raise SystemExit("Expected both codecs, both selections and all reduction witnesses")

# Exercise the crate's field wrappers with real subtle and fiat-crypto. Cargo
# needs the declared example to resolve the original manifest even with --lib.
with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    for name in ("Cargo.toml", "Cargo.lock", "examples/cooperative.rs", "src/field.rs"):
        dest = directory / name
        dest.parent.mkdir(exist_ok=True)
        dest.write_bytes((root / name).read_bytes())
    (directory / "src/lib.rs").write_bytes(harness.with_name("canonical.rs").read_bytes())
    field = (directory / "src/field.rs").read_text()
    predicate = 'target_pointer_width = "32"'
    if field.count(predicate) != 3:
        raise SystemExit("Review the field backend selector")
    (directory / "src/alternate.rs").write_text(field.replace(predicate, f"not({predicate})"))
    run = subprocess.run(["cargo", "kani", "--lib", "--output-format", "terse"],
                         cwd=directory, text=True, timeout=900, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT)
    print(run.stdout, flush=True)
    if (directory / "Cargo.lock").read_bytes() != (root / "Cargo.lock").read_bytes():
        raise SystemExit("Kani changed the field wrapper dependency resolution")
    if (run.returncode or "2 successfully verified harnesses, 0 failures, 2 total" not in run.stdout
            or run.stdout.count("3 of 3 cover properties satisfied") != 2):
        raise SystemExit("Expected both canonical parsers and all boundary witnesses")
