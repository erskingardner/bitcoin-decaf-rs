"""Verify the production recoders, reach edge cases and reject faulty variants."""
from pathlib import Path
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
