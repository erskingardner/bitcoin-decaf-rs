"""Build the Lean package and reject missing results or extra axioms."""
from pathlib import Path
import re
import subprocess
import tempfile

directory = Path(__file__).with_name("lean").resolve()
expected = set("""
    schnorr response musig weight_nonzero weight_basis reconstruct frost public_zero
    batch batch_single_error batch_unique_weight binding verification_share agreement tweaks
    decode denominators addition extended double projective_add projective_double round_trip
    evenRoot_sq evenRoot_unique inverse_sqrt wide prime_round_trip
    carries comb_columns horner_sum fixed_base
""".split())
allowed = {"propext", "Classical.choice", "Quot.sound"}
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
checked = set()
for name, axioms in re.findall(r"'Decaf\.(\w+)' depends on axioms: \[([^\]]*)\]", output):
    extra = {a.strip() for a in axioms.split(",") if a.strip()} - allowed
    if extra:
        raise SystemExit(f"Unexpected axioms in {name}: {extra}")
    checked.add(name)
checked.update(re.findall(r"'Decaf\.(\w+)' does not depend on any axioms", output))
if checked != expected:
    raise SystemExit(f"Missing proof checks: {expected - checked}\n{output}")
print(f"Verified the axioms of {len(checked)} theorems")
