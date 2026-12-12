"""Ensure security-sensitive regressions really fail named Rust tests, in a copy."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
# Each entry changes precisely one site. A build failure or zero matching tests
# is an error, and never counts as detecting a mutation.
cases = [
    ("schnorr", "(pass * 4 + i) as u64", "i as u64", "schnorr", "batch_coefficients_prevent_cancelling_errors"),
    ("schnorr", "(pass * 4 + i) as u64", "(pass + 4 + i) as u64", "schnorr", "batch_coefficients_prevent_cancelling_errors"),
    ("schnorr", "&[&key, &index.to_le_bytes()]", "&[&index.to_le_bytes()]", "lib", "schnorr::tests::batch_equation_matches_python_reference"),
    ("schnorr", "hash::finish::<64>(transcript)", "hash::finish::<1>(transcript)", "lib", "schnorr::tests::batch_equation_matches_python_reference"),
    ("schnorr", "transcript.update(&seed);", "", "lib", "schnorr::tests::batch_equation_matches_python_reference"),
    ("schnorr", "self.sign_with_aux(msg, &aux)", "self.sign_with_aux(msg, &[0; 32])", "schnorr", "original_vectors"),
    ("schnorr", "pk.verify(msg, &sig)?;", "", "lib", "schnorr::tests::release_check_rejects_faulty_response"),
    ("multiparty", "terms.verify(&partial)?;", "", "lib", "multiparty::tests::release_check_rejects_faulty_partial"),
    ("multiparty", "self.context != context || ", "", "musig2", "rejects_wrong_key_nonce_message_slot_and_tweak"),
    ("multiparty", " || self.public != terms.nonce", "", "frost", "rejects_bad_participant_lists_and_session_substitution"),
    ("musig2", "self.keys.check(index, key)?;", "", "musig2", "rejects_wrong_key_nonce_message_slot_and_tweak"),
    ("frost", "0..=n", "0..n", "frost", "rejects_identity_share_even_outside_signing_subset"),
    ("frost", ".min(point.neg().encode())", "", "frost", "rejects_shares_equal_up_to_sign_to_each_other_or_group_key"),
    ("frost", "let x = from_id(id);\n    let mut numerator", "let x = from_id(id & 255);\n    let mut numerator", "frost", "sparse_multibyte_identifiers"),
]


def run(directory, binary, name, broken):
    target = ["--lib"] if binary == "lib" else ["--test", binary]
    command = ["cargo", "test", "--locked", "--release", "--all-features", *target, name, "--", "--exact"]
    run = subprocess.run(command, cwd=directory, text=True, timeout=300,
                         env={**os.environ, "CARGO_TARGET_DIR": str(directory / "target")},
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    expected = "FAILED" if broken else "ok"
    if (run.returncode != (101 if broken else 0)
            or f"test {name} ... {expected}" not in run.stdout
            or "running 1 test" not in run.stdout):
        raise SystemExit(f"Unexpected result for {name} (mutation={broken})\n{run.stdout}")


with tempfile.TemporaryDirectory() as tmp:
    directory = Path(tmp)
    for filename in ["Cargo.toml", "Cargo.lock"]:
        shutil.copy2(root / filename, directory)
    for folder in ["src", "tests", "vectors", "examples"]:
        shutil.copytree(root / folder, directory / folder)
    for binary, name in dict.fromkeys(case[-2:] for case in cases):
        run(directory, binary, name, False)
    for module, pattern, replacement, binary, name in cases:
        path = directory / "src" / f"{module}.rs"
        code = path.read_text()
        if code.count(pattern) != 1:
            raise SystemExit(f"Expected exactly one occurrence of {pattern} in {module}")
        path.write_text(code.replace(pattern, replacement))
        run(directory, binary, name, True)
        path.write_text(code)
        print(f"Detected {module} mutation with {name}", flush=True)
