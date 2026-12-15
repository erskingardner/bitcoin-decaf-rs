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
    ("schnorr", "let index = i as u64;", "let index = (i % 16) as u64;", "schnorr", "batch_coefficients_prevent_cancelling_errors"),
    ("schnorr", "let index = i as u64;", "let index = (i / 16 + 16 + i % 16) as u64;", "schnorr", "batch_coefficients_prevent_cancelling_errors"),
    ("schnorr", "let index = i as u64;", "let index = i as u8 as u64;", "schnorr", "batch_coefficients_prevent_cancelling_errors"),
    ("schnorr", "&[key, &index.to_le_bytes()]", "&[&index.to_le_bytes()]", "lib", "schnorr::tests::batch_equation_matches_python_reference"),
    # Keep the batch key's array type while truncating the hash to one byte.
    ("schnorr", "hash::finish::<64>(transcript)", "{ let mut key = [0; 64]; key[0] = hash::finish::<1>(transcript)[0]; key }", "lib", "schnorr::tests::batch_equation_matches_python_reference"),
    ("schnorr", "transcript.update(&seed);", "", "lib", "schnorr::tests::batch_equation_matches_python_reference"),
    ("schnorr", "self.sign_with_aux(msg, &aux)", "self.sign_with_aux(msg, &[0; 32])", "schnorr", "original_vectors"),
    ("schnorr", "pk.verify(msg, &sig)?;", "", "lib", "schnorr::tests::release_check_rejects_faulty_response"),
    ("multiparty", "terms.verify(&partial)?;", "", "lib", "multiparty::tests::release_check_rejects_faulty_partial"),
    ("multiparty", "&extra_len, extra, &[i]", "&extra_len, &[i]", "musig2", "python_transcript_with_hashed_tweaks_and_extra_nonce_salt"),
    ("multiparty", "self.context != context || ", "", "musig2", "rejects_wrong_key_nonce_message_slot_and_tweak"),
    ("multiparty", " || self.public != terms.nonce", "", "frost", "rejects_bad_participant_lists_and_session_substitution"),
    ("multiparty", "self.public != terms.nonce", "self.public.first != terms.nonce.first", "musig2", "rejects_wrong_key_nonce_message_slot_and_tweak"),
    ("multiparty", "self.public != terms.nonce", "self.public.second != terms.nonce.second", "musig2", "rejects_wrong_key_nonce_message_slot_and_tweak"),
    ("multiparty", "transcript.update(&partial.to_bytes());", "", "lib", "multiparty::tests::partial_batch_transcript_pins_responses_and_digest"),
    ("multiparty", "&[digest, &(i as u64).to_le_bytes()]", "&[&(i as u64).to_le_bytes()]", "lib", "multiparty::tests::partial_batch_transcript_pins_responses_and_digest"),
    ("musig2", "self.keys.check(index, key)?;", "", "musig2", "rejects_wrong_key_nonce_message_slot_and_tweak"),
    ("musig2", "(index as u64).to_le_bytes()", "(index as u8 as u64).to_le_bytes()", "musig2", "python_transcript_with_258_slots_and_no_tweak"),
    ("musig2", "&[&self.public.bytes, data]", "&[data]", "musig2", "python_transcript_with_hashed_tweaks_and_extra_nonce_salt"),
    ("musig2", "self.public = self.public.add_tweak_scalar(&tweak)?;\n        self.tweak += tweak;", "self.tweak += tweak;\n        self.public = self.public.add_tweak_scalar(&tweak)?;", "lib", "musig2::tests::failed_tweak_leaves_the_context_unchanged"),
    ("musig2", "nonces.len() != keys.keys.len()", "nonces.len() < keys.keys.len()", "musig2", "session_takes_exactly_one_nonce_pair_per_key"),
    ("musig2", "r = group::generator();", "r = group::generator().double();", "musig2", "cancelled_nonces_continue_with_the_generator_and_name_their_sender"),
    ("musig2", "list_hash != self.keys.list_hash || ", "", "lib", "musig2::tests::group_bound_prenonce_rejects_same_aggregate_key_from_different_list"),
    ("frost", "map(|&(id, _)| from_id(id))", "map(|&(id, _)| from_id(id & 255))", "frost", "sparse_multibyte_identifiers"),
    ("frost", "self.id.to_le_bytes()", "(self.id & 255).to_le_bytes()", "frost", "python_transcript_with_two_byte_count_and_identifiers"),
    ("frost", "&commitments, &id_bytes(id)", "&commitments, &id_bytes(id & 255)", "frost", "python_transcript_with_two_byte_count_and_identifiers"),
    ("frost", "h.update(&id_bytes(*id))", "h.update(&id_bytes(*id & 255))", "frost", "python_transcript_with_two_byte_count_and_identifiers"),
    ("frost", "n.to_le_bytes()", "(n & 255).to_le_bytes()", "frost", "python_transcript_with_two_byte_count_and_identifiers"),
    ("keys", "if bool::from(point.is_identity()) {\n            return Err(Error::InvalidPoint);\n        }\n        Ok(Self { point, bytes })", "Ok(Self { point, bytes })", "schnorr", "strict_wire_boundaries_and_signature_mutations"),
    ("ecdh", "keys.sort_unstable();", "keys.sort_unstable_by(|a, b| b.cmp(a));", "schnorr", "python_arithmetic"),
    ("scalar", "*hash::scalar(b\"Decaf448-Scalar/v1/random\", &[&*seed])", "*reduce(&seed)", "lib", "scalar::tests::random_conditions_raw_rng_bytes_through_shake256"),
    ("scalar", "input.try_into()", "input.get(..56).unwrap_or(input).try_into()", "schnorr", "strict_wire_boundaries_and_signature_mutations"),
    ("scalar", "if zero { Err(Error::ZeroScalar) } else { Ok(()) }", "Ok(())", "schnorr", "strict_wire_boundaries_and_signature_mutations"),
    ("group", "verify_nonzero_challenge(s, e, p, r)", "verify_nonzero_challenge(s, &-*e, p, r)", "lib", "group::tests::half_size_verification_matches_full_strauss_on_edges_and_random_cases"),
    ("group", "for r in (0..7).rev()", "for r in (1..7).rev()", "lib", "group::tests::three_multiplication_paths_agree"),
    ("group", "for col in (0..COMB_COLUMNS).rev() {\n        if col !=", "for col in (1..COMB_COLUMNS).rev() {\n        if col !=", "lib", "group::tests::three_multiplication_paths_agree", ("--all-features",)),
    ("hash", "0x87, 0x41, 0x69", "0x86, 0x41, 0x69", "lib", "hash::precomputed_tag_prefixes_match_shake256"),
    ("field", "bool::from(fe.encode().ct_eq(b)).then_some(fe)", "Some(fe)", "schnorr", "strict_wire_boundaries_and_signature_mutations"),
    ("point", "self.x.mul(&other.y).ct_eq(&self.y.mul(&other.x))", "self.x.mul(&other.y).square().ct_eq(&self.y.mul(&other.x).square())", "lib", "point::tests::equality_tells_a_point_from_its_negation"),
]


def run(directory, binary, name, features=("--no-default-features", "--features", "musig2,frost"), *, broken):
    target = ["--lib"] if binary == "lib" else ["--test", binary]
    command = ["cargo", "test", "--locked", "--release", *features, *target, name, "--", "--exact"]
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
    for selection in dict.fromkeys(case[3:] for case in cases):
        run(directory, *selection, broken=False)
    for module, pattern, replacement, binary, name, *features in cases:
        path = directory / "src" / f"{module}.rs"
        code = path.read_text()
        if code.count(pattern) != 1:
            raise SystemExit(f"Expected exactly one occurrence of {pattern} in {module}")
        path.write_text(code.replace(pattern, replacement))
        run(directory, binary, name, *features, broken=True)
        path.write_text(code)
        print(f"Detected {module} mutation with {name}", flush=True)
