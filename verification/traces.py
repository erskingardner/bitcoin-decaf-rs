"""Check Tamarin's proof results and require counterexamples on broken models."""
from pathlib import Path
import re
import subprocess
import tempfile

source = Path(__file__).with_name("Nonce.spthy").read_text()
expected = {"can_sign", "can_retry", "consumed_once", "context_agreement", "nonce_secrecy", "key_secrecy"}


def prove(model, negative=None):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Nonce.spthy"
        path.write_text(model)
        option = "--prove=" + negative if negative else "--prove"
        run = subprocess.run(["tamarin-prover", option, "--quit-on-warning", str(path),
                              "+RTS", "-N2", "-RTS"], timeout=180, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    summary = run.stdout.partition("summary of summaries:")[2]
    results = dict(re.findall(r"^\s*(\w+) \((?:exists-trace|all-traces)\): (\w+)", summary, re.M))
    if (run.returncode or (negative and results.get(negative) != "falsified")
            or (not negative and results != dict.fromkeys(expected, "verified"))):
        raise SystemExit(run.stdout + "\nUnexpected Tamarin result")
    print(f"Counterexample confirmed for {negative}" if negative else summary.strip())


prove(source)
# A persistent resource permits replay. A context taken only from the wire
# allows signing a different message, slot, group, tweak or protocol.
prove(source.replace("Pending(", "!Pending("), "consumed_once")
prove(source.replace("Pending(~x,ctx,n,pair), In(<pk", "Pending(~x,original,n,pair), In(<pk"),
      "context_agreement")
# Recreating the same state after RNG rollback defeats linear ownership.
prove(source.replace("Fr(~seed), ", "").replace("~seed", "'replayed'"), "consumed_once")
