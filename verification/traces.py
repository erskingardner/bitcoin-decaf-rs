"""Require Tamarin's verdict on every lemma, in the model and in weakened copies of it."""
from pathlib import Path
import re
import subprocess
import tempfile

source = Path(__file__).with_name("Nonce.spthy").read_text()
lemmas = ("can_sign", "can_retry", "consumed_once", "context_agreement", "one_response")
# A pair that answers again is used twice and puts a second response on the network.
reuse = {"consumed_once", "one_response"}


def prove(name, model, falsified=()):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Nonce.spthy"
        path.write_text(model)
        run = subprocess.run(["tamarin-prover", "--prove", "--quit-on-warning", str(path),
                              "+RTS", "-N2", "-RTS"], timeout=180, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    summary = run.stdout.partition("summary of summaries:")[2]
    results = dict(re.findall(r"^\s*(\w+) \((?:exists-trace|all-traces)\): (\w+)", summary, re.M))
    expected = {lemma: "falsified" if lemma in falsified else "verified" for lemma in lemmas}
    if run.returncode or results != expected:
        raise SystemExit(run.stdout + f"\nUnexpected Tamarin result for {name}")
    print(name + "".join(f"\n  {lemma}: {verdict}" for lemma, verdict in results.items()))


prove("Model", source)
# A persistent resource permits replay. A context taken only from the wire
# allows signing a different message, slot, group, tweak or protocol.
prove("Replayable pending state", source.replace("Pending(", "!Pending("), reuse)
prove("Dropped context check",
      source.replace("Pending(~x,ctx,n,pair), In(<pk", "Pending(~x,original,n,pair), In(<pk"),
      {"context_agreement"})
# Recreating the same state after RNG rollback defeats linear ownership, and a retry repeats the pair.
prove("Repeated entropy", source.replace("Fr(~seed), ", "").replace("~seed", "'replayed'"),
      reuse | {"can_retry"})
