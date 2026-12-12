#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -I - <<'PY'
import csv
from pathlib import Path
base = Path("fuzz/corpus")
for target in ("wire", "sign", "musig2", "frost", "batch"):
    (base / target).mkdir(parents=True, exist_ok=True)
with open("vectors/decaf448_schnorr_v1.csv") as f:
    for row in csv.DictReader(f):
        i = row["index"]
        pk, sig, msg, sk, aux = (bytes.fromhex(row[k]) for k in
            ("public key", "signature", "message", "secret key", "aux_rand"))
        for j, data in enumerate((pk, sig, pk + sig + msg)):
            (base / "wire" / f"case-{i}-{j}").write_bytes(data)
        if sk:
            (base / "sign" / f"case-{i}").write_bytes(sk + aux + msg)
            for name, header in (
                ("musig2", [int(i) * 5, int(i)]),
                ("frost", [3, int(i) % 4, 0x1f if int(i) % 2 else 0x15, int(i)]),
                ("batch", [int(i) * 2, int(i) % 4, int(i), 7]),
            ):
                (base / name / f"case-{i}").write_bytes(bytes(header) + msg)
# The sixteen values p + s just above the field prime p, which no decoder may reduce.
# Reduced, p + s would read as s, and s = 2, 6, 8 and 12 encode group elements, so a
# decoder that reduces would accept those four inputs.
for s in range(1, 17):
    (base / "wire" / f"above-p-{s}").write_bytes((2**448 - 2**224 - 1 + s).to_bytes(56, "little"))
# Errors of +1 and -1 on every pair of positions in a batch of thirteen, which
# cancel if the two positions share a coefficient.
for first in range(13):
    for second in range(first + 1, 13):
        (base / "batch" / f"pair-{first}-{second}").write_bytes(bytes([12, 3, first, second]))
PY
seconds="${1:-20}"
[[ "$seconds" =~ ^[1-9][0-9]*$ ]] || { echo "expected positive seconds" >&2; exit 2; }
if (( $# )); then shift; fi
if (( ! $# )); then set -- wire sign musig2 frost batch; fi
for target in "$@"; do
    cargo +nightly fuzz run "$target" -- -max_total_time="$seconds" -max_len=4096 -timeout=10
done
