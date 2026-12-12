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
PY
seconds="${1:-20}"
[[ "$seconds" =~ ^[1-9][0-9]*$ ]] || { echo "expected positive seconds" >&2; exit 2; }
if (( $# )); then shift; fi
if (( ! $# )); then set -- wire sign musig2 frost batch; fi
for target in "$@"; do
    cargo +nightly fuzz run "$target" -- -max_total_time="$seconds" -max_len=4096 -timeout=10
done
