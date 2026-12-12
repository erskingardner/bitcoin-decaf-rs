"""Require the standalone test tools to exercise the library's locked dependency versions."""
from pathlib import Path
import tomllib

root = Path(__file__).resolve().parents[1]


def packages(path):
    return {(p["name"], p["version"], p.get("checksum")) for p in
            tomllib.loads(path.read_text())["package"]}


library = packages(root / "Cargo.lock")
for tool in ("ctgrind", "fuzz"):
    harness = packages(root / tool / "Cargo.lock")
    names = {p[0] for p in harness}
    common = {p[0] for p in library} & names
    mismatch = {p for p in library ^ harness if p[0] in common}
    if mismatch:
        raise SystemExit(f"{tool} dependency drift {sorted(mismatch)}")
    print(f"ok: {tool} matches {len(common)} shared package versions and checksums")
