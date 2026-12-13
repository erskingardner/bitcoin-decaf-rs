#!/usr/bin/env python3
"""Inspect compiled release assembly of secret selection and scalar reduction for branches."""
import pathlib
import re
import subprocess
import sys

# Conditional control-flow branches per architecture prefix. Predicated single-cycle
# instructions (x86 cmov, AArch64 csel, Thumb-2 it+alu) are not branches.
BRANCH_PATTERNS = {
    "riscv32": r"\t(beq|bne|blt|bge|bltu|bgeu|beqz|bnez|c\.beqz|c\.bnez)\b",
    "thumbv7em": r"\t(b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(?:\.w|\.n)?|cbz|cbnz)\b",
    "aarch64": r"\t(b\.\w+|cbz|cbnz|tbz|tbnz)\b",
    "x86_64": r"\t(j(?:e|ne|z|nz|g|ge|l|le|a|ae|b|be|s|ns|o|no|p|np|c|nc))\b",
}

REQUIRED_SYMBOLS = (
    "bitcoin_decaf::group::select",
    "bitcoin_decaf::group::select_cached",
    "bitcoin_decaf::scalar::reduce",
    "bitcoin_decaf::scalar::nonzero",
    "ConditionallySelectable>::conditional_select",
)


def find_objdump():
    sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
    matches = list(pathlib.Path(sysroot).rglob("llvm-objdump"))
    if not matches:
        raise SystemExit("llvm-objdump not found; install the rustup llvm-tools component")
    return matches[0]


def branch_pattern(target):
    for prefix, pattern in BRANCH_PATTERNS.items():
        if target.startswith(prefix):
            return re.compile(pattern)
    raise SystemExit(f"Unsupported target architecture for CT assembly check: {target}")


def check_target(objdump, target):
    subprocess.run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "--no-default-features",
            "--lib",
            "--target",
            target,
        ],
        check=True,
    )
    rlib = pathlib.Path("target") / target / "release" / "libbitcoin_decaf.rlib"
    out = subprocess.check_output(
        [str(objdump), "-d", "--demangle", str(rlib)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    pattern = branch_pattern(target)
    found = set()
    failures = []
    for match in re.finditer(
        r"^[0-9a-f]+ <(.*?)>:\n(.*?)(?=\n[0-9a-f]+ <|\Z)", out, re.MULTILINE | re.DOTALL
    ):
        name, body = match.group(1), match.group(2)
        if "vartime" in name or "crypto_bigint" in name:
            continue
        matched = [req for req in REQUIRED_SYMBOLS if req in name]
        if not matched:
            continue
        found.update(matched)
        branches = [line.strip() for line in body.splitlines() if pattern.search(line)]
        if branches:
            failures.append((name, branches))

    missing = [req for req in REQUIRED_SYMBOLS if req not in found]
    if missing:
        raise SystemExit(f"{target}: missing expected symbols in disassembly: {missing}")
    if failures:
        lines = [f"{target}: conditional branches found in constant-time functions:"]
        for name, branches in failures:
            lines.append(f"  {name}:")
            lines.extend(f"    {branch}" for branch in branches)
        raise SystemExit("\n".join(lines))
    print(f"ok: {target} has 0 conditional branches in {len(found)} constant-time symbol groups")


def main():
    targets = sys.argv[1:] or [
        "aarch64-unknown-none",
        "thumbv7em-none-eabihf",
        "riscv32imc-unknown-none-elf",
    ]
    objdump = find_objdump()
    for target in targets:
        check_target(objdump, target)


if __name__ == "__main__":
    main()
