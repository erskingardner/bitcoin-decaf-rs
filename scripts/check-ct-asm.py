#!/usr/bin/env python3
"""Inspect compiled release assembly of secret selection and scalar reduction for branches."""
import os
import pathlib
import re
import subprocess
import sys

# Conditional control-flow branches per architecture prefix. Predicated single-cycle
# instructions (x86 cmov, AArch64 csel, Thumb-2 it+alu) are not branches.
BRANCH_PATTERNS = {
    "riscv32": (
        r"\t(beq|bne|blt|bge|bltu|bgeu|beqz|bnez|bgez|bltz|blez|bgtz|"
        r"bgt|ble|bgtu|bleu|c\.beqz|c\.bnez)\b"
    ),
    "thumbv7em": (
        r"\t(b(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)"
        r"(?:\.w|\.n)?|cbz|cbnz)\b"
    ),
    "aarch64": r"\t(b\.\w+|cbz|cbnz|tbz|tbnz)\b",
    "x86_64": (
        r"\t(j(?:e|ne|z|nz|g|ge|l|le|a|ae|b|be|na|nae|nb|nbe|ng|nge|nl|nle|"
        r"s|ns|o|no|p|np|pe|po|c|nc|cxz|ecxz|rcxz)|loop(?:e|ne|z|nz)?)\b"
    ),
}

# Exact demangled symbol names (with any compiler suffix stripped) that must appear
# out of line and contain zero conditional branches. Both `select` and `select_cached`
# are `#[inline(never)]` and inline `Fe::conditional_select`, so inspecting them also
# covers the inlined field/point selectors.
REQUIRED_EXACT_SYMBOLS = (
    "bitcoin_decaf::field::Fe::encode",
    "bitcoin_decaf::group::select",
    "bitcoin_decaf::group::select_cached",
    "bitcoin_decaf::point::Point::add_affine",
    "bitcoin_decaf::point::Point::add_cached",
    "bitcoin_decaf::point::Point::cached",
    "bitcoin_decaf::point::Point::encode",
    "bitcoin_decaf::scalar::reduce",
)

# Any standalone crate `ConditionallySelectable::conditional_select` symbol that is
# emitted out of line is also checked for zero conditional branches.
OPTIONAL_SELECT_RE = re.compile(
    r"^<bitcoin_decaf::.* as subtle::ConditionallySelectable>::conditional_select$"
)

SYMBOL_HEADER_RE = re.compile(
    r"^[0-9a-f]+ <(.*?)>:\n(.*?)(?=\n[0-9a-f]+ <|\Z)", re.MULTILINE | re.DOTALL
)
SYMBOL_SUFFIX_RE = re.compile(r"(?: \(\.llvm\.[^)]+\)|::h[0-9a-f]{16})+$")
INHERENT_METHOD_RE = re.compile(r"^<([^<> ]+)>::")


def normalize_symbol(name):
    name = SYMBOL_SUFFIX_RE.sub("", name.strip().lstrip("_"))
    return INHERENT_METHOD_RE.sub(r"\1::", name)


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


def analyze_disassembly(target, disasm):
    pattern = branch_pattern(target)
    found_required = set()
    checked_symbols = 0
    failures = []
    for match in SYMBOL_HEADER_RE.finditer(disasm):
        raw_name, body = match.group(1), match.group(2)
        base = normalize_symbol(raw_name)
        is_required = base in REQUIRED_EXACT_SYMBOLS
        is_optional = bool(OPTIONAL_SELECT_RE.match(base))
        if not (is_required or is_optional):
            continue
        if is_required:
            found_required.add(base)
        checked_symbols += 1
        branches = [line.strip() for line in body.splitlines() if pattern.search(line)]
        if branches:
            failures.append((raw_name, branches))

    missing = [req for req in REQUIRED_EXACT_SYMBOLS if req not in found_required]
    return checked_symbols, missing, failures


def self_test():
    def stub(name, body="\tret\n"):
        return f"00000000 <{name}>:\n       0: 00008067{body}"

    # Negative control 1: RISC-V branch alias (`bgez`) inside `group::select` must be caught.
    bad_alias = "".join(
        stub(name, "\tbgez\ta0, 0x8\n" if name == "bitcoin_decaf::group::select" else "\tret\n")
        for name in REQUIRED_EXACT_SYMBOLS
    )
    _, missing, failures = analyze_disassembly("riscv32imc-unknown-none-elf", bad_alias)
    assert not missing and len(failures) == 1, "negative control missed RISC-V bgez alias"

    # Negative control 2: `select_cached` must not satisfy `group::select`.
    missing_select = "".join(
        stub(name)
        for name in REQUIRED_EXACT_SYMBOLS
        if name != "bitcoin_decaf::group::select"
    )
    _, missing, failures = analyze_disassembly("riscv32imc-unknown-none-elf", missing_select)
    assert missing == ["bitcoin_decaf::group::select"] and not failures, (
        "negative control failed to detect missing group::select"
    )

    # Negative control 3: x86_64 alternate jump/loop mnemonics and repeated symbol suffixes.
    bad_x86 = "".join(
        [
            stub("bitcoin_decaf::field::Fe::encode", "\tloopne\t0x4\n"),
            stub("bitcoin_decaf::group::select::h0123456789abcdef (.llvm.1234)", "\tretq\n"),
            stub("bitcoin_decaf::group::select_cached", "\tretq\n"),
            stub("bitcoin_decaf::point::Point::add_affine", "\tretq\n"),
            stub("bitcoin_decaf::point::Point::add_cached", "\tretq\n"),
            stub("bitcoin_decaf::point::Point::cached", "\tretq\n"),
            stub("<bitcoin_decaf::point::Point>::encode", "\tjna\t0x24\n"),
            stub("bitcoin_decaf::scalar::reduce", "\tretq\n"),
            stub(
                "<bitcoin_decaf::field::Fe as subtle::ConditionallySelectable>::conditional_select::h0123456789abcdef (.llvm.5678)",
                "\tjrcxz\t0x44\n",
            ),
        ]
    )
    checked, missing, failures = analyze_disassembly("x86_64-unknown-linux-gnu", bad_x86)
    assert checked == len(REQUIRED_EXACT_SYMBOLS) + 1 and not missing and len(failures) == 3, (
        "negative control missed x86_64 jump/loop mnemonic or repeated suffix"
    )


def check_target(objdump, target, feature_args=()):
    label = f"{target} ({' '.join(feature_args)})" if feature_args else target
    subprocess.run(
        [
            "cargo",
            "build",
            "--locked",
            "--release",
            "--no-default-features",
            *feature_args,
            "--lib",
            "--target",
            target,
        ],
        check=True,
    )
    target_dir = pathlib.Path(os.environ.get("CARGO_TARGET_DIR", "target"))
    rlib = target_dir / target / "release" / "libbitcoin_decaf.rlib"
    cmd = [str(objdump), "-d", "--demangle"]
    if target.startswith("riscv32"):
        cmd.extend(["-M", "no-aliases"])
    cmd.append(str(rlib))
    out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
    checked, missing, failures = analyze_disassembly(target, out)
    errors = []
    if failures:
        errors.append(f"{label}: conditional branches found in constant-time functions:")
        for name, branches in failures:
            errors.append(f"  {name}:")
            errors.extend(f"    {branch}" for branch in branches)
    if missing:
        errors.append(f"{label}: missing expected symbols in disassembly: {missing}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"ok: {label} has 0 conditional branches across {checked} constant-time symbols")


def main():
    self_test()
    targets = sys.argv[1:] or [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-none",
        "thumbv7em-none-eabihf",
        "riscv32imc-unknown-none-elf",
    ]
    objdump = find_objdump()
    for target in targets:
        check_target(objdump, target)
        check_target(objdump, target, ("--features", "compact-tables"))


if __name__ == "__main__":
    main()
