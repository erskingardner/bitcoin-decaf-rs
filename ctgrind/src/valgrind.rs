// Valgrind client requests adapted from big-bitcoin-curves. See docs/PROVENANCE.md.

/// `VG_USERREQ__RUNNING_ON_VALGRIND`.
const RUNNING_ON_VALGRIND: usize = 0x1001;
/// `VG_USERREQ__COUNT_ERRORS`.
const COUNT_ERRORS: usize = 0x1201;
/// `VG_USERREQ__MAKE_MEM_UNDEFINED` (memcheck tool base `'M','C'`, request 1).
const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
/// `VG_USERREQ__MAKE_MEM_DEFINED` (memcheck tool base `'M','C'`, request 2).
const MAKE_MEM_DEFINED: usize = 0x4d43_0002;
/// `VG_USERREQ__GET_VBITS` (memcheck tool base `'M','C'`, request 8).
const GET_VBITS: usize = 0x4d43_0008;

/// `VALGRIND_DO_CLIENT_REQUEST_EXPR` for x86_64: `%rdx = client_request(%rax)`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[inline(always)]
fn client_request(default: usize, args: &[usize; 6]) -> usize {
    let mut result = default;
    // SAFETY: outside Valgrind the sequence is a no-op (`rdi` is rotated by 128 bits in
    // total and `rbx` is exchanged with itself); under Valgrind it is replaced by the
    // request, which reads the six words behind `rax` and writes only `rdx`. The block is
    // not marked `nomem`, so the compiler assumes it may touch any exposed memory.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") result,
            options(nostack),
        );
    }
    result
}

/// `VALGRIND_DO_CLIENT_REQUEST_EXPR` for AArch64: `x3 = client_request(x4)`.
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[inline(always)]
fn client_request(default: usize, args: &[usize; 6]) -> usize {
    let mut result = default;
    // SAFETY: outside Valgrind the sequence is a no-op (`x12` is rotated by 128 bits in
    // total and `x10` is OR-ed with itself); under Valgrind it is replaced by the
    // request, which reads the six words behind `x4` and writes only `x3`. The block is
    // not marked `nomem`, so the compiler assumes it may touch any exposed memory.
    unsafe {
        core::arch::asm!(
            "ror x12, x12, #3",
            "ror x12, x12, #13",
            "ror x12, x12, #51",
            "ror x12, x12, #61",
            "orr x10, x10, x10",
            in("x4") args.as_ptr(),
            inout("x3") result,
            options(nostack),
        );
    }
    result
}

/// Platforms without a client-request sequence here: never "running on Valgrind".
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[inline(always)]
fn client_request(default: usize, _args: &[usize; 6]) -> usize {
    default
}

/// `RUNNING_ON_VALGRIND`.
pub fn is_running() -> bool {
    client_request(0, &[RUNNING_ON_VALGRIND, 0, 0, 0, 0, 0]) != 0
}

/// `VALGRIND_COUNT_ERRORS`: every error occurrence so far, duplicates included.
pub fn error_count() -> usize {
    client_request(0, &[COUNT_ERRORS, 0, 0, 0, 0, 0])
}

/// `VALGRIND_MAKE_MEM_UNDEFINED` over `len` bytes at `ptr`.
pub fn make_undefined(ptr: *mut u8, len: usize) {
    client_request(0, &[MAKE_MEM_UNDEFINED, ptr as usize, len, 0, 0, 0]);
}

/// `VALGRIND_MAKE_MEM_DEFINED` over `len` bytes at `ptr`.
pub fn make_defined(ptr: *mut u8, len: usize) {
    client_request(0, &[MAKE_MEM_DEFINED, ptr as usize, len, 0, 0, 0]);
}

/// `VALGRIND_GET_VBITS`: whether any bit of the `len` bytes at `ptr` is undefined.
///
/// `VALGRIND_CHECK_MEM_IS_DEFINED` would answer the same question, but it reports an error for
/// every undefined value, and the flows count errors.
pub fn any_undefined(ptr: *const u8, len: usize) -> bool {
    let mut vbits = vec![0u8; len];
    let copied = client_request(
        0,
        &[
            GET_VBITS,
            ptr as usize,
            vbits.as_mut_ptr() as usize,
            len,
            0,
            0,
        ],
    );
    assert_eq!(copied, 1, "memcheck did not return validity bits");
    vbits.iter().any(|&bits| bits != 0)
}
