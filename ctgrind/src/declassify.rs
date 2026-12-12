//! The library's `declassify` with the Memcheck request that the library cannot contain.
use crate::valgrind;
use core::panic::Location;
use std::sync::Mutex;

// The list of accepted places is the library's own.
#[path = "../../src/declassify.rs"]
mod library;
pub use library::Public;

// The entries by number, in the order of the list. The match stops compiling when the list has
// an entry that is not named here, and `main` fails unless a secret reaches every entry named.
macro_rules! entries {
    ($($entry:ident),*) => {
        pub const ENTRIES: &[u32] = &[$(Public::$entry as u32),*];
        const _: fn(Public) = |entry| match entry {
            $(Public::$entry)|* => {}
        };
    };
}
entries!(
    ScalarIsCanonical,
    ScalarIsZero,
    PointEncoding,
    PointRoundTrip,
    Response,
    PartialResponse,
    SharedPointIsIdentity,
    ShareMatchesPackage
);

/// Each call that has received a value memcheck held to be secret, with its entry of [`Public`].
static REACHED: Mutex<Vec<(u32, &Location)>> = Mutex::new(Vec::new());

#[track_caller]
pub fn declassify<T>(what: Public, value: &mut T) {
    let (start, len) = (core::ptr::from_mut(value).cast::<u8>(), size_of::<T>());
    if valgrind::any_undefined(start, len) {
        let call = (what as u32, Location::caller());
        let mut reached = REACHED.lock().unwrap();
        if !reached.contains(&call) {
            reached.push(call);
        }
    }
    valgrind::make_defined(start, len);
}

/// The calls that a secret has reached, in the order of the list.
pub fn reached() -> Vec<(u32, &'static Location<'static>)> {
    let mut calls = REACHED.lock().unwrap().clone();
    calls.sort_by_key(|(entry, _)| *entry);
    calls
}
