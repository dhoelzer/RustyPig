// timersub.rs — Phase 1, Step 21 (row 1047).
// Ground: time/timersub.h 36 L / 1674 B / md5 364d32e6bcc3e70ad688436e5648d83d.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

/// Timer subtraction macro (ground: TIMERSUB).
/// Subtracts time b from time a, storing the result in result.
/// Note: This is a stub — the ground uses a C macro.
#[macro_export]
macro_rules! timersub {
    ($a:expr, $b:expr, $result:expr) => {{
        let result = $result;
        result.tv_sec = $a.tv_sec - $b.tv_sec;
        result.tv_usec = $a.tv_usec - $b.tv_usec;
        if result.tv_usec < 0 {
            result.tv_sec -= 1;
            result.tv_usec += 1000000;
        }
    }};
}
