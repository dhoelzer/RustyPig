//! A3.3c-vi twin — the free-function ParseError (ground log/messages.cc:123-135,
//! declared src/log/messages.h:51). The port models the variadic leg with the
//! house format+args precedent and the counter leg with the SAME PARSE_ERRORS
//! atomic log_errors.rs already owns, so get_parse_errors() observes the bump.

use snort3::log::log_errors::{get_parse_errors, parse_error, reset_parse_errors};
use snort3::utils::cfmt::Arg;

// PARSE_ERRORS is a PROCESS-GLOBAL atomic (log_errors.rs). `cargo test` runs
// each twin's #[test] fns on PARALLEL threads within one binary, so every test
// that reads the counter must hold a shared Mutex or the reset/read sequences
// race. This guard serializes them (std only — no new dep).
static COUNTER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());


/// messages.cc:123-135: ParseError bumps parse_errors.
#[test]
fn parse_error_increments_the_counter() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    let before = get_parse_errors();
    parse_error("oops %d", &[Arg::I(42)]);
    assert_eq!(get_parse_errors(), before + 1);
}

/// The format leg renders through the house cfmt (variadic stand-in).
#[test]
fn parse_error_formats_args() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    // No panic + counter bump is the observable contract; the stderr text is
    // the house eprintln! leg (not captured here). Exercise a %s + %d mix.
    let before = get_parse_errors();
    parse_error("unsupported '%s' field in protocols.fields\n", &[Arg::S(Some("bogus".into()))]);
    assert_eq!(get_parse_errors(), before + 1);
}

/// Multiple ParseErrors accumulate (ground parse_errors++ per call).
#[test]
fn parse_error_accumulates() {
    let _g = COUNTER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset_parse_errors();
    for _ in 0..5 {
        parse_error("err %s", &[Arg::S(Some("x".into()))]);
    }
    assert_eq!(get_parse_errors(), 5);
}
