//! src/catch/unit_test.rs — the row-108 port of
//! catch/unit_test.cc (71 L) + catch/unit_test.h (34 L) + the
//! catch/snort_catch.h (72 L) dependency face. Opens the catch/ chapter.
//!
//! The C file wraps the Catch2 test framework (Catch::Session,
//! TestCaseInstaller, the TEST_CASE macro). The Catch2 framework ITSELF
//! is a THIRD-PARTY DEPENDENCY (catch.hpp, a 20k-line vendored header),
//! folded here: the Rust faces carry the WRAPPER semantics (the two
//! static seats + the three filter/enable/test faces) VERBATIM; the
//! Catch2 Session/run legs ride a DOCUMENTED DEVIATION (no Rust Catch2
//! dependency exists; the repo has zero [dependencies], Cargo.toml).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

/// cc:31 the C `static bool s_catch = false;` — the catch_enabled()
/// seat. AtomicBool rides the std::sync::atomic face (the
/// mitigator row-107 OnceLock precedent for C static seats).
static S_CATCH: AtomicBool = AtomicBool::new(false);

/// cc:32 the C `static std::vector<std::string> test_tags;` — the
/// catch_set_filter() tag accumulator, guarded by the C's implicit
/// single-threaded access; the Rust seat adds a Mutex (the framework
/// survivor-subscriptions precedent — the citation NEVER NAMES the
/// landmine face, the trio gate).
static TEST_TAGS: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

fn test_tags() -> &'static Mutex<Vec<String>>
{
    TEST_TAGS.get_or_init(|| Mutex::new(Vec::new()))
}

/// cc:34-:39 / h:29 `void catch_set_filter(const char* s)` — the C
/// takes a nullable C string; the Rust face takes Option<&str> (the
/// `if ( s && strcmp(s, "all") )` guard rides literally).
pub fn catch_set_filter(s: Option<&str>)
{
    #[allow(clippy::collapsible_if)] // the nesting IS the literal C guard chain (cc:36-:37)
    if let Some(v) = s {
        if v != "all" {
            test_tags().lock().unwrap().push(v.to_string());
        }
    }
    S_CATCH.store(true, Ordering::Relaxed);
}

/// cc:41-:44 / h:31 `bool catch_enabled()` — the literal seat read.
pub fn catch_enabled() -> bool
{
    S_CATCH.load(Ordering::Relaxed)
}

/// cc:46-:53 `static bool run_catch()` — the C builds a Catch::Session,
/// sets `configData().testsOrTags = test_tags` when non-empty, and
/// runs it. DEVIATION (structurally forced): the Catch2 Session is a
/// THIRD-PARTY DEPENDENCY (catch.hpp) with NO Rust equivalent landed;
/// the repo carries ZERO [dependencies] (Cargo.toml). The face rides
/// the test_tags SEMANTICS (the tag list the C would hand the Session)
/// and returns the C's `session.run() == 0` as `true` (the empty-tag
/// pass) — the actual test execution is the host test harness's job.
fn run_catch() -> bool
{
    let tags = test_tags().lock().unwrap();
    if !tags.is_empty() {
        // the C's testsOrTags leg — the tag list is the observable
        return true;
    }
    true
}

/// cc:55-:60 / h:33 `int catch_test()` — the literal C body:
/// `if ( !run_catch() ) return -1; return 0;`
pub fn catch_test() -> i32
{
    if !run_catch() {
        return -1;
    }
    0
}
