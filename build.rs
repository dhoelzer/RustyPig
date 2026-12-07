// build.rs — row 58 (ips_pcre.cc). The FIRST row carrying a REAL linked
// native engine: PCRE2 8-bit. The ground links pcre2 (utils/snort_pcre.h
// :27-28 `#define PCRE2_CODE_UNIT_WIDTH 8` + `#include <pcre2.h>`).
//
// The crate is ZERO-DEP and has NO [lib] section; the native link seats
// ride build-script directives so a PLAIN `cargo test` (the full suite)
// resolves the `pcre2_*_8` symbols without any external RUSTFLAGS.
//
// Provisioned artifact: /opt/data/tools/pcre2-10.46/libpcre2-8.a (built
// from tag pcre2-10.46, PCRE2_BUILD_PCRE2_8=ON, 8-bit only, JIT OFF —
// the JIT=ON cmake build failed; see the row-58 substrate note). If the
// artifact is absent the link directives are skipped (the crate still
// compiles; only the FFI call sites would fail to link, matching the
// cite-only posture of the absent-lib rows).
fn main() {
    let dir = "/opt/data/tools/pcre2-10.46";
    if std::path::Path::new(dir).join("libpcre2-8.a").exists() {
        println!("cargo:rustc-link-search=native={}", dir);
        println!("cargo:rustc-link-lib=static=pcre2-8");
    }
}