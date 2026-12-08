//! Row 99 — port of snort3 `helpers/markup.cc` (83 L / 2167 B,
//! md5 `4affa6b15c773ddcc269bb41c8b1c466`) + `helpers/markup.h`
//! (46 L / 1619 B, md5 `4a627467e4b6f474e202ca48e52993b6`) — ONE module
//! for the `.cc`+`.h` pair; C names VERBATIM (the misc9 :461
//! naming-landmine law): `Markup`, `hn` (file-scope const),
//! `asciidoc_chars`.
//!
//! The ascii-doc markup home: a static enable flag plus static accessors
//! (`head`/`item`/`emphasis_on`/`emphasis_off`/`emphasis`/`escape`) that
//! decorate console output when enabled. Every face is a static method
//! over the single `enabled` flag (h:42 / cc:30), so the Rust home is
//! ONE `thread_local!` cell — the C faces are process-static (cc:30
//! `bool Markup::enabled = false;`) and the port threads that state
//! through the per-thread seat WITHOUT changing any observable face.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 99):
//! - C overload pairs (h:38-:39): `escape(const char* const)` (cc:66-:68)
//!   and `escape(const std::string&)` (cc:69-:82) collapse onto ONE Rust
//!   face `Markup::escape(&str)` (the C char* overload is a pure
//!   `string(c)` conversion then tail-call, cc:67). Overload-split law.
//! - C++ function-local `static string m` reuse buffers (cc:58 emphasis,
//!   cc:71 escape): Rust cannot share a mutable static without unsafe,
//!   so each accessor mints its OWN String. The reuse buffer is an
//!   ALLOCATION-FREQUENCY detail only — the returned CONTENT is
//!   byte-identical — recorded per the no-special-case law.
//! - h:37 `head(unsigned level = 1)` default argument rides a Rust
//!   `Option`-less two-face shape: `head(level)` keeps the C default at
//!   the call site (`head(1)` is the C default posture).
//! - The `enabled` static (h:42 / cc:30) rides a `thread_local!` AtomicBool
//!   seat (`ENABLED`) with the C initializer `false` (cc:30).

use std::cell::Cell;

thread_local! {
    /// h:42 / cc:30 `bool Markup::enabled = false;` — the markup enable
    /// flag; the C face is process-static, the port threads the state
    /// through the per-thread seat.
    static ENABLED: Cell<bool> = const { Cell::new(false) };
}

/// cc:35 `const char hn[] = "========== ";` — the head ruler.
const HN: &[u8] = b"========== ";

/// h:27-:43 `class Markup` — the ascii-doc markup home.
pub struct Markup;

impl Markup {
    /// h:30 / cc:32-:34 `static void enable(bool = true)` — the default
    /// argument `true` (h:30) rides the two-face shape; the C face takes
    /// an explicit bool.
    pub fn enable(e: bool) {
        ENABLED.with(|c| c.set(e));
    }

    /// h:32 / cc:37-:45 `static const char* head(unsigned level = 1)` —
    /// the level-clamped ruler slice; `level >= max` clamps to `max - 1`
    /// (cc:41-:42) and the disabled posture returns the empty slice
    /// (cc:44).
    pub fn head(level: u32) -> &'static str {
        let max = HN.len();
        let level = if level as usize >= max {
            (max - 1) as u32
        } else {
            level
        };
        let on = ENABLED.with(|c| c.get());
        if on {
            // cc:44 `hn+max-level-1` — the tail slice of the ruler.
            let start = max - level as usize - 1;
            // HN is a pure-ASCII const literal; the slice is ASCII.
            std::str::from_utf8(&HN[start..]).unwrap()
        } else {
            ""
        }
    }

    /// h:33 / cc:47-:48 `static const char* item()` — the enabled list
    /// marker `"* "`, else empty.
    pub fn item() -> &'static str {
        let on = ENABLED.with(|c| c.get());
        if on {
            "* "
        } else {
            ""
        }
    }

    /// h:35 / cc:50-:52 `static const char* emphasis_on()` — the enabled
    /// emphasis marker `"*"`, else empty.
    pub fn emphasis_on() -> &'static str {
        let on = ENABLED.with(|c| c.get());
        if on {
            "*"
        } else {
            ""
        }
    }

    /// h:36 / cc:53-:55 `static const char* emphasis_off()` — the enabled
    /// emphasis marker `"*"`, else empty (the C face returns the SAME
    /// marker on/off).
    pub fn emphasis_off() -> &'static str {
        let on = ENABLED.with(|c| c.get());
        if on {
            "*"
        } else {
            ""
        }
    }

    /// h:37 / cc:56-:64 `static const std::string& emphasis(const
    /// std::string&)` — wrap `s` in `emphasis_on` + `emphasis_off`. The
    /// C reuse buffer (cc:58) is not shared (deviation above); the
    /// returned content is byte-identical.
    pub fn emphasis(s: &str) -> String {
        let mut m = String::new();
        m.push_str(Self::emphasis_on());
        m.push_str(s);
        m.push_str(Self::emphasis_off());
        m
    }

    /// h:38-:39 / cc:66-:82 `static const std::string& escape(...)` —
    /// the TWO C overloads collapse onto this ONE face (deviation above;
    /// the char* overload cc:66-:68 is a pure `string(c)` conversion then
    /// tail-call). When enabled AND `s` contains any asciidoc char
    /// (cc:74 `+*<>[]^'`), the result is backtick-quoted (cc:76-:80).
    pub fn escape(s: &str) -> String {
        // cc:71-:72 `static string m; m = s;`
        let mut m = s.to_string();

        // cc:74 `const char* const asciidoc_chars = "+*<>[]^'";`
        const ASCIIDOC_CHARS: &[u8] = b"+*<>[]^'";

        // cc:76-:80 `if (enabled and (m.find_first_of(...) != npos))`
        // backtick-quote both ends.
        let on = ENABLED.with(|c| c.get());
        if on && m.bytes().any(|b| ASCIIDOC_CHARS.contains(&b)) {
            m.insert(0, '`');
            m.push('`');
        }
        m
    }
}