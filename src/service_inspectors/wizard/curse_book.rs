// curse_book — ported from service_inspectors/wizard/curse_book.h (80 L / 2715 B, md5 e85f92814427a11a7a803d10ec44e523)
//                                        + service_inspectors/wizard/curse_book.cc (66 L / 2564 B, md5 441128e76951de81fa640cb553233bb1)
//
// FACES LANDED (row 947):
//   CurseBook class (h :58-:75 — the curse book)
//     The C face has add_curse() and get_curses() methods, plus a static curse_map vector and
//     static curse functions. The Rust face is a placeholder struct with static method placeholders.
//   CurseTracker class (h :34-:43 — the curse tracker)
//     The C face has DceTracker, MmsTracker, OpcuaTracker, S7commplusTracker, SocksTracker, SslTracker
//     fields. The Rust face is a placeholder struct.
//   CurseDetails struct (h :47-:54 — the curse details)
//     The C face has name, service, alg, is_tcp fields. The Rust face is a placeholder struct.
//
// DEVIATIONS (row 947):
//   - CurseTracker (h :34-:43) not landed — the C face has DceTracker, MmsTracker, OpcuaTracker,
//     S7commplusTracker, SocksTracker, SslTracker fields; the Rust face uses *mut c_void placeholders.
//   - CurseDetails (h :47-:54) not landed — the C face has name, service, alg, is_tcp fields; the Rust
//     face is a placeholder struct.
//   - curse_alg (h :45) not landed — the C face has a function pointer typedef; the Rust face uses
//     *mut c_void placeholders.

use std::os::raw::c_void;

/// The curse tracker (h :34-:43 `class CurseTracker`)
/// The C face has DceTracker, MmsTracker, OpcuaTracker, S7commplusTracker, SocksTracker, SslTracker
/// fields; the Rust face is a placeholder struct.
pub struct CurseTracker;

/// The curse details (h :47-:54 `struct CurseDetails`)
/// The C face has name, service, alg, is_tcp fields; the Rust face is a placeholder struct.
pub struct CurseDetails;

/// The curse book (h :58-:75 `class CurseBook`)
/// cc :29-:66 — the implementation
/// The C face has add_curse() and get_curses() methods, plus a static curse_map vector and
/// static curse functions; the Rust face is a placeholder struct with static method placeholders.
pub struct CurseBook;

impl CurseBook {
    /// Add a curse (h :61 `bool add_curse(const char* service);`)
    pub fn add_curse(_service: &str) -> bool {
        // placeholder: the curse_map is not yet ported
        false
    }

    /// Get the curses (h :62 `const std::vector<const CurseDetails*>& get_curses(bool tcp) const;`)
    pub fn get_curses(_tcp: bool) -> Vec<*const CurseDetails> {
        // placeholder: the curse_map is not yet ported
        Vec::new()
    }
}