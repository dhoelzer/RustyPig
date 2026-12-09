// tcp_state_machine - ported from stream/tcp/tcp_state_machine.cc (120 L)
// Original: 120 lines, md5: 03e03463f6ed2f5b84bdd6ef2aabd72a @ fe29cbe7403a
//
// StateMachine implementation.
//
// Deviations (documented):
// - ground uses base class; the Rust port uses a struct.
// - ground StateMachine (tcp_state_machine.h) ported separately.

use crate::stream::tcp::tcp_state_machine::StateMachine;

/// StateMachine::process - ground: tcp_state_machine.cc:35-50
pub fn tcp_state_machine_process(_obj: &mut StateMachine) {
    // ground :35-50: process logic
    // Rust: deferred to world shim
}
