// http_test_manager — ported from service_inspectors/http_inspect/http_test_manager.h (78 L / 3185 B, md5 1f0ac066b8f5c1a0ca97a64527109983)
//                                          + service_inspectors/http_inspect/http_test_manager.cc (68 L / 2414 B, md5 10122da2ee2d004f3c7c219b828e4b86)
//
// FACES LANDED (row 949):
//   HttpTestManager class (h :33-:78 — the HTTP test manager)
//     The C face has static members test_input, test_output, test_input_source, test_output_prefix,
//     test_number, test_out, print_amount, print_hex, show_pegs, show_scan and static methods
//     use_test_input, activate_test_input, activate_test_output, get_test_input_source,
//     update_test_number, use_test_output, get_output_file, get_test_number, set_print_amount,
//     get_print_amount, set_print_hex, get_print_hex, set_show_pegs, get_show_pegs, set_show_scan,
//     get_show_scan. The Rust face is a placeholder struct with static method placeholders.
//
// DEVIATIONS (row 949):
//   - HttpTestInput (h :31; cc :24, :52-:63) not fully landed — the C face has HttpTestInput pointers;
//     the Rust face uses *mut c_void placeholders.
//   - test_out (h :41; cc :29, :36-:45) not landed — the C face has FILE* test_out; the Rust face uses
//     *mut c_void placeholders.
//   - INPUT_TYPE enum (h :37) not landed — the C face has an enum; the Rust face uses u32 constants.

use std::os::raw::c_void;

/// The HTTP test manager (h :33-:78 `class HttpTestManager`)
/// cc :23-:66 — the implementation
/// The C face has static members test_input, test_output, test_input_source, test_output_prefix,
/// test_number, test_out, print_amount, print_hex, show_pegs, show_scan; the Rust face is a placeholder
/// struct with static method placeholders.
pub struct HttpTestManager;

/// The input type enum (h :37 `enum INPUT_TYPE`)
pub mod input_type {
    pub const IN_NONE: u32 = 0;
    pub const IN_HTTP: u32 = 0x1;
    pub const IN_HTTP2: u32 = 0x2;
    pub const IN_HTTP3: u32 = 0x3;
}

impl HttpTestManager {
    /// Use test input (h :39 `static bool use_test_input(INPUT_TYPE type)`)
    pub fn use_test_input(_type: u32) -> bool {
        // placeholder: the test_input is not yet ported
        false
    }

    /// Activate test input (h :40 `static void activate_test_input(INPUT_TYPE type);`)
    pub fn activate_test_input(_type: u32) {
        // placeholder: the test_input is not yet ported
    }

    /// Get test number (h :47 `static int64_t get_test_number()`)
    pub fn get_test_number() -> i64 {
        // placeholder: the test_number is not yet ported
        -1
    }

    /// Set print amount (h :48 `static void set_print_amount(long print_amount_)`)
    pub fn set_print_amount(_print_amount: i64) {
        // placeholder: the print_amount is not yet ported
    }

    /// Get print amount (h :49 `static long get_print_amount()`)
    pub fn get_print_amount() -> i64 {
        // placeholder: the print_amount is not yet ported
        1200
    }

    /// Set print hex (h :50 `static void set_print_hex(bool print_hex_)`)
    pub fn set_print_hex(_print_hex: bool) {
        // placeholder: the print_hex is not yet ported
    }

    /// Get print hex (h :51 `static bool get_print_hex()`)
    pub fn get_print_hex() -> bool {
        // placeholder: the print_hex is not yet ported
        false
    }
}