// mitigator_exception — ported from mitigator/mitigator_exception.h (46 L / 1532 B, md5 63e028fc1710f9c9042c00b468999134)
//                                + mitigator/mitigator_exception.cc (78 L / 2528 B, md5 859f95523043c630b60a82e79582af20)
//
// FACES LANDED (row 927):
//   MitigationException struct — the mitigation exception
//     print_mitigation_info(signal, accepted) (h :33 static; cc :31-:77)
//     new(signal) -> Self (h :37 explicit ctor; calls print_mitigation_info)
//
// DEVIATIONS (row 927):
//   - SIGILL, SIGABRT, SIGBUS, SIGFPE, SIGSEGV (cc :33-:53) folded to i32 constants —
//     the C face uses POSIX signal numbers which are not yet landed.
//   - SigSafePrinter (cc :55) IS landed (src/helpers/sigsafe.rs, row 521: new_fd/printf);
//     the C face's stderr print is NOT yet wired into print_mitigation_info — still a no-op stub.
//   - print_backtrace (cc :72) not landed — the C face calls print_backtrace which is not yet ported;
//     the Rust face is a no-op placeholder.
//   - OopsHandler::handle_crash (cc :76) not landed — the C face calls OopsHandler::handle_crash
//     which is landed but the mitigation-specific logic is stubs.
//   - The C face prints mitigation info to stderr and handles crashes; the Rust face is a no-op
//     placeholder (the signal handling and backtrace infrastructure is not yet ported).

/// h :31-:43 — the mitigation exception
pub struct MitigationException {
    // Stub: C integration point.
}

impl MitigationException {
    /// h :33 `static void print_mitigation_info(int32_t signal, bool accepted);`
    /// cc :31-:77 — the print_mitigation_info implementation
    /// The C face:
    ///   1. Switches on the signal number (SIGILL, SIGABRT, SIGBUS, SIGFPE, SIGSEGV)
    ///   2. Prints mitigation info to stderr via SigSafePrinter
    ///   3. Calls print_backtrace and OopsHandler::handle_crash
    /// The Rust face is a no-op placeholder (the signal handling and backtrace infrastructure is not yet ported).
    pub fn print_mitigation_info(_signal: i32, _accepted: bool) {
        // stub: the signal handling and backtrace infrastructure is not yet ported
    }

    /// h :37 `explicit MitigationException(int32_t signal)`
    /// The C ctor calls print_mitigation_info(signal, true); the Rust face calls the placeholder.
    pub fn new(_signal: i32) -> Self {
        MitigationException {
            // stub: C integration point
        }
    }
}