// oops_handler — ported from main/oops_handler.h (55 L / 1770 B, md5 d25a34fcd378f333f06977558c324c54)
//                                        + main/oops_handler.cc (105 L / 3506 B, md5 45041f49afada0b48aeb4464ef1579fc)
//
// FACES LANDED (row 955):
//   OopsHandler class (h :27-:55 — the oops handler)
//     The C face has a constructor, destructor, handle_crash(), tinit(), set_current_message(),
//     tterm(), eternalize() methods, plus private fields (msg, type, header, header_len, data, data_len,
//     priv_data, priv_data_len). The Rust face is a placeholder struct with static method placeholders.
//
// DEVIATIONS (row 955):
//   - DAQ_Msg_h (h :47; cc :35, :57-:67) not landed — the C face has DAQ_Msg_h handles; the Rust face
//     uses *mut c_void placeholders.
//   - DAQ_MsgType (h :49) not landed — the C face has DAQ_MsgType enums; the Rust face uses u32 constants.
//   - SFDAQInstance (h :34; cc :57-:67) not fully landed — the C face has SFDAQInstance pointers; the
//     Rust face uses *mut c_void placeholders.
//   - DIOCTL_GetPrivDataLen (cc :62) not landed — the C face has DIOCTL_GetPrivDataLen structs; the Rust
//     face is a placeholder.

use std::os::raw::c_void;

/// The oops handler (h :27-:55 `class OopsHandler`)
/// cc :35-:105 — the implementation
/// The C face has a constructor, destructor, handle_crash(), tinit(), set_current_message(), tterm(),
/// eternalize() methods, plus private fields (msg, type, header, header_len, data, data_len, priv_data,
/// priv_data_len); the Rust face is a placeholder struct with static method placeholders.
pub struct OopsHandler;

impl OopsHandler {
    /// Handle crash (h :30 `static void handle_crash(int fd);`)
    pub fn handle_crash(_fd: i32) {
        // placeholder: the local_oops_handler is not yet ported
    }

    /// Thread init (h :35 `void tinit();`)
    pub fn tinit() {
        // placeholder: the local_oops_handler is not yet ported
    }

    /// Set current message (h :36 `void set_current_message(DAQ_Msg_h, snort::SFDAQInstance*);`)
    pub fn set_current_message() {
        // placeholder: the DAQ_Msg_h and SFDAQInstance are not yet ported
    }

    /// Thread term (h :37 `void tterm();`)
    pub fn tterm() {
        // placeholder: the local_oops_handler is not yet ported
    }

    /// Eternalize (h :40 `void eternalize(int fd);`)
    pub fn eternalize(_fd: i32) {
        // placeholder: the msg is not yet ported
    }
}