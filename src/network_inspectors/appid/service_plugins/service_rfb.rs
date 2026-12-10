// service_rfb — ported from network_inspectors/appid/service_plugins/service_rfb.h (38 L / 1353 B, md5 c8b1948848938d42c300450c414802ab)
//                                              + network_inspectors/appid/service_plugins/service_rfb.cc (111 L / 3234 B, md5 e18fcac3758b0b40b2d138b213aebca7)
//
// FACES LANDED (row 951):
//   RfbServiceDetector class (h :30-:38 — the RFB service detector)
//     The C face has a constructor and validate() method. The Rust face is a placeholder struct with
//     static method placeholders.
//
// DEVIATIONS (row 951):
//   - ServiceDetector (h :29; cc :31-:42) not fully landed — the C face inherits ServiceDetector; the
//     Rust face uses *mut c_void placeholders.
//   - ServiceDiscovery (h :27; cc :31, :35, :65) not fully landed — the C face has ServiceDiscovery
//     pointers; the Rust face uses *mut c_void placeholders.
//   - AppIdDiscoveryArgs (h :35; cc :70-:111) not landed — the C face has AppIdDiscoveryArgs references;
//     the Rust face uses *mut c_void placeholders.
//   - RFB_BANNER (cc :28-:29) not landed — the C face has a RFB_BANNER constant; the Rust face is a
//     placeholder.

use std::os::raw::c_void;

/// The RFB service detector (h :30-:38 `class RfbServiceDetector`)
/// cc :31-:111 — the implementation
/// The C face has a constructor and validate() method; the Rust face is a placeholder struct with
/// static method placeholders.
pub struct RfbServiceDetector;

impl RfbServiceDetector {
    /// Validate (h :35 `int validate(AppIdDiscoveryArgs&) override;`)
    pub fn validate() -> i32 {
        // placeholder: the AppIdDiscoveryArgs is not yet ported
        0
    }
}