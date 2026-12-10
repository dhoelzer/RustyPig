// mms_module — ported from service_inspectors/mms/mms_module.h (70 L / 2073 B, md5 70d676859727bcf50193dff7c9ff8bf5)
//                                       + service_inspectors/mms/mms_module.cc (82 L / 2667 B, md5 cc45cc352c953832ceccfd5dec94b83d)
//
// FACES LANDED (row 952):
//   MmsModule class (h :42-:70 — the MMS module)
//     The C face has get_gid(), get_rules(), get_pegs(), get_counts(), get_profile(), get_usage(),
//     is_bindable() methods. The Rust face is a placeholder struct with static method placeholders.
//
// DEVIATIONS (row 952):
//   - Module (h :40; cc :40-:82) not fully landed — the C face inherits snort::Module; the Rust face
//     uses *mut c_void placeholders.
//   - mms_prof (h :41; cc :34-:35) not landed — the C face has a THREAD_LOCAL ProfileStats; the Rust
//     face uses *mut c_void placeholders.
//   - peg_names (cc :43-:51) not landed — the C face has a peg_names array; the Rust face is a
//     placeholder.
//   - Mms_rules (cc :65-:69) not landed — the C face has a Mms_rules array; the Rust face is a
//     placeholder.

use std::os::raw::c_void;

/// The MMS module (h :42-:70 `class MmsModule : public snort::Module`)
/// cc :37-:82 — the implementation
/// The C face has get_gid(), get_rules(), get_pegs(), get_counts(), get_profile(), get_usage(),
/// is_bindable() methods; the Rust face is a placeholder struct with static method placeholders.
pub struct MmsModule;

impl MmsModule {
    /// Get GID (h :46-:49 `unsigned get_gid() const override`)
    pub fn get_gid() -> u32 {
        152
    }

    /// Get rules (h :51 `const snort::RuleMap* get_rules() const override;`)
    pub fn get_rules() -> *const c_void {
        // placeholder: the Mms_rules is not yet ported
        std::ptr::null()
    }

    /// Get pegs (h :53 `const PegInfo* get_pegs() const override;`)
    pub fn get_pegs() -> *const c_void {
        // placeholder: the peg_names is not yet ported
        std::ptr::null()
    }

    /// Get counts (h :54 `PegCount* get_counts() const override;`)
    pub fn get_counts() -> *mut c_void {
        // placeholder: the mms_stats is not yet ported
        std::ptr::null_mut()
    }

    /// Get profile (h :56-:59 `snort::ProfileStats* get_profile() const override`)
    pub fn get_profile() -> *mut c_void {
        // placeholder: the mms_prof is not yet ported
        std::ptr::null_mut()
    }

    /// Get usage (h :61-:64 `Usage get_usage() const override`)
    pub fn get_usage() -> i32 {
        // placeholder: the Usage enum is not yet ported
        0
    }

    /// Is bindable (h :66-:69 `bool is_bindable() const override`)
    pub fn is_bindable() -> bool {
        true
    }
}