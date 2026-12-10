// user_data_map — ported from network_inspectors/appid/user_data_map.h (54 L / 2172 B, md5 7295b56043d4291221415a8c06beb2be)
//                                        + network_inspectors/appid/user_data_map.cc (95 L / 3008 B, md5 321d794ab4be35efa66fa96e05404bd6)
//
// FACES LANDED (row 950):
//   UserDataMap class (h :38-:54 — the user data map)
//     The C face has add_user_data(), get_user_data_value_str(), set_configuration_completed() methods,
//     plus a private user_data_maps field. The Rust face is a placeholder struct with static method
//     placeholders.
//
// DEVIATIONS (row 950):
//   - UserDataMaps typedef (h :36-:37) not landed — the C face uses unordered_map; the Rust face uses
//     *mut c_void placeholders.
//   - APPID_LOG (cc :36, :52, :61) not landed — the C face uses APPID_LOG macro; the Rust face is a
//     placeholder.
//   - configuration_completed (cc :25) not landed — the C face has a THREAD_LOCAL bool; the Rust face
//     uses *mut c_void placeholders.
//   - snort::get_thread_type() (cc :34) not landed — the C face checks thread type; the Rust face is a
//     placeholder.

use std::os::raw::c_void;

/// The user data map (h :38-:54 `class UserDataMap`)
/// cc :27-:95 — the implementation
/// The C face has add_user_data(), get_user_data_value_str(), set_configuration_completed() methods,
/// plus a private user_data_maps field; the Rust face is a placeholder struct with static method
/// placeholders.
pub struct UserDataMap;

impl UserDataMap {
    /// Add user data (h :42-:43 `bool add_user_data(const std::string& table, const std::string& key, const std::string& item, bool override_existing = false);`)
    pub fn add_user_data(_table: &str, _key: &str, _item: &str, _override_existing: bool) -> bool {
        // placeholder: the user_data_maps is not yet ported
        false
    }

    /// Get user data value (h :44 `const char* get_user_data_value_str(const std::string& table, const std::string& key);`)
    pub fn get_user_data_value_str(_table: &str, _key: &str) -> *const std::os::raw::c_char {
        // placeholder: the user_data_maps is not yet ported
        std::ptr::null()
    }

    /// Set configuration completed (h :46 `static void set_configuration_completed(bool completed);`)
    pub fn set_configuration_completed(_completed: bool) {
        // placeholder: the configuration_completed is not yet ported
    }
}