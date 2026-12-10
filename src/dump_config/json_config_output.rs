//! json_config_output.h — JSON config output (row 986).
//!
//! Ground: json_config_output.h :20-:55 (56 L),
//! json_config_output.cc :1-:151 (151 L).
//!
//! JsonAllConfigOutput and JsonTopConfigOutput — JSON variants of ConfigOutput.

/// JsonAllConfigOutput (json_config_output.h :30-:42).
#[derive(Debug, Default)]
pub struct JsonAllConfigOutput {
    // file and json are un-landed (depend on std::fstream and JsonStream)
    _placeholder: *mut std::os::raw::c_void,
}

impl JsonAllConfigOutput {
    /// Create a new JSON all-config output (json_config_output.h :33).
    pub fn new(_file_name: Option<&str>) -> Self {
        Self {
            _placeholder: std::ptr::null_mut(),
        }
    }
}

/// JsonTopConfigOutput (json_config_output.h :44-:54).
#[derive(Debug, Default)]
pub struct JsonTopConfigOutput {
    // json is un-landed (depends on JsonStream)
    _placeholder: *mut std::os::raw::c_void,
}

impl JsonTopConfigOutput {
    /// Create a new JSON top-config output (json_config_output.h :47).
    pub fn new() -> Self {
        Self {
            _placeholder: std::ptr::null_mut(),
        }
    }
}
