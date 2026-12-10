// pattern_match_data.rs — Phase 1, Step 13 (row 1039).
// Ground: detection/pattern_match_data.h 166 L / 4864 B / md5 455e984c04d3d2121ab7b5904f9f1f6f.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// struct PmdLastCheck; // un-landed

/// Pattern match data (ground: PatternMatchData).
pub struct PatternMatchData {
    pub last_check: *mut c_void, // PmdLastCheck*
    pub sticky_buf: *const i8,   // const char*
    pub pattern_buf: *const i8,  // const char*
    pub pattern_size: u32,
    pub offset: i32,
    pub depth: u32,
    pub flags: u16,
    pub mpse_flags: u16,
    pub fp_offset: u16,
    pub fp_length: u16,
}

impl PatternMatchData {
    pub fn new() -> Self {
        Self {
            last_check: std::ptr::null_mut(),
            sticky_buf: std::ptr::null(),
            pattern_buf: std::ptr::null(),
            pattern_size: 0,
            offset: 0,
            depth: 0,
            flags: 0,
            mpse_flags: 0,
            fp_offset: 0,
            fp_length: 0,
        }
    }

    pub fn is_unbounded(&self) -> bool {
        self.depth == 0
    }

    pub fn set_fast_pattern(&mut self) {
        self.flags |= 0x10; // FAST_PAT
    }

    pub fn set_negated(&mut self) {
        self.flags |= 0x01; // NEGATED
    }

    pub fn set_no_case(&mut self) {
        self.flags |= 0x02; // NO_CASE
    }

    pub fn set_relative(&mut self) {
        self.flags |= 0x04; // RELATIVE
    }

    pub fn set_literal(&mut self) {
        self.flags |= 0x08; // LITERAL
    }

    pub fn set_sub_section(&mut self) {
        self.flags |= 0x40; // SUB_SECT
    }

    pub fn is_fast_pattern(&self) -> bool {
        (self.flags & 0x10) != 0
    }

    pub fn is_negated(&self) -> bool {
        (self.flags & 0x01) != 0
    }

    pub fn is_no_case(&self) -> bool {
        (self.flags & 0x02) != 0
    }

    pub fn is_relative(&self) -> bool {
        (self.flags & 0x04) != 0
    }

    pub fn is_literal(&self) -> bool {
        (self.flags & 0x08) != 0
    }

    pub fn is_sub_section(&self) -> bool {
        (self.flags & 0x40) != 0
    }

    pub fn can_be_fp(&self) -> bool {
        if self.pattern_buf.is_null() || self.pattern_size == 0 {
            return false;
        }

        if (self.flags & 0x20) != 0 {
            // NO_FP
            return false;
        }

        if !self.is_negated() {
            return true;
        }

        // Negative contents can only be considered if they are not
        // relative and don't have any offset or depth.
        if self.is_relative() || !self.is_no_case() || self.offset != 0 || self.depth != 0 {
            return false;
        }

        true
    }

    pub fn has_alpha(&self) -> bool {
        if self.pattern_buf.is_null() {
            return false;
        }

        let tmp_offset = self.fp_offset as usize;
        let tmp_length = if self.fp_length != 0 {
            self.fp_length as usize
        } else {
            self.pattern_size as usize
        };

        unsafe {
            for idx in 0..tmp_length {
                let c = *(self.pattern_buf.add(tmp_offset + idx));
                if (c as u8).is_ascii_alphabetic() {
                    return true;
                }
            }
        }
        false
    }
}
