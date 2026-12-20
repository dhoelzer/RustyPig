// mpse_batch.rs — Phase 1, Step 17 (row 1043).
// Ground: framework/mpse_batch.h 168 L / 4769 B / md5 4e5133efce4ab98fce8343b2a536fae4.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::os::raw::c_void;

// Forward declarations for un-landed types
// class Mpse; // un-landed
// class MpseAgent; // un-landed
// struct SnortConfig; // un-landed
// struct MpseMatch; // un-landed
// enum MpseRespType; // un-landed

/// MPSE response types (ground: Mpse::MPSE_TYPE_NORMAL, Mpse::MPSE_TYPE_OFFLOAD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MpseRespType {
    Normal = 0,
    Offload = 1,
}

/// MPSE group (ground: MpseGroup).
/// Note: This is a stub — the ground class has complex create methods.
pub struct MpseGroup {
    pub normal_mpse: *mut c_void,
    pub offload_mpse: *mut c_void,
    pub normal_is_dup: bool,
    pub offload_is_dup: bool,
}

impl MpseGroup {
    pub fn new() -> Self {
        Self {
            normal_mpse: std::ptr::null_mut(),
            offload_mpse: std::ptr::null_mut(),
            normal_is_dup: false,
            offload_is_dup: false,
        }
    }

    pub fn with_normal(normal: *mut c_void) -> Self {
        Self {
            normal_mpse: normal,
            offload_mpse: std::ptr::null_mut(),
            normal_is_dup: false,
            offload_is_dup: false,
        }
    }

    pub fn get_normal_mpse(&self) -> *mut c_void {
        self.normal_mpse
    }

    pub fn get_offload_mpse(&self) -> *mut c_void {
        if !self.offload_mpse.is_null() {
            self.offload_mpse
        } else {
            self.normal_mpse
        }
    }

    pub fn create_normal_mpse(&mut self, _config: *const c_void, _agent: *const c_void) -> bool {
        // Stub for now
        false
    }

    pub fn create_normal_mpse_from_str(&mut self, _config: *const c_void, _str: *const i8) -> bool {
        // Stub for now
        false
    }

    pub fn create_offload_mpse(&mut self, _config: *const c_void, _agent: *const c_void) -> bool {
        // Stub for now
        false
    }

    pub fn create_offload_mpse_from_str(&mut self, _config: *const c_void) -> bool {
        // Stub for now
        false
    }

    pub fn can_fallback(&self) -> bool {
        self.get_offload_mpse() != self.normal_mpse
    }
}

/// MPSE batch key (ground: MpseBatchKey).
/// Note: This is a simplified stub — the ground uses templates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MpseBatchKey {
    pub buf: *const u8,
    pub len: u32,
}

impl MpseBatchKey {
    pub fn new(buf: *const u8, len: u32) -> Self {
        Self { buf, len }
    }
}

/// `MpseBatchKey` hash (ground: MpseBatchKeyHash::operator(), mpse_batch.h :44-:50).
/// The C XORs hash<BUF>(k.buf) ^ hash<LEN>(k.len). For a *const u8 pointer,
/// std::hash gives the pointer value; for u32, the value. We use FnvHasher
/// to hash both fields into a single u64, then XOR the two halves.
impl std::hash::Hash for MpseBatchKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // Ground: h1 = std::hash<BUF>()(k.buf); h2 = std::hash<LEN>()(k.len);
        // For *const u8, std::hash hashes the pointer value (as usize).
        // For u32, std::hash hashes the value.
        // We use FnvHasher to hash both fields, then XOR.
        let mut h1 = FnvHasher(0);
        h1.write_usize(self.buf as usize);
        let h1 = h1.finish();

        let mut h2 = FnvHasher(0);
        h2.write_u32(self.len);
        let h2 = h2.finish();

        state.write_u64(h1 ^ h2);
    }
}

/// MPSE batch item (ground: MpseBatchItem).
pub struct MpseBatchItem {
    pub so: Vec<*mut MpseGroup>,
    pub done: bool,
    pub error: bool,
    pub matches: i32,
}

impl MpseBatchItem {
    pub fn new(group: *mut MpseGroup) -> Self {
        let mut so = Vec::new();
        if !group.is_null() {
            so.push(group);
        }
        Self {
            so,
            done: false,
            error: false,
            matches: 0,
        }
    }
}

/// MPSE batch (ground: MpseBatch).
pub struct MpseBatch {
    pub mf: *mut c_void,
    pub context: *mut c_void,
    pub items: std::collections::HashMap<MpseBatchKey, MpseBatchItem, BuildHasherDefault<FnvHasher>>,
}

impl MpseBatch {
    pub fn new() -> Self {
        Self {
            mf: std::ptr::null_mut(),
            context: std::ptr::null_mut(),
            items: std::collections::HashMap::default(),
        }
    }

    pub fn search(&mut self) {
        // Stub for now
    }

    pub fn receive_responses(&mut self) -> MpseRespType {
        // Stub for now
        MpseRespType::Normal
    }

    pub fn offload_search(&mut self) {
        // Stub for now
    }

    pub fn receive_offload_responses(&mut self) -> MpseRespType {
        // Stub for now
        MpseRespType::Offload
    }

    pub fn search_sync(&mut self) -> bool {
        // Stub for now
        false
    }

    pub fn can_fallback(&self) -> bool {
        // Stub for now
        false
    }

    pub fn poll_responses(_batch: *mut MpseBatch) -> MpseRespType {
        // Stub for now
        MpseRespType::Normal
    }

    pub fn poll_offload_responses(_batch: *mut MpseBatch) -> MpseRespType {
        // Stub for now
        MpseRespType::Offload
    }
}

// Simple hash function for MpseBatchKey
use std::hash::{BuildHasherDefault, Hasher};

#[derive(Default)]
pub struct FnvHasher(u64);

impl Hasher for FnvHasher {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = (self.0 ^ byte as u64).wrapping_mul(0x100000001b3);
        }
    }

    fn write_u32(&mut self, i: u32) {
        self.write(&i.to_ne_bytes());
    }

    fn finish(&self) -> u64 {
        self.0
    }
}
