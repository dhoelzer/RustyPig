// norm.rs — Phase 1, Step 31 (row 1057).
// Ground: network_inspectors/normalize/norm.h 93 L / 2914 B / md5 9fcc81dd759ca2855b90adeb8650c035.

#![allow(dead_code)]
#![allow(non_camel_case_types)]

use std::ffi::c_void;

/// NormalFunc type (ground: NormalFunc).
pub type NormalFunc = *const c_void;  // Function pointer type

/// NormalizerConfig (ground: NormalizerConfig).
pub struct NormalizerConfig {
    pub normalizer_flags: u32,
    pub normalizer_options: [u8; 32],
    // normalizers: [NormalFunc; snort::PacketManager::max_protocols()] — not implemented in stub
}

impl NormalizerConfig {
    pub fn new() -> Self {
        Self {
            normalizer_flags: 0,
            normalizer_options: [0; 32],
        }
    }
}

/// Norm_SetConfig (ground: Norm_SetConfig).
pub fn norm_set_config(_nc: *mut NormalizerConfig) -> i32 {
    0
}

/// Norm_Packet (ground: Norm_Packet).
pub fn norm_packet(_nc: *mut NormalizerConfig, _p: *mut c_void) -> i32 {
    0
}

/// Norm_Enable (ground: Norm_Enable).
pub fn norm_enable(nc: &mut NormalizerConfig, nf: u32) {
    nc.normalizer_flags |= nf;
}

/// Norm_Disable (ground: Norm_Disable).
pub fn norm_disable(nc: &mut NormalizerConfig, nf: u32) {
    nc.normalizer_flags &= !nf;
}

/// Norm_Set (ground: Norm_Set).
pub fn norm_set(nc: &mut NormalizerConfig, nf: u32, enable: bool) {
    if enable {
        norm_enable(nc, nf);
    } else {
        norm_disable(nc, nf);
    }
}

/// Norm_IsEnabled (ground: Norm_IsEnabled).
pub fn norm_is_enabled(nc: &NormalizerConfig, nf: u32) -> bool {
    (nc.normalizer_flags & nf) != 0
}

/// Norm_TcpPassOption (ground: Norm_TcpPassOption).
pub fn norm_tcp_pass_option(nc: &mut NormalizerConfig, opt: u8) {
    let byte = (opt >> 3) as usize;
    let bit = 1 << (opt & 0x07);
    if byte < 32 {
        nc.normalizer_options[byte] |= bit;
    }
}

/// Norm_TcpDropOption (ground: Norm_TcpDropOption).
pub fn norm_tcp_drop_option(nc: &mut NormalizerConfig, opt: u8) {
    let byte = (opt >> 3) as usize;
    let bit = 1 << (opt & 0x07);
    if byte < 32 {
        nc.normalizer_options[byte] &= !bit;
    }
}

/// Norm_TcpIsOptional (ground: Norm_TcpIsOptional).
pub fn norm_tcp_is_optional(nc: &NormalizerConfig, opt: u8) -> bool {
    let byte = (opt >> 3) as usize;
    let bit = 1 << (opt & 0x07);
    if byte < 32 {
        return (nc.normalizer_options[byte] & bit) != 0;
    }
    false
}
