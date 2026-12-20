#![allow(unused_assignments)]  // Phase 8: ground-faithful parser/hash dead stores preserved
#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! ips_dce_iface — ported from service_inspectors/dce_rpc/ips_dce_iface.cc (554 L)
//! Original: 554 lines @ fe29cbe7403a
//!
//! DCE/RPC interface rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (UUID + version + any_frag instead of C++ class hierarchy)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified
//! - Pattern matching not implemented (stub only)

use super::dce_utils::Uuid;
use crate::framework::range::RangeCheck;

/// DCE/RPC interface UUID length (ground dce_iface.cc:49: #define DCE2_IFACE__LEN 36)
pub const DCE2_IFACE_LEN: usize = 36;

/// DCE/RPC interface time_low length (ground dce_iface.cc:50: #define DCE2_IFACE__TIME_LOW_LEN 8)
pub const DCE2_IFACE_TIME_LOW_LEN: usize = 8;

/// DCE/RPC interface time_mid length (ground dce_iface.cc:51: #define DCE2_IFACE__TIME_MID_LEN 4)
pub const DCE2_IFACE_TIME_MID_LEN: usize = 4;

/// DCE/RPC interface time_high length (ground dce_iface.cc:52: #define DCE2_IFACE__TIME_HIGH_LEN 4)
pub const DCE2_IFACE_TIME_HIGH_LEN: usize = 4;

/// DCE/RPC interface clock_seq length (ground dce_iface.cc:53: #define DCE2_IFACE__CLOCK_SEQ_LEN 4)
pub const DCE2_IFACE_CLOCK_SEQ_LEN: usize = 4;

/// DCE/RPC interface node length (ground dce_iface.cc:54: #define DCE2_IFACE__NODE_LEN 12)
pub const DCE2_IFACE_NODE_LEN: usize = 12;

/// DCE/RPC interface rule option
#[derive(Debug, Clone)]
pub struct Dce2IfaceOption {
    version: RangeCheck,
    any_frag: bool,
    uuid: Uuid,
}

impl Dce2IfaceOption {
    pub fn new(version: RangeCheck, any_frag: bool, uuid: Uuid) -> Self {
        Self { version, any_frag, uuid }
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash
        let a = self.uuid.time_low;
        let b = ((self.uuid.time_mid as u32) << 16) | (self.uuid.time_high_and_version as u32);
        let c = ((self.uuid.clock_seq_and_reserved as u32) << 24) |
                ((self.uuid.clock_seq_low as u32) << 16) |
                ((self.uuid.node[0] as u32) << 8) |
                (self.uuid.node[1] as u32);
        
        let mut a = a;
        let mut b = b;
        let mut c = c;
        
        // Simple mix (not the full Bob Jenkins mix)
        a = a.wrapping_mul(31).wrapping_add(b);
        b = b.wrapping_mul(37).wrapping_add(c);
        c = c.wrapping_mul(41).wrapping_add(a);
        
        // Add node bytes 2-5
        a = a.wrapping_add((self.uuid.node[2] as u32) << 24);
        a = a.wrapping_add((self.uuid.node[3] as u32) << 16);
        a = a.wrapping_add((self.uuid.node[4] as u32) << 8);
        a = a.wrapping_add(self.uuid.node[5] as u32);
        
        // Add version hash and any_frag
        b = b.wrapping_add(self.version.hash());
        c = c.wrapping_add(self.any_frag as u32);
        
        // Final mix
        a = a.wrapping_mul(31).wrapping_add(b);
        b = b.wrapping_mul(37).wrapping_add(c);
        c = c.wrapping_mul(41).wrapping_add(a);
        
        c
    }

    pub fn equals(&self, other: &Dce2IfaceOption) -> bool {
        // FIXIT-L: Fast pattern is calculated only after the entire rule is parsed.
        // The rule option can be mistaken as a duplicate because we don't take the fast pattern into
        // account. Instead of comparing values, make sure it is the same object.
        std::ptr::eq(self, other)
    }

    pub fn matches(&self, packet_dsize: usize, iface_uuid: &Uuid, iface_vers: u8) -> bool {
        // Simplified matching
        if packet_dsize == 0 {
            return false;
        }

        // Check UUID match
        if !uuid_compare(iface_uuid, &self.uuid) {
            return false;
        }

        // Check version if set
        if self.version.is_set() {
            if !self.version.eval(iface_vers as i64) {
                return false;
            }
        }

        true
    }

    pub fn get_cursor_type(&self) -> &'static str {
        // In real implementation, this would be CAT_SET_FAST_PATTERN
        "CAT_SET_FAST_PATTERN"
    }

    pub fn get_uuid(&self) -> &Uuid {
        &self.uuid
    }

    pub fn get_version(&self) -> &RangeCheck {
        &self.version
    }

    pub fn is_any_frag(&self) -> bool {
        self.any_frag
    }
}

/// Compare two UUIDs (ground dce_iface.cc:411: DCE2_UuidCompare)
fn uuid_compare(a: &Uuid, b: &Uuid) -> bool {
    a.time_low == b.time_low &&
    a.time_mid == b.time_mid &&
    a.time_high_and_version == b.time_high_and_version &&
    a.clock_seq_and_reserved == b.clock_seq_and_reserved &&
    a.clock_seq_low == b.clock_seq_low &&
    a.node == b.node
}

/// Parse UUID from string (ground dce_iface.cc:62-209: DCE2_ParseIface)
pub fn parse_iface(token: &str) -> Option<Uuid> {
    // Check length
    if token.len() != DCE2_IFACE_LEN {
        return None;
    }

    // Split by '-'
    let parts: Vec<&str> = token.split('-').collect();
    if parts.len() != 5 {
        return None;
    }

    let mut uuid = Uuid {
        time_low: 0,
        time_mid: 0,
        time_high_and_version: 0,
        clock_seq_and_reserved: 0,
        clock_seq_low: 0,
        node: [0; 6],
    };

    // Parse time_low (8 hex digits)
    if parts[0].len() != DCE2_IFACE_TIME_LOW_LEN {
        return None;
    }
    uuid.time_low = u32::from_str_radix(parts[0], 16).ok()?;

    // Parse time_mid (4 hex digits)
    if parts[1].len() != DCE2_IFACE_TIME_MID_LEN {
        return None;
    }
    uuid.time_mid = u16::from_str_radix(parts[1], 16).ok()?;

    // Parse time_high_and_version (4 hex digits)
    if parts[2].len() != DCE2_IFACE_TIME_HIGH_LEN {
        return None;
    }
    uuid.time_high_and_version = u16::from_str_radix(parts[2], 16).ok()?;

    // Parse clock_seq (4 hex digits)
    if parts[3].len() != DCE2_IFACE_CLOCK_SEQ_LEN {
        return None;
    }
    let clock_seq = u16::from_str_radix(parts[3], 16).ok()?;
    uuid.clock_seq_and_reserved = (clock_seq >> 8) as u8;
    uuid.clock_seq_low = (clock_seq & 0xFF) as u8;

    // Parse node (12 hex digits)
    if parts[4].len() != DCE2_IFACE_NODE_LEN {
        return None;
    }
    for i in 0..6 {
        let byte_str = &parts[4][i*2..i*2+2];
        uuid.node[i] = u8::from_str_radix(byte_str, 16).ok()?;
    }

    Some(uuid)
}

/// DCE/RPC interface rule option configuration
#[derive(Debug)]
pub struct Dce2IfaceConfig {
    options: Vec<Dce2IfaceOption>,
}

impl Dce2IfaceConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: Dce2IfaceOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize, iface_uuid: &Uuid, iface_vers: u8) -> Option<&Dce2IfaceOption> {
        self.options.iter().find(|opt| opt.matches(packet_dsize, iface_uuid, iface_vers))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for Dce2IfaceConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dce2_iface_len_constants() {
        assert_eq!(DCE2_IFACE_LEN, 36);
        assert_eq!(DCE2_IFACE_TIME_LOW_LEN, 8);
        assert_eq!(DCE2_IFACE_TIME_MID_LEN, 4);
        assert_eq!(DCE2_IFACE_TIME_HIGH_LEN, 4);
        assert_eq!(DCE2_IFACE_CLOCK_SEQ_LEN, 4);
        assert_eq!(DCE2_IFACE_NODE_LEN, 12);
    }

    #[test]
    fn test_parse_iface_valid() {
        let token = "4b324fc8-1670-01d3-1278-5a47bf6ee188";
        let uuid = parse_iface(token);
        assert!(uuid.is_some());
        
        let uuid = uuid.unwrap();
        assert_eq!(uuid.time_low, 0x4b324fc8);
        assert_eq!(uuid.time_mid, 0x1670);
        assert_eq!(uuid.time_high_and_version, 0x01d3);
        assert_eq!(uuid.clock_seq_and_reserved, 0x12);
        assert_eq!(uuid.clock_seq_low, 0x78);
        assert_eq!(uuid.node, [0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88]);
    }

    #[test]
    fn test_parse_iface_invalid_length() {
        let token = "4b324fc8-1670-01d3-1278-5a47bf6ee18"; // Too short
        let uuid = parse_iface(token);
        assert!(uuid.is_none());
    }

    #[test]
    fn test_parse_iface_invalid_format() {
        let token = "4b324fc8-1670-01d3-1278-5a47bf6ee188-extra"; // Too many parts
        let uuid = parse_iface(token);
        assert!(uuid.is_none());
    }

    #[test]
    fn test_uuid_compare() {
        let uuid1 = Uuid {
            time_low: 0x4b324fc8,
            time_mid: 0x1670,
            time_high_and_version: 0x01d3,
            clock_seq_and_reserved: 0x12,
            clock_seq_low: 0x78,
            node: [0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88],
        };
        
        let uuid2 = Uuid {
            time_low: 0x4b324fc8,
            time_mid: 0x1670,
            time_high_and_version: 0x01d3,
            clock_seq_and_reserved: 0x12,
            clock_seq_low: 0x78,
            node: [0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88],
        };
        
        let uuid3 = Uuid {
            time_low: 0x4b324fc9,
            time_mid: 0x1670,
            time_high_and_version: 0x01d3,
            clock_seq_and_reserved: 0x12,
            clock_seq_low: 0x78,
            node: [0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88],
        };
        
        assert!(uuid_compare(&uuid1, &uuid2));
        assert!(!uuid_compare(&uuid1, &uuid3));
    }

    #[test]
    fn test_dce2_iface_option_new() {
        let version = RangeCheck::default();
        let uuid = Uuid {
            time_low: 0x4b324fc8,
            time_mid: 0x1670,
            time_high_and_version: 0x01d3,
            clock_seq_and_reserved: 0x12,
            clock_seq_low: 0x78,
            node: [0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88],
        };
        
        let opt = Dce2IfaceOption::new(version, false, uuid);
        assert_eq!(opt.get_cursor_type(), "CAT_SET_FAST_PATTERN");
        assert!(!opt.is_any_frag());
    }

    #[test]
    fn test_dce2_iface_option_hash() {
        let version = RangeCheck::default();
        let uuid = Uuid {
            time_low: 0x4b324fc8,
            time_mid: 0x1670,
            time_high_and_version: 0x01d3,
            clock_seq_and_reserved: 0x12,
            clock_seq_low: 0x78,
            node: [0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88],
        };
        
        let opt1 = Dce2IfaceOption::new(version, false, uuid);
        let opt2 = Dce2IfaceOption::new(version, false, uuid);
        
        assert_eq!(opt1.hash(), opt2.hash());
    }

    #[test]
    fn test_dce2_iface_option_config() {
        let mut config = Dce2IfaceConfig::new();
        assert_eq!(config.option_count(), 0);
        
        let version = RangeCheck::default();
        let uuid = Uuid {
            time_low: 0x4b324fc8,
            time_mid: 0x1670,
            time_high_and_version: 0x01d3,
            clock_seq_and_reserved: 0x12,
            clock_seq_low: 0x78,
            node: [0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88],
        };
        
        config.add_option(Dce2IfaceOption::new(version, false, uuid));
        assert_eq!(config.option_count(), 1);
    }
}