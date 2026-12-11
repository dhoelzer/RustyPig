#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
//! ips_dce_opnum — ported from service_inspectors/dce_rpc/ips_dce_opnum.cc (569 L)
//! Original: 569 lines @ fe29cbe7403a
//!
//! DCE/RPC operation number rule option implementation.
//!
//! Deviations (documented):
//! - Simplified opnum parsing (Vec<u8> mask instead of raw pointer)
//! - Range/list parsing simplified for Rust integration
//! - Hash function simplified

/// DCE/RPC opnum maximum (ground ips_dce_opnum.cc:44)
pub const DCE2_OPNUM__MAX: u16 = u16::MAX;

/// DCE/RPC opnum mask index size (ground ips_dce_opnum.cc:45)
pub const DCE2_OPNUM__MAX_INDEX: usize = (DCE2_OPNUM__MAX as usize / 8) + 1;

/// DCE/RPC opnum range character (ground ips_dce_opnum.cc:46)
pub const DCE2_CFG_TOK__OPNUM_RANGE: char = '-';

/// DCE/RPC opnum list state (ground ips_dce_opnum.cc:52-61)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DCE2_OpnumListState {
    Start,
    OpnumStart,
    OpnumLo,
    OpnumRange,
    OpnumHi,
    OpnumEnd,
    End,
}

/// DCE/RPC opnum (ground ips_dce_opnum.cc:67-73)
#[derive(Debug, Clone)]
pub struct DCE2_Opnum {
    pub mask: Vec<u8>,
    pub mask_size: u16,
    pub opnum_lo: u16,
    pub opnum_hi: u16,
}

impl DCE2_Opnum {
    pub fn new() -> Self {
        Self {
            mask: Vec::new(),
            mask_size: 0,
            opnum_lo: DCE2_OPNUM__MAX,
            opnum_hi: 0,
        }
    }
}

impl Default for DCE2_Opnum {
    fn default() -> Self {
        Self::new()
    }
}

/// Check if character is a valid opnum character (ground ips_dce_opnum.cc:105-110)
pub fn is_opnum_char(c: char) -> bool {
    c.is_ascii_digit()
}

/// Check if character is a valid opnum range character (ground ips_dce_opnum.cc:128-133)
pub fn is_opnum_range_char(c: char) -> bool {
    c == DCE2_CFG_TOK__OPNUM_RANGE
}

/// Check if character is a space (ground ips_dce_opnum.cc:167)
pub fn is_space_char(c: char) -> bool {
    c.is_ascii_whitespace()
}

/// Check if character is a config end character (ground ips_dce_opnum.cc:237)
pub fn is_config_end_char(c: char) -> bool {
    c == ';' || c == '\0'
}

/// Set opnum bit in mask (ground ips_dce_opnum.cc:274-277)
pub fn opnum_set(opnum_mask: &mut [u8], opnum: u16) {
    let idx = (opnum / 8) as usize;
    let bit = opnum % 8;
    if idx < opnum_mask.len() {
        opnum_mask[idx] |= 1 << bit;
    }
}

/// Check if opnum is set in mask (ground ips_dce_opnum.cc:263-272)
pub fn opnum_is_set(opnum_mask: &[u8], opnum_lo: u16, opnum_hi: u16, opnum: u16) -> bool {
    if opnum < opnum_lo || opnum > opnum_hi {
        return false;
    }

    let otmp = opnum - opnum_lo;
    let idx = (otmp / 8) as usize;
    let bit = otmp % 8;

    if idx >= opnum_mask.len() {
        return false;
    }

    (opnum_mask[idx] & (1 << bit)) != 0
}

/// Set opnum range in mask (ground ips_dce_opnum.cc:279-292)
pub fn opnum_set_range(opnum_mask: &mut [u8], lo_opnum: u16, hi_opnum: u16) {
    let (lo, hi) = if lo_opnum > hi_opnum {
        (hi_opnum, lo_opnum)
    } else {
        (lo_opnum, hi_opnum)
    };

    for i in lo..=hi {
        opnum_set(opnum_mask, i);
    }
}

/// Parse opnum list (ground ips_dce_opnum.cc:145-261)
/// Simplified: parse opnum ranges and lists from string
pub fn parse_opnum_list(s: &str) -> Result<DCE2_Opnum, &'static str> {
    let mut opnum = DCE2_Opnum::new();
    let mut opnum_mask = vec![0u8; DCE2_OPNUM__MAX_INDEX];
    let mut num_opnums = 0;

    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];

        if is_space_char(c) {
            i += 1;
            continue;
        }

        if !is_opnum_char(c) {
            return Err("invalid opnum character");
        }

        // Parse opnum or range
        let lo_start = i;
        while i < chars.len() && is_opnum_char(chars[i]) {
            i += 1;
        }
        let lo_str: String = chars[lo_start..i].iter().collect();
        let lo_opnum: u16 = lo_str.parse().map_err(|_| "invalid opnum number")?;

        // Check for range
        if i < chars.len() && is_opnum_range_char(chars[i]) {
            i += 1; // skip '-'

            if i >= chars.len() || !is_opnum_char(chars[i]) {
                // Open-ended range (lo to MAX)
                opnum_set_range(&mut opnum_mask, lo_opnum, DCE2_OPNUM__MAX);
                for j in lo_opnum..=DCE2_OPNUM__MAX {
                    if j as usize <= lo_opnum as usize {
                        continue;
                    }
                    num_opnums += 1;
                }
            } else {
                let hi_start = i;
                while i < chars.len() && is_opnum_char(chars[i]) {
                    i += 1;
                }
                let hi_str: String = chars[hi_start..i].iter().collect();
                let hi_opnum: u16 = hi_str.parse().map_err(|_| "invalid opnum number")?;

                opnum_set_range(&mut opnum_mask, lo_opnum, hi_opnum);
                for _j in lo_opnum..=hi_opnum {
                    num_opnums += 1;
                }
            }
        } else {
            // Single opnum
            opnum_set(&mut opnum_mask, lo_opnum);
            num_opnums += 1;
        }
    }

    if num_opnums == 0 {
        return Err("no opnums parsed");
    }

    // Find min and max
    let mut min_opnum = DCE2_OPNUM__MAX;
    let mut max_opnum = 0;

    for i in 0..=DCE2_OPNUM__MAX {
        if opnum_is_set(&opnum_mask, 0, DCE2_OPNUM__MAX, i as u16) {
            if (i as u16) < min_opnum {
                min_opnum = i as u16;
            }
            if (i as u16) > max_opnum {
                max_opnum = i as u16;
            }
        }
    }

    opnum.opnum_lo = min_opnum;
    opnum.opnum_hi = max_opnum;

    // Create reduced mask if multiple opnums
    if num_opnums > 1 {
        let opnum_range = max_opnum - min_opnum;
        opnum.mask_size = (opnum_range / 8) + 1;
        opnum.mask = vec![0u8; opnum.mask_size as usize];

        for i in min_opnum..=max_opnum {
            if opnum_is_set(&opnum_mask, 0, DCE2_OPNUM__MAX, i) {
                opnum_set(&mut opnum.mask, i - min_opnum);
            }
        }
    }

    Ok(opnum)
}

/// DCE/RPC opnum option
#[derive(Debug, Clone)]
pub struct Dce2OpnumOption {
    opnum: DCE2_Opnum,
}

impl Dce2OpnumOption {
    pub fn new(opnum: DCE2_Opnum) -> Self {
        Self { opnum }
    }

    pub fn hash(&self) -> u32 {
        // Simplified hash function (ground uses mix/finalize)
        let mut c = 0u32;
        let a = self.opnum.opnum_lo as u32;
        let b = self.opnum.opnum_hi as u32;
        c = (c ^ a).wrapping_mul(31) + (c ^ b);

        if self.opnum.mask_size != 0 {
            for &byte in &self.opnum.mask {
                c += byte as u32;
            }
        }

        c ^= c >> 4;
        c
    }

    pub fn equals(&self, other: &Dce2OpnumOption) -> bool {
        if self.opnum.mask_size != other.opnum.mask_size ||
           self.opnum.opnum_lo != other.opnum.opnum_lo ||
           self.opnum.opnum_hi != other.opnum.opnum_hi {
            return false;
        }

        for i in 0..self.opnum.mask_size as usize {
            if self.opnum.mask[i] != other.opnum.mask[i] {
                return false;
            }
        }

        true
    }

    pub fn get_opnum(&self) -> &DCE2_Opnum {
        &self.opnum
    }

    /// Check if DCE/RPC opnum matches (ground ips_dce_opnum.cc:402-443)
    /// Simplified: just check if the opnum is in the mask
    pub fn matches(&self, packet_dsize: usize, opnum: u16) -> bool {
        if packet_dsize == 0 {
            return false;
        }

        if self.opnum.mask_size == 0 {
            // Single opnum
            self.opnum.opnum_lo == opnum
        } else {
            // Range or list
            opnum_is_set(&self.opnum.mask, self.opnum.opnum_lo, self.opnum.opnum_hi, opnum)
        }
    }
}

/// DCE/RPC opnum option configuration
#[derive(Debug)]
pub struct Dce2OpnumConfig {
    options: Vec<Dce2OpnumOption>,
}

impl Dce2OpnumConfig {
    pub fn new() -> Self {
        Self { options: Vec::new() }
    }

    pub fn add_option(&mut self, option: Dce2OpnumOption) {
        self.options.push(option);
    }

    pub fn find_match(&self, packet_dsize: usize, opnum: u16) -> Option<&Dce2OpnumOption> {
        self.options.iter().find(|opt| opt.matches(packet_dsize, opnum))
    }

    pub fn option_count(&self) -> usize {
        self.options.len()
    }
}

impl Default for Dce2OpnumConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_opnum_char() {
        assert!(is_opnum_char('0'));
        assert!(is_opnum_char('9'));
        assert!(!is_opnum_char('a'));
        assert!(!is_opnum_char('-'));
    }

    #[test]
    fn test_is_opnum_range_char() {
        assert!(is_opnum_range_char('-'));
        assert!(!is_opnum_range_char('0'));
        assert!(!is_opnum_range_char('a'));
    }

    #[test]
    fn test_opnum_set_and_check() {
        let mut mask = vec![0u8; DCE2_OPNUM__MAX_INDEX];
        
        opnum_set(&mut mask, 42);
        assert!(opnum_is_set(&mask, 0, DCE2_OPNUM__MAX, 42));
        assert!(!opnum_is_set(&mask, 0, DCE2_OPNUM__MAX, 43));
    }

    #[test]
    fn test_opnum_set_range() {
        let mut mask = vec![0u8; DCE2_OPNUM__MAX_INDEX];
        
        opnum_set_range(&mut mask, 10, 20);
        assert!(opnum_is_set(&mask, 0, DCE2_OPNUM__MAX, 10));
        assert!(opnum_is_set(&mask, 0, DCE2_OPNUM__MAX, 15));
        assert!(opnum_is_set(&mask, 0, DCE2_OPNUM__MAX, 20));
        assert!(!opnum_is_set(&mask, 0, DCE2_OPNUM__MAX, 9));
        assert!(!opnum_is_set(&mask, 0, DCE2_OPNUM__MAX, 21));
    }

    #[test]
    fn test_parse_opnum_list_single() {
        let opnum = parse_opnum_list("42").unwrap();
        assert_eq!(opnum.opnum_lo, 42);
        assert_eq!(opnum.opnum_hi, 42);
        assert_eq!(opnum.mask_size, 0);
    }

    #[test]
    fn test_parse_opnum_list_range() {
        let opnum = parse_opnum_list("10-20").unwrap();
        assert_eq!(opnum.opnum_lo, 10);
        assert_eq!(opnum.opnum_hi, 20);
        assert!(opnum.mask_size > 0);
    }

    #[test]
    fn test_parse_opnum_list_multiple() {
        let opnum = parse_opnum_list("1 5 10").unwrap();
        assert_eq!(opnum.opnum_lo, 1);
        assert_eq!(opnum.opnum_hi, 10);
        assert!(opnum.mask_size > 0);
    }

    #[test]
    fn test_dce2_opnum_option_new() {
        let opnum = DCE2_Opnum::new();
        let opt = Dce2OpnumOption::new(opnum);
        assert_eq!(opt.get_opnum().opnum_lo, DCE2_OPNUM__MAX);
    }

    #[test]
    fn test_dce2_opnum_option_hash() {
        let opnum1 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 42, opnum_hi: 42 };
        let opnum2 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 42, opnum_hi: 42 };
        let opnum3 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 43, opnum_hi: 43 };

        let opt1 = Dce2OpnumOption::new(opnum1);
        let opt2 = Dce2OpnumOption::new(opnum2);
        let opt3 = Dce2OpnumOption::new(opnum3);

        assert_eq!(opt1.hash(), opt2.hash());
        assert_ne!(opt1.hash(), opt3.hash());
    }

    #[test]
    fn test_dce2_opnum_option_equals() {
        let opnum1 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 42, opnum_hi: 42 };
        let opnum2 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 42, opnum_hi: 42 };
        let opnum3 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 43, opnum_hi: 43 };

        let opt1 = Dce2OpnumOption::new(opnum1);
        let opt2 = Dce2OpnumOption::new(opnum2);
        let opt3 = Dce2OpnumOption::new(opnum3);

        assert!(opt1.equals(&opt2));
        assert!(!opt1.equals(&opt3));
    }

    #[test]
    fn test_dce2_opnum_option_matches() {
        let opnum = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 42, opnum_hi: 42 };
        let opt = Dce2OpnumOption::new(opnum);

        assert!(opt.matches(100, 42));
        assert!(!opt.matches(100, 43));
        assert!(!opt.matches(0, 42)); // No data
    }

    #[test]
    fn test_dce2_opnum_config() {
        let mut config = Dce2OpnumConfig::new();
        assert_eq!(config.option_count(), 0);

        let opnum1 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 42, opnum_hi: 42 };
        let opnum2 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 43, opnum_hi: 43 };

        config.add_option(Dce2OpnumOption::new(opnum1));
        config.add_option(Dce2OpnumOption::new(opnum2));

        assert_eq!(config.option_count(), 2);
    }

    #[test]
    fn test_dce2_opnum_config_find_match() {
        let mut config = Dce2OpnumConfig::new();
        
        let opnum1 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 42, opnum_hi: 42 };
        let opnum2 = DCE2_Opnum { mask: vec![], mask_size: 0, opnum_lo: 43, opnum_hi: 43 };

        config.add_option(Dce2OpnumOption::new(opnum1));
        config.add_option(Dce2OpnumOption::new(opnum2));

        let match_result = config.find_match(100, 42);
        assert!(match_result.is_some());

        let no_match = config.find_match(100, 44);
        assert!(no_match.is_none());
    }
}