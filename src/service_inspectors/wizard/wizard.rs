#![allow(dead_code)]  // Phase 8: structural port — ground-faithful fields/methods not all wired yet
//! wizard — ported from service_inspectors/wizard/wizard.cc (458 L)
//! Original: 458 lines @ fe29cbe7403a
//!
//! Wizard protocol inspector orchestrator.
//!
//! Deviations (documented):
//! - Simplified wizard orchestrator (core structure without full stream integration)
//! - Rule matching logic simplified for Rust integration
//! - Stream splitter integration simplified

/// Wizard statistics
#[derive(Debug, Clone, Default)]
pub struct WizStats {
    pub tcp_scans: u64,
    pub tcp_hits: u64,
    pub tcp_misses: u64,
    pub udp_scans: u64,
    pub udp_hits: u64,
    pub udp_misses: u64,
    pub user_scans: u64,
    pub user_hits: u64,
    pub user_misses: u64,
}

/// Packet type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PktType {
    TCP,
    UDP,
    USER,
}

/// MagicBook arcane type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcaneType {
    TCP,
    UDP,
    ANY,
}

/// Magic page node (simplified)
#[derive(Debug, Clone)]
pub struct MagicPage {
    pub key: String,
    pub value: String,
}

/// Curse details (simplified)
#[derive(Debug, Clone)]
pub struct CurseDetails {
    pub name: String,
}

/// Curse tracker (simplified)
#[derive(Debug, Clone)]
pub struct CurseTracker {
    pub curse: *const CurseDetails,
}

/// Curse service tracker
#[derive(Debug, Clone)]
pub struct CurseServiceTracker {
    pub curse: *const CurseDetails,
    pub tracker: *mut CurseTracker,
}

/// Wand - tracks the current state of pattern matching
#[derive(Debug)]
pub struct Wand {
    pub hex: Option<*const MagicPage>,
    pub spell: Option<*const MagicPage>,
    pub bookmark: Option<*const MagicPage>,
    pub curse_tracker: Vec<CurseServiceTracker>,
}

impl Wand {
    pub fn new() -> Self {
        Self {
            hex: None,
            spell: None,
            bookmark: None,
            curse_tracker: Vec::new(),
        }
    }

    pub fn is_finished(&self) -> bool {
        self.hex.is_none() && self.spell.is_none() && self.curse_tracker.is_empty()
    }

    pub fn reset(&mut self) {
        self.hex = None;
        self.spell = None;
        self.bookmark = None;
        self.curse_tracker.clear();
    }
}

impl Default for Wand {
    fn default() -> Self {
        Self::new()
    }
}

/// MagicSplitter - applies magic type logic to determine appropriate inspector
#[derive(Debug)]
pub struct MagicSplitter {
    wizard: *mut Wizard,
    wand: Wand,
    wizard_processed_bytes: u16,
    c2s: bool,
}

impl MagicSplitter {
    pub fn new(c2s: bool, wizard: *mut Wizard) -> Self {
        Self {
            wizard,
            wand: Wand::new(),
            wizard_processed_bytes: 0,
            c2s,
        }
    }

    /// Scan packet data
    pub fn scan(&mut self, data: &[u8], _flags: u32) -> ScanStatus {
        // Simplified scan - just track that we processed it
        self.wizard_processed_bytes += data.len() as u16;
        ScanStatus::Done
    }

    /// Get maximum search depth
    pub fn max(&self) -> u32 {
        if let Some(w) = unsafe { self.wizard.as_ref() } {
            w.max_search_depth as u32
        } else {
            0
        }
    }

    /// Check if this is a PAF (Protocol Argument Finder)
    pub fn is_paf(&self) -> bool {
        true
    }

    fn count_scan(&self, pkt_type: PktType) {
        if let Some(w) = unsafe { self.wizard.as_mut() } {
            match pkt_type {
                PktType::TCP => w.stats.tcp_scans += 1,
                PktType::UDP => w.stats.udp_scans += 1,
                PktType::USER => w.stats.user_scans += 1,
            }
        }
    }

    fn count_hit(&self, pkt_type: PktType) {
        if let Some(w) = unsafe { self.wizard.as_mut() } {
            match pkt_type {
                PktType::TCP => w.stats.tcp_hits += 1,
                PktType::UDP => w.stats.udp_hits += 1,
                PktType::USER => w.stats.user_hits += 1,
            }
        }
    }

    fn count_miss(&self, pkt_type: PktType) {
        if let Some(w) = unsafe { self.wizard.as_mut() } {
            match pkt_type {
                PktType::TCP => w.stats.tcp_misses += 1,
                PktType::UDP => w.stats.udp_misses += 1,
                PktType::USER => w.stats.user_misses += 1,
            }
        }
    }
}

/// Scan status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanStatus {
    Done,
    More,
    Error,
}

/// Wizard inspector
#[derive(Debug)]
pub struct Wizard {
    pub c2s_hexes: Option<*mut MagicBook>,
    pub s2c_hexes: Option<*mut MagicBook>,
    pub c2s_spells: Option<*mut MagicBook>,
    pub s2c_spells: Option<*mut MagicBook>,
    pub curses: Option<*mut CurseBook>,
    pub max_search_depth: u16,
    pub stats: WizStats,
}

impl Wizard {
    pub fn new() -> Self {
        Self {
            c2s_hexes: None,
            s2c_hexes: None,
            c2s_spells: None,
            s2c_spells: None,
            curses: None,
            max_search_depth: 16384,
            stats: WizStats::default(),
        }
    }

    /// Check if wand is finished
    pub fn finished(wand: &Wand) -> bool {
        wand.is_finished()
    }

    /// Reset wand state
    pub fn reset(&self, wand: &mut Wand, _c2s: bool, _arcane_type: ArcaneType) {
        wand.reset();
    }

    /// Cast a spell (match patterns)
    pub fn cast_spell(&self, _wand: &mut Wand, _data: &[u8], _len: usize) -> bool {
        // Simplified - just mark as processed
        true
    }

    /// Spell bind - find matching pattern
    pub fn spellbind(
        _page: &mut Option<*const MagicPage>,
        _data: &[u8],
        _len: usize,
    ) -> bool {
        // Simplified
        false
    }

    /// Curse bind - match curse patterns
    pub fn cursebind(&self, _trackers: &[CurseServiceTracker], _data: &[u8], _len: usize) -> bool {
        // Simplified
        false
    }
}

impl Default for Wizard {
    fn default() -> Self {
        Self::new()
    }
}

/// MagicBook - pattern matching book (simplified)
#[derive(Debug, Default)]
pub struct MagicBook {
    // Placeholder for magic book state
}

/// CurseBook - curse pattern book (simplified)
#[derive(Debug, Default)]
pub struct CurseBook {
    // Placeholder for curse book state
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wiz_stats_default() {
        let stats = WizStats::default();
        assert_eq!(stats.tcp_scans, 0);
        assert_eq!(stats.tcp_hits, 0);
        assert_eq!(stats.udp_scans, 0);
    }

    #[test]
    fn test_wand_new() {
        let wand = Wand::new();
        assert!(wand.is_finished());
    }

    #[test]
    fn test_wand_reset() {
        let mut wand = Wand::new();
        wand.reset();
        assert!(wand.is_finished());
    }

    #[test]
    fn test_wizard_new() {
        let wizard = Wizard::new();
        assert_eq!(wizard.max_search_depth, 16384);
        assert_eq!(wizard.stats.tcp_scans, 0);
    }

    #[test]
    fn test_wizard_finished() {
        let wand = Wand::new();
        assert!(Wizard::finished(&wand));
    }

    #[test]
    fn test_magic_splitter_new() {
        let wizard = Wizard::new();
        let splitter = MagicSplitter::new(true, &wizard as *const Wizard as *mut Wizard);
        assert!(splitter.is_paf());
    }

    #[test]
    fn test_scan_status() {
        assert_eq!(ScanStatus::Done, ScanStatus::Done);
        assert_ne!(ScanStatus::Done, ScanStatus::More);
    }

    #[test]
    fn test_pkt_type() {
        assert_eq!(PktType::TCP, PktType::TCP);
        assert_ne!(PktType::TCP, PktType::UDP);
    }

    #[test]
    fn test_arcane_type() {
        assert_eq!(ArcaneType::TCP, ArcaneType::TCP);
        assert_ne!(ArcaneType::TCP, ArcaneType::UDP);
    }
}