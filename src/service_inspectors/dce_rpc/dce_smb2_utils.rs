// dce_smb2_utils - ported from service_inspectors/dce_rpc/dce_smb2_utils.cc (540 L)
// Original: 540 lines, md5: [measured] @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses THREAD_LOCAL for session cache; Rust uses thread_local!
// - ground uses SmbSessionCache for global lookup; Rust uses HashMap
// - ground uses DCE2_Smb2FtrackerLruList for LRU tracking; Rust uses Vec
// - ground uses Flow* for flow data; Rust integration deferred
// - ground uses shared_ptr for trackers; Rust uses owned structs

use std::collections::HashMap;
use super::dce_smb2_commands::{Dce2Smb2SsnData, Dce2Smb2SessionTracker, Dce2Smb2TreeTracker, Dce2Smb2FileTracker};

// Session cache size
pub static mut SESSION_CACHE_SIZE: usize = 1000;

/// SMB2 session cache entry
#[derive(Debug, Clone)]
pub struct SmbSessionCacheEntry {
    pub sid: u64,
    pub session_tracker: Dce2Smb2SessionTracker,
    pub last_access: u64,
}

/// SMB2 file tracker LRU entry
#[derive(Debug, Clone)]
pub struct Dce2Smb2FtrackerLruEntry {
    pub file_id: u64,
    pub file_tracker: Dce2Smb2FileTracker,
}

/// Thread-local session cache
thread_local! {
    static SMB2_SESSION_CACHE: std::cell::RefCell<HashMap<u64, SmbSessionCacheEntry>> = 
        std::cell::RefCell::new(HashMap::new());
    static SMB2_FTRACKER_LRU: std::cell::RefCell<Vec<Dce2Smb2FtrackerLruEntry>> = 
        std::cell::RefCell::new(Vec::new());
}

/// Get key for session cache lookup (ground dce_smb2_utils.cc:35-52)
pub fn get_key(sid: u64) -> u64 {
    // Simplified - would extract flow key components
    // In ground: cip, sip, mplsLabel, dport, cgroup, sgroup, addressSpaceId, vlan_tag, sid, tenant_id
    sid
}

/// Find session tracker by SID in SSD (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_find_sid_in_ssd(ssd: &Dce2Smb2SsnData, sid: u64) -> Option<&Dce2Smb2SessionTracker> {
    ssd.session_trackers.get(&sid)
}

/// Find session tracker by SID in SSD (mutable)
pub fn dce2_smb2_find_sid_in_ssd_mut(ssd: &mut Dce2Smb2SsnData, sid: u64) -> Option<&mut Dce2Smb2SessionTracker> {
    ssd.session_trackers.get_mut(&sid)
}

/// Insert session tracker in SSD (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_insert_sid_in_ssd(ssd: &mut Dce2Smb2SsnData, sid: u64, tracker: Dce2Smb2SessionTracker) {
    ssd.session_trackers.insert(sid, tracker);
}

/// Find session in global cache or create new (ground dce_smb2_utils.cc:54-72)
pub fn dce2_smb_session_cache_find_else_create(sid: u64) -> Option<Dce2Smb2SessionTracker> {
    SMB2_SESSION_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        
        if let Some(entry) = cache.get_mut(&sid) {
            // Update last access time
            entry.last_access = 0;  // Would use actual timestamp
            return Some(entry.session_tracker.clone());
        }
        
        // Create new session tracker
        let tracker = Dce2Smb2SessionTracker {
            session_id: sid,
            tree_trackers: HashMap::new(),
        };
        
        let entry = SmbSessionCacheEntry {
            sid,
            session_tracker: tracker.clone(),
            last_access: 0,
        };
        
        cache.insert(sid, entry);
        Some(tracker)
    })
}

/// Find else create SID tracker (ground dce_smb2_utils.cc:54-72)
pub fn dce2_smb2_find_else_create_sid(
    ssd: &mut Dce2Smb2SsnData,
    sid: u64,
    force_cache_update: bool,
) -> Option<Dce2Smb2SessionTracker> {
    // Local MAP search
    if let Some(tracker) = dce2_smb2_find_sid_in_ssd(ssd, sid) {
        if force_cache_update {
            // Force update LRU in global cache
            dce2_smb_session_cache_find_else_create(sid);
        }
        return Some(tracker.clone());
    }
    
    // Global Hash Search
    let tracker = dce2_smb_session_cache_find_else_create(sid)?;
    dce2_smb2_insert_sid_in_ssd(ssd, sid, tracker.clone());
    
    Some(tracker)
}

/// Insert TID (Tree ID) tracker (ground dce_smb2_utils.cc:75-110)
pub fn dce2_smb2_insert_tid(
    ssd: &mut Dce2Smb2SsnData,
    tid: u32,
    share_type: u8,
    str: &mut Dce2Smb2SessionTracker,
) -> Option<Dce2Smb2TreeTracker> {
    // Check if we should skip disk shares
    if share_type == 0x00 && ssd.revalidate_count == 0 {
        // Would check max_file_depth and config
        // For now, allow all
    }
    
    // Check if TID already exists
    if let Some(ttracker) = str.tree_trackers.get(&tid) {
        return Some(ttracker.clone());
    }
    
    // Create new tree tracker
    let ttracker = Dce2Smb2TreeTracker {
        tree_id: tid,
        file_trackers: HashMap::new(),
    };
    
    str.tree_trackers.insert(tid, ttracker.clone());
    Some(ttracker)
}

/// Find TID tracker in session (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_find_tid(str: &Dce2Smb2SessionTracker, tid: u32) -> Option<&Dce2Smb2TreeTracker> {
    str.tree_trackers.get(&tid)
}

/// Find TID tracker in session (mutable)
pub fn dce2_smb2_find_tid_mut(str: &mut Dce2Smb2SessionTracker, tid: u32) -> Option<&mut Dce2Smb2TreeTracker> {
    str.tree_trackers.get_mut(&tid)
}

/// Insert file tracker in tree (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_insert_fid(
    ttr: &mut Dce2Smb2TreeTracker,
    fid: u64,
    file_tracker: Dce2Smb2FileTracker,
) {
    ttr.file_trackers.insert(fid, file_tracker);
}

/// Find file tracker in tree (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_find_fid(ttr: &Dce2Smb2TreeTracker, fid: u64) -> Option<&Dce2Smb2FileTracker> {
    ttr.file_trackers.get(&fid)
}

/// Find file tracker in tree (mutable)
pub fn dce2_smb2_find_fid_mut(ttr: &mut Dce2Smb2TreeTracker, fid: u64) -> Option<&mut Dce2Smb2FileTracker> {
    ttr.file_trackers.get_mut(&fid)
}

/// Remove file tracker from tree (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_remove_fid(ttr: &mut Dce2Smb2TreeTracker, fid: u64) -> Option<Dce2Smb2FileTracker> {
    ttr.file_trackers.remove(&fid)
}

/// Remove TID tracker from session (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_remove_tid(str: &mut Dce2Smb2SessionTracker, tid: u32) -> Option<Dce2Smb2TreeTracker> {
    str.tree_trackers.remove(&tid)
}

/// Add file tracker to LRU list (ground dce_smb2_utils.cc:115-140)
pub fn dce2_smb2_ftracker_lru_add(file_tracker: Dce2Smb2FileTracker) {
    SMB2_FTRACKER_LRU.with(|lru| {
        let mut lru = lru.borrow_mut();
        
        let entry = Dce2Smb2FtrackerLruEntry {
            file_id: file_tracker.file_id,
            file_tracker,
        };
        
        // Add to front of LRU
        lru.insert(0, entry);
        
        // Trim if exceeds max size
        if lru.len() > 10000 {
            lru.pop();
        }
    });
}

/// Find file tracker in LRU list (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_ftracker_lru_find(file_id: u64) -> Option<Dce2Smb2FileTracker> {
    SMB2_FTRACKER_LRU.with(|lru| {
        let lru = lru.borrow();
        
        for entry in lru.iter() {
            if entry.file_id == file_id {
                return Some(entry.file_tracker.clone());
            }
        }
        
        None
    })
}

/// Remove file tracker from LRU list (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_ftracker_lru_remove(file_id: u64) -> Option<Dce2Smb2FileTracker> {
    SMB2_FTRACKER_LRU.with(|lru| {
        let mut lru = lru.borrow_mut();
        
        if let Some(pos) = lru.iter().position(|e| e.file_id == file_id) {
            let entry = lru.remove(pos);
            return Some(entry.file_tracker);
        }
        
        None
    })
}

/// Clear session cache (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_clear_session_cache() {
    SMB2_SESSION_CACHE.with(|cache| {
        cache.borrow_mut().clear();
    });
}

/// Clear file tracker LRU (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_clear_ftracker_lru() {
    SMB2_FTRACKER_LRU.with(|lru| {
        lru.borrow_mut().clear();
    });
}

/// Update session cache entry (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_update_session_cache(sid: u64, tracker: Dce2Smb2SessionTracker) {
    SMB2_SESSION_CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        
        let entry = SmbSessionCacheEntry {
            sid,
            session_tracker: tracker,
            last_access: 0,  // Would use actual timestamp
        };
        
        cache.insert(sid, entry);
    });
}

/// Cleanup SMB2 session (ground dce_smb2_utils.cc:400-450)
pub fn dce2_smb2_cleanup_session(ssd: &mut Dce2Smb2SsnData) {
    ssd.session_trackers.clear();
    ssd.ftracker_tcp = None;
    ssd.revalidate_count = 0;
}

/// Reset SMB2 session (ground dce_smb2_utils.cc helper)
pub fn dce2_smb2_reset_session(ssd: &mut Dce2Smb2SsnData) {
    dce2_smb2_cleanup_session(ssd);
    dce2_smb2_clear_ftracker_lru();
}
