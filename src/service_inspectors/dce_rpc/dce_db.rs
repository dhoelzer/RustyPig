// dce_db - ported from service_inspectors/dce_rpc/dce_db.h (116 L)
// Original: 116 lines, md5: 7e4d515d4dda7cc58e25f29ad330e5ff @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses C++ templates with virtual methods; Rust uses generics without vtables
// - ground uses std::unordered_map; Rust uses std::collections::HashMap
// - ground uses raw pointers (Value* with delete); Rust uses owned values
// - ground has garbage_collection flag for manual memory; Rust uses RAII (auto cleanup)
// - ground returns nullptr on Find miss; Rust returns Option<&V>
// - ground has get_all_entry() returning vector<pair>; Rust uses HashMap::iter()

use std::collections::HashMap;

/// DCE2_Db - generic database trait (ground dce_db.h:32-39)
/// Ground: virtual Insert/Find/Remove/GetSize/get_all_entry
/// Rust: trait with default implementations via HashMap
pub trait Dce2Db<K, V> {
    fn insert(&mut self, key: K, value: V) -> bool;
    fn find(&self, key: &K) -> Option<&V>;
    fn find_mut(&mut self, key: &K) -> Option<&mut V>;
    fn remove(&mut self, key: &K) -> Option<V>;
    fn get_size(&self) -> usize;
    fn get_all_entries(&self) -> Vec<(K, V)> where K: Clone, V: Clone;
}

/// DCE2_DbMap - HashMap-backed database (ground dce_db.h:41-113)
/// Ground: template<class Key, class Value, class Hash> with unordered_map
/// Rust: generic struct with HashMap, no hash customization (Rust HashMap uses SipHash by default)
#[derive(Debug, Clone)]
pub struct Dce2DbMap<K, V> {
    map: HashMap<K, V>,
    /// Ground: garbage_collection flag for manual delete; Rust: unused (RAII handles cleanup)
    #[allow(dead_code)]
    garbage_collection: bool,
}

impl<K, V> Dce2DbMap<K, V> {
    /// Constructor (ground dce_db.h:44)
    /// Ground: DCE2_DbMap(bool gc = true)
    /// Rust: garbage_collection parameter ignored (RAII auto-cleanup)
    pub fn new(_gc: bool) -> Self {
        Self {
            map: HashMap::new(),
            garbage_collection: _gc,
        }
    }
}

impl<K, V> Dce2Db<K, V> for Dce2DbMap<K, V>
where
    K: std::hash::Hash + Eq,
{
    /// Insert key-value pair (ground dce_db.h:75-78)
    /// Ground: return Map.insert(make_pair(key,data)).second (true if inserted, false if key exists)
    fn insert(&mut self, key: K, value: V) -> bool {
        self.map.insert(key, value).is_none()
    }

    /// Find value by key (ground dce_db.h:80-86)
    /// Ground: return elem->second if found, nullptr if not
    /// Rust: return Some(&value) if found, None if not
    fn find(&self, key: &K) -> Option<&V> {
        self.map.get(key)
    }

    /// Find mutable value by key (Rust extension - ground has no mutable variant)
    fn find_mut(&mut self, key: &K) -> Option<&mut V> {
        self.map.get_mut(key)
    }

    /// Remove key-value pair (ground dce_db.h:88-97)
    /// Ground: delete elem->second if garbage_collection, then erase
    /// Rust: remove and return owned value (RAII auto-cleanup)
    fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key)
    }

    /// Get database size (ground dce_db.h:67-70)
    /// Ground: return Map.size()
    fn get_size(&self) -> usize {
        self.map.len()
    }

    /// Get all entries as vector (ground dce_db.h:99-105)
    /// Ground: return vector<pair<Key, Value>> via std::copy(Map.begin(), Map.end(), back_inserter)
    /// Rust: collect HashMap::iter() into Vec
    fn get_all_entries(&self) -> Vec<(K, V)>
    where
        K: Clone,
        V: Clone,
    {
        self.map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }
}

impl<K, V> Default for Dce2DbMap<K, V> {
    fn default() -> Self {
        Self::new(true)
    }
}

/// Database factory function (ground usage pattern in dce_smb_utils.cc, dce_tcp.cc)
/// Ground: DCE2_DbMap<uint64_t, DCE2_SmbSsnData*, Smb2SidHashKey>* db = new DCE2_DbMap(...)
/// Rust: create Dce2DbMap with appropriate key/value types
pub fn dce_db_create<K, V>(_gc: bool) -> Dce2DbMap<K, V>
where
    K: std::hash::Hash + Eq,
{
    Dce2DbMap::new(_gc)
}

/// Check if database is empty (Rust extension)
pub fn dce_db_is_empty<K, V>(db: &Dce2DbMap<K, V>) -> bool
where
    K: std::hash::Hash + Eq,
{
    db.get_size() == 0
}

/// Clear all entries (Rust extension - ground has no clear method, uses destructor)
pub fn dce_db_clear<K, V>(db: &mut Dce2DbMap<K, V>)
where
    K: std::hash::Hash + Eq,
{
    // Ground: destructor deletes all entries if garbage_collection
    // Rust: HashMap::clear() + RAII auto-cleanup
    // Note: this requires rebuilding the HashMap since Dce2DbMap doesn't expose clear()
    *db = Dce2DbMap::new(true);
}
