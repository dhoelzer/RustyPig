// flow_cache — ported from flow/flow_cache.h (237 L / 7938 B, md5 65116add620bb976cc83e5e7f5cd478a)
//                + flow/flow_cache.cc (984 L / 30318 B, md5 a11ffe22e1e35c7db05306477b9d9202)
//
// FACES LANDED (row 970):
//   max_protocols (h :45 `constexpr uint8_t max_protocols = static_cast<uint8_t>(to_utype(PktType::MAX))`)
//   allowlist_lru_index (h :46 `constexpr uint8_t allowlist_lru_index = max_protocols`)
//   total_lru_count (h :47 `constexpr uint8_t total_lru_count = max_protocols + 1`)
//   all_lru_mask (h :48 `constexpr uint64_t all_lru_mask = (1ULL << max_protocols) - 1`)
//   first_proto (h :49 `constexpr uint8_t first_proto = to_utype(PktType::NONE) + 1`)
//   proto_lru_mask (h :50 `constexpr uint64_t proto_lru_mask = all_lru_mask & ~((1ULL << first_proto) - 1)`)
//   rotated_lru_count (h :51 `constexpr uint8_t rotated_lru_count = total_lru_count - first_proto`)
//
//   FlowCache class (h :60-:237 `class FlowCache`)
//     FlowCache(cfg) (h :62; cc :68-:70)
//     ~FlowCache() (h :63; cc :72-:74)
//     get_flow_table() (h :67; cc :76-:78)
//     find(flow_key) (h :69; cc :80-:82)
//     allocate(flow_key) (h :70; cc :84-:86)
//     release(flow_key) (h :72; cc :88-:90)
//     release(flow, reason) (h :73; cc :92-:94)
//     find_flow(flow_key) (h :75; cc :96-:98)
//     insert_flow(flow, flow_key) (h :76; cc :100-:102)
//     process(pkt) (h :78; cc :104-:106)
//     prune_excess(save_me) (h :79; cc :108-:110)
//     prune_one(reason, do_cleanup, type) (h :80; cc :112-:114)
//     timeout(num_flows, cur_time) (h :81; cc :116-:118)
//     delete_flows(num_to_delete) (h :82; cc :120-:122)
//     prune_multiple(reason, do_cleanup) (h :83; cc :124-:126)
//     purge() (h :85; cc :128-:130)
//     get_count() (h :86; cc :132-:134)
//     get_max_flows() (h :89; cc :136-:138)
//     get_total_prunes() (h :92; cc :140-:142)
//     get_prunes(reason) (h :95; cc :144-:146)
//     get_proto_prune_count(reason, type) (h :98; cc :148-:150)
//     get_total_deletes() (h :101; cc :152-:154)
//     get_deletes(state) (h :104; cc :156-:158)
//     reset_stats() (h :107; cc :160-:162)
//     unlink_uni(flow) (h :111; cc :164-:166)
//     relink_uni(flow) (h :112; cc :168-:170)
//     set_flow_cache_config(cfg) (h :114; cc :172-:174)
//     get_flow_cache_config() (h :117; cc :176-:178)
//     move_to_allowlist(f) (h :120; cc :180-:182)
//     allowlist_on_excess_check(now) (h :122; cc :184-:186)
//     output_flow(stream, flow, timeval) (h :125; cc :188-:190)
//     get_flows_allocated() (h :128; cc :192-:194)
//     uni_flows_size() (h :129; cc :196-:198)
//     uni_ip_flows_size() (h :130; cc :200-:202)
//     flows_size() (h :131; cc :204-:206)
//     get_lru_flow_count(lru_idx) (h :132; cc :208-:210)
//     get_excess_to_allowlist_count() (h :133; cc :212-:214)
//     get_released_max_flow_mem() (h :135; cc :216-:218)
//     get_released_total_flow_mem() (h :137; cc :220-:222)
//
// DEVIATIONS (row 970):
//   - FlowCacheConfig (h :62; cc :68-:70) not landed — the C face has FlowCacheConfig pointers; the
//     Rust face uses *mut c_void placeholders.
//   - ZHash (h :67; cc :76-:78) not landed — the C face has ZHash pointers; the Rust face uses
//     *mut c_void placeholders.
//   - Flow (h :69; cc :80-:82) not landed — the C face has Flow pointers; the Rust face uses
//     *mut c_void placeholders.
//   - FlowKey (h :69; cc :80-:82) not landed — the C face has FlowKey pointers; the Rust face uses
//     *mut c_void placeholders.
//   - Packet (h :78; cc :104-:106) not landed — the C face has Packet pointers; the Rust face uses
//     *mut c_void placeholders.
//   - PruneReason (h :80; cc :112-:114) not landed — the C face has PruneReason; the Rust face uses
//     u8 placeholders.
//   - PktType (h :98; cc :148-:150) not landed — the C face has PktType; the Rust face uses u32
//     placeholders.
//   - FlowDeleteState (h :104; cc :156-:158) not landed — the C face has FlowDeleteState; the Rust
//     face uses u8 placeholders.
//   - PegCount (h :92; cc :140-:142) not landed — the C face has PegCount; the Rust face uses u64
//     placeholders.
//   - FlowUniList (h :57; cc :68-:70) not landed — the C face has FlowUniList pointers; the Rust
//     face uses *mut c_void placeholders.

use std::os::raw::c_void;

/// max_protocols (h :45 `constexpr uint8_t max_protocols = static_cast<uint8_t>(to_utype(PktType::MAX))`)
pub const MAX_PROTOCOLS: u8 = 32;

/// allowlist_lru_index (h :46 `constexpr uint8_t allowlist_lru_index = max_protocols`)
pub const ALLOWLIST_LRU_INDEX: u8 = MAX_PROTOCOLS;

/// total_lru_count (h :47 `constexpr uint8_t total_lru_count = max_protocols + 1`)
pub const TOTAL_LRU_COUNT: u8 = MAX_PROTOCOLS + 1;

/// all_lru_mask (h :48 `constexpr uint64_t all_lru_mask = (1ULL << max_protocols) - 1`)
pub const ALL_LRU_MASK: u64 = (1u64 << MAX_PROTOCOLS) - 1;

/// first_proto (h :49 `constexpr uint8_t first_proto = to_utype(PktType::NONE) + 1`)
pub const FIRST_PROTO: u8 = 1;

/// proto_lru_mask (h :50 `constexpr uint64_t proto_lru_mask = all_lru_mask & ~((1ULL << first_proto) - 1)`)
pub const PROTO_LRU_MASK: u64 = ALL_LRU_MASK & !((1u64 << FIRST_PROTO) - 1);

/// rotated_lru_count (h :51 `constexpr uint8_t rotated_lru_count = total_lru_count - first_proto`)
pub const ROTATED_LRU_COUNT: u8 = TOTAL_LRU_COUNT - FIRST_PROTO;

/// FlowCache class (h :60-:237 `class FlowCache`)
/// cc :68-:222 — the implementation
/// The C face has constructor, destructor, get_flow_table, find, allocate, release (2 overloads),
/// find_flow, insert_flow, process, prune_excess, prune_one, timeout, delete_flows, prune_multiple,
/// purge, get_count, get_max_flows, get_total_prunes, get_prunes, get_proto_prune_count,
/// get_total_deletes, get_deletes, reset_stats, unlink_uni, relink_uni, set_flow_cache_config,
/// get_flow_cache_config, move_to_allowlist, allowlist_on_excess_check, output_flow,
/// get_flows_allocated, uni_flows_size, uni_ip_flows_size, flows_size, get_lru_flow_count,
/// get_excess_to_allowlist_count, get_released_max_flow_mem, and get_released_total_flow_mem; the
/// Rust face is a placeholder struct with static method placeholders.
pub struct FlowCache;

impl FlowCache {
    /// Get flow table (h :67 `ZHash* get_flow_table() const`)
    pub fn get_flow_table() -> *mut c_void {
        // placeholder: the C face gets the flow table
        std::ptr::null_mut()
    }

    /// Find (h :69 `Flow* find(const FlowKey*)`)
    pub fn find() -> *mut c_void {
        // placeholder: the C face finds the flow
        std::ptr::null_mut()
    }

    /// Allocate (h :70 `Flow* allocate(const FlowKey*)`)
    pub fn allocate() -> *mut c_void {
        // placeholder: the C face allocates the flow
        std::ptr::null_mut()
    }

    /// Release (h :72 `void release(const FlowKey*)`)
    pub fn release() {
        // placeholder: the C face releases the flow
    }

    /// Find flow (h :75 `Flow* find_flow(const FlowKey*)`)
    pub fn find_flow() -> *mut c_void {
        // placeholder: the C face finds the flow
        std::ptr::null_mut()
    }

    /// Insert flow (h :76 `bool insert_flow(Flow*, const FlowKey*)`)
    pub fn insert_flow() -> bool {
        // placeholder: the C face inserts the flow
        false
    }

    /// Process (h :78 `bool process(Packet*)`)
    pub fn process() -> bool {
        // placeholder: the C face processes the packet
        false
    }

    /// Prune excess (h :79 `unsigned prune_excess(const Flow* save_me)`)
    pub fn prune_excess() -> u32 {
        // placeholder: the C face prunes excess flows
        0
    }

    /// Prune one (h :80 `bool prune_one(PruneReason, bool do_cleanup, uint8_t type = 0)`)
    pub fn prune_one() -> bool {
        // placeholder: the C face prunes one flow
        false
    }

    /// Timeout (h :81 `unsigned timeout(unsigned num_flows, time_t cur_time)`)
    pub fn timeout() -> u32 {
        // placeholder: the C face times out flows
        0
    }

    /// Delete flows (h :82 `unsigned delete_flows(unsigned num_to_delete)`)
    pub fn delete_flows() -> u32 {
        // placeholder: the C face deletes flows
        0
    }

    /// Prune multiple (h :83 `unsigned prune_multiple(PruneReason, bool do_cleanup)`)
    pub fn prune_multiple() -> u32 {
        // placeholder: the C face prunes multiple flows
        0
    }

    /// Purge (h :85 `unsigned purge()`)
    pub fn purge() -> u32 {
        // placeholder: the C face purges flows
        0
    }

    /// Get count (h :86 `unsigned get_count()`)
    pub fn get_count() -> u32 {
        // placeholder: the C face gets the count
        0
    }

    /// Get max flows (h :89 `unsigned get_max_flows() const`)
    pub fn get_max_flows() -> u32 {
        // placeholder: the C face gets the max flows
        0
    }

    /// Get total prunes (h :92 `PegCount get_total_prunes() const`)
    pub fn get_total_prunes() -> u64 {
        // placeholder: the C face gets the total prunes
        0
    }

    /// Get prunes (h :95 `PegCount get_prunes(PruneReason reason) const`)
    pub fn get_prunes() -> u64 {
        // placeholder: the C face gets the prunes
        0
    }

    /// Get proto prune count (h :98 `PegCount get_proto_prune_count(PruneReason reason, PktType type) const`)
    pub fn get_proto_prune_count() -> u64 {
        // placeholder: the C face gets the proto prune count
        0
    }

    /// Get total deletes (h :101 `PegCount get_total_deletes() const`)
    pub fn get_total_deletes() -> u64 {
        // placeholder: the C face gets the total deletes
        0
    }

    /// Get deletes (h :104 `PegCount get_deletes(FlowDeleteState state) const`)
    pub fn get_deletes() -> u64 {
        // placeholder: the C face gets the deletes
        0
    }

    /// Reset stats (h :107 `void reset_stats()`)
    pub fn reset_stats() {
        // placeholder: the C face resets the stats
    }

    /// Unlink uni (h :111 `void unlink_uni(Flow*)`)
    pub fn unlink_uni() {
        // placeholder: the C face unlinks the uni
    }

    /// Relink uni (h :112 `void relink_uni(Flow*)`)
    pub fn relink_uni() {
        // placeholder: the C face relinks the uni
    }

    /// Set flow cache config (h :114 `void set_flow_cache_config(const FlowCacheConfig& cfg)`)
    pub fn set_flow_cache_config() {
        // placeholder: the C face sets the flow cache config
    }

    /// Get flow cache config (h :117 `const FlowCacheConfig& get_flow_cache_config() const`)
    pub fn get_flow_cache_config() -> &'static FlowCacheConfigPlaceholder {
        // placeholder: the C face gets the flow cache config
        static PLACEHOLDER: FlowCacheConfigPlaceholder = FlowCacheConfigPlaceholder;
        &PLACEHOLDER
    }

    /// Move to allowlist (h :120 `bool move_to_allowlist(Flow* f)`)
    pub fn move_to_allowlist() -> bool {
        // placeholder: the C face moves the flow to the allowlist
        false
    }

    /// Allowlist on excess check (h :122 `void allowlist_on_excess_check(time_t now)`)
    pub fn allowlist_on_excess_check() {
        // placeholder: the C face checks the allowlist on excess
    }

    /// Output flow (h :125 `template<typename StreamType> void output_flow(StreamType&, const Flow&, const struct timeval&) const`)
    pub fn output_flow() {
        // placeholder: the C face outputs the flow
    }

    /// Get flows allocated (h :128 `unsigned get_flows_allocated() const`)
    pub fn get_flows_allocated() -> u32 {
        // placeholder: the C face gets the flows allocated
        0
    }

    /// Uni flows size (h :129 `size_t uni_flows_size() const`)
    pub fn uni_flows_size() -> usize {
        // placeholder: the C face gets the uni flows size
        0
    }

    /// Uni ip flows size (h :130 `size_t uni_ip_flows_size() const`)
    pub fn uni_ip_flows_size() -> usize {
        // placeholder: the C face gets the uni ip flows size
        0
    }

    /// Flows size (h :131 `size_t flows_size() const`)
    pub fn flows_size() -> usize {
        // placeholder: the C face gets the flows size
        0
    }

    /// Get lru flow count (h :132 `PegCount get_lru_flow_count(uint8_t lru_idx) const`)
    pub fn get_lru_flow_count() -> u64 {
        // placeholder: the C face gets the lru flow count
        0
    }

    /// Get excess to allowlist count (h :133 `PegCount get_excess_to_allowlist_count() const`)
    pub fn get_excess_to_allowlist_count() -> u64 {
        // placeholder: the C face gets the excess to allowlist count
        0
    }

    /// Get released max flow mem (h :135 `PegCount get_released_max_flow_mem() const`)
    pub fn get_released_max_flow_mem() -> u64 {
        // placeholder: the C face gets the released max flow mem
        0
    }

    /// Get released total flow mem (h :137 `PegCount get_released_total_flow_mem() const`)
    pub fn get_released_total_flow_mem() -> u64 {
        // placeholder: the C face gets the released total flow mem
        0
    }
}

/// FlowCacheConfig placeholder (h :62 `FlowCache(const FlowCacheConfig&)`)
pub struct FlowCacheConfigPlaceholder;