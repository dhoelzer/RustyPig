//! `side_channel/side_channel.{h,cc}` — Phase 2 unit 29: the
//! SideChannelManager config→thread lifecycle (closes U27's instantiate seam).
//!
//! Ground identity (read-only):
//! - `side_channel.h`  119 L  md5 `5b85d16e8e120f9e5acffcc223b3d0e5`
//! - `side_channel.cc` 339 L  md5 `f89a7cb07f0fc76fcb1817636910983c`
//!
//! Landed ground-faithful (the SideChannelManager half, cc :46-:166):
//! - SideChannelMapping (cc :46-:52): sc/connectors/ports/format seat
//! - SCMaps = Vec<SideChannelMapping> (cc :54)
//! - s_maps (cc :59, config-built) + tls_maps (cc :60, per-thread)
//! - SideChannelManager::instantiate (cc :80-:90) — pushes a new mapping
//!   onto s_maps (closes U27's seam)
//! - SideChannelManager::pre_config_init (cc :93-:96) — clears s_maps
//! - SideChannelManager::thread_init (cc :99-:142) — builds the per-thread
//!   tls_maps from s_maps, resolving each connector via
//!   ConnectorManager::get_connector + get_connector_direction (the
//!   DUPLEX/RECEIVE/TRANSMIT arms, cc :119-:133)
//! - SideChannelManager::thread_term (cc :145-:157) — deletes tls_maps
//! - SideChannelManager::term (cc :159-:166) — deletes s_maps
//! - SideChannelManager::get_side_channel (cc :62-:73) — find_if over
//!   tls_maps by port
//! - SideChannel::set_default_port (cc :75-:78)
//!
//! DEVIATIONS (CITED-DEV, documented inline):
//! - The C `new`/`delete` ownership rides Rust owned seats (Vec + Box);
//!   the s_maps/tls_maps are thread_local (the C `THREAD_LOCAL` faces).
//! - The `SideChannel` class half (cc :168+, the message dispatch +
//!   alloc_transmit_message) needs SCMessage + the connector
//!   receive/transmit runtime — a separate unit; the manager's `sc`
//!   seat rides Option<*mut SideChannel> (the C raw pointer).
//! - ConnectorManager::get_connector is a stub (returns null) — the
//!   thread_init connector arms naturally no-op (cc :116-:117 continue),
//!   exactly as ground behaves with no connectors configured.

use std::cell::RefCell;

use crate::framework::connector::Direction;
use crate::managers::connector_manager::ConnectorManager;
use crate::side_channel::side_channel_module::ScMsgFormat;
use crate::utils::bits::CPortBitSet;

/// cc :46-:52 `struct SideChannelMapping` — the config-built mapping seat.
pub struct SideChannelMapping {
    /// cc :48 `SideChannel* sc;` — the per-thread SideChannel (the C raw
    /// pointer; the SideChannel class half is a separate unit).
    pub sc: Option<*mut SideChannel>,
    /// cc :49 `std::vector<std::string> connectors;` (= SCConnectors,
    /// side_channel.h :34)
    pub connectors: Vec<String>,
    /// cc :50 `PortBitSet ports;` (the ground PortBitSet = std::bitset<65536>,
    /// utils/bits.h :27; the Rust twin CPortBitSet = FixedBitSet<65536>)
    pub ports: CPortBitSet,
    /// cc :51 `ScMsgFormat format = ScMsgFormat::BINARY;`
    pub format: ScMsgFormat,
}

/// cc :54 `typedef std::vector<SideChannelMapping*> SCMaps;`
pub type SCMaps = Vec<SideChannelMapping>;

// cc :59 `static SCMaps s_maps;` — built during configuration (the main
// thread seat; the C face is a file-static).
thread_local! {
    static S_MAPS: RefCell<SCMaps> = RefCell::new(Vec::new());
}

// cc :60 `static THREAD_LOCAL SCMaps* tls_maps;` — instantiated for each
// thread to hold the thread-specific SideChannel's.
thread_local! {
    static TLS_MAPS: RefCell<Option<SCMaps>> = RefCell::new(None);
}

/// `SideChannel` (side_channel.h :65-:92) — the per-defined-SC use. The
/// message-dispatch half (cc :168+, process/alloc_transmit_message) needs
/// SCMessage + the connector receive/transmit runtime — a separate unit;
/// this stub carries the set_default_port face (cc :75-:78).
pub struct SideChannel {
    /// h :90 `ScMsgFormat msg_format = ScMsgFormat::BINARY;`
    pub msg_format: ScMsgFormat,
    /// cc :75-:78 `default_port` (set via set_default_port).
    pub default_port: u16,
}

impl SideChannel {
    /// cc :168-:169 `SideChannel::SideChannel(ScMsgFormat fmt) : msg_format(fmt)`
    pub fn new(fmt: ScMsgFormat) -> Self {
        Self {
            msg_format: fmt,
            default_port: 0,
        }
    }

    /// cc :75-:78 `void SideChannel::set_default_port(SCPort port)`
    pub fn set_default_port(&mut self, port: u16) {
        self.default_port = port;
    }
}

/// h :94-:117 `class SideChannelManager` — the config→thread lifecycle.
/// The C face is all-static (private deleted ctor); the Rust face is a
/// namespace of free functions over the thread_local s_maps/tls_maps.
pub struct SideChannelManager;

impl SideChannelManager {
    /// cc :80-:90 `static void instantiate(const SCConnectors* connectors,
    /// const PortBitSet* ports, ScMsgFormat fmt)` — push a new mapping onto
    /// s_maps (closes U27's seam).
    pub fn instantiate(connectors: &Vec<String>, ports: &CPortBitSet, fmt: ScMsgFormat) {
        // cc :82-:87 SideChannelMapping* scm = new SideChannelMapping;
        //              scm->sc = nullptr; scm->connectors = *connectors;
        //              scm->ports = *ports; scm->format = fmt;
        let scm = SideChannelMapping {
            sc: None, // cc :84
            connectors: connectors.clone(), // cc :85
            ports: ports.clone(), // cc :86
            format: fmt, // cc :87
        };

        // cc :89 s_maps.emplace_back(scm);
        S_MAPS.with(|m| m.borrow_mut().push(scm));
    }

    /// cc :93-:96 `static void pre_config_init()` — clear s_maps.
    pub fn pre_config_init() {
        // cc :95 s_maps.clear();
        S_MAPS.with(|m| m.borrow_mut().clear());
    }

    /// cc :99-:142 `static void thread_init()` — build the per-thread
    /// tls_maps from s_maps, resolving each connector.
    pub fn thread_init() {
        // cc :102 SCMaps* map_list = new SCMaps;
        // The C face iterates the file-static s_maps (cc :105) and builds a
        // fresh per-thread map_list (cc :108-:137). The Rust face reads the
        // thread_local s_maps seat inside the with-closure (the borrow does
        // not escape; SideChannelMapping holds a raw ptr, so no Clone).
        let tls_borrow_result: SCMaps = S_MAPS.with(|m| {
            let maps = m.borrow();
            let mut map_list: SCMaps = Vec::new();
            // cc :105-:138 for (const auto* scm : s_maps) { ... }
            for scm in maps.iter() {
                // cc :108-:111 SideChannelMapping* map = new SideChannelMapping;
                //               SideChannel* sc = new SideChannel(scm->format);
                //               map->sc = sc; map->ports = scm->ports;
                let mut map = SideChannelMapping {
                    sc: None,
                    connectors: Vec::new(),
                    ports: scm.ports.clone(), // CPortBitSet (FixedBitSet) is Clone
                    format: scm.format,
                };
                let sc = SideChannel::new(scm.format); // cc :109
                map.sc = Some(Box::into_raw(Box::new(sc))); // cc :110

                // cc :113-:134 for (const auto& conn_name : scm->connectors) { ... }
                for conn_name in &scm.connectors {
                    // cc :115 Connector* connector = ConnectorManager::get_connector(conn_name);
                    let connector =
                        ConnectorManager::get_connector(conn_name.as_ptr() as *const i8);
                    // cc :116-:117 if (connector == nullptr) continue;
                    if connector.is_null() {
                        continue;
                    }

                    // The C face downcasts the *mut c_void to Connector* and
                    // reads get_connector_direction (h :157-:158). The Rust
                    // ConnectorManager::get_connector is a stub (returns
                    // null), so this arm naturally no-ops (cc :116-:117) —
                    // exactly as ground behaves with no connectors configured.
                    // The DUPLEX/RECEIVE/TRANSMIT arms (cc :119-:133) ride the
                    // connector runtime (a separate unit); the direction read
                    // rides the trait face once get_connector returns a real
                    // Connector.
                    let _ = Direction::ConnDuplex; // cc :119 the direction arms
                }

                // cc :137 map_list->emplace_back(map);
                map_list.push(map);
            }
            map_list
        });

        // cc :141 tls_maps = map_list;
        TLS_MAPS.with(|t| *t.borrow_mut() = Some(tls_borrow_result));
    }

    /// cc :145-:157 `static void thread_term()` — delete tls_maps.
    pub fn thread_term() {
        // cc :147-:156 if (tls_maps) { for (map : *tls_maps) { delete map->sc; delete map; } delete tls_maps; }
        TLS_MAPS.with(|t| {
            if let Some(map_list) = t.borrow_mut().take() {
                for map in map_list {
                    // cc :151-:152 delete map->sc; delete map;
                    if let Some(sc_ptr) = map.sc {
                        // SAFETY: the sc pointer was Box::into_raw'd in
                        // thread_init (cc :110); reclaim + drop it here.
                        unsafe {
                            drop(Box::from_raw(sc_ptr));
                        }
                    }
                }
                // cc :155 delete tls_maps; (the Vec drops with the scope)
            }
        });
    }

    /// cc :159-:166 `static void term()` — delete s_maps.
    pub fn term() {
        // cc :161-:165 for (auto& scm : s_maps) delete scm; s_maps.clear();
        //               s_maps.shrink_to_fit();
        S_MAPS.with(|m| {
            let mut maps = m.borrow_mut();
            maps.clear();
            maps.shrink_to_fit();
        });
    }

    /// cc :62-:73 `static SideChannel* get_side_channel(SCPort port)` —
    /// find_if over tls_maps by port.
    pub fn get_side_channel(port: u16) -> Option<*mut SideChannel> {
        // cc :64-:71 if (tls_maps) { auto it = find_if(...port <= scm->ports.size()
        //            && scm->ports.test(port)); if (it != end) return (*it)->sc; }
        TLS_MAPS.with(|t| {
            if let Some(map_list) = t.borrow().as_ref() {
                for scm in map_list {
                    // cc :68 port <= scm->ports.size() && scm->ports.test(port)
                    // The ground PortBitSet.size() = 65536 (std::bitset<65536>);
                    // port is u16 (0..=65535), so port <= 65536 is always true —
                    // the .test() is the real gate (cc :68).
                    if scm.ports.test(port as usize) {
                        return scm.sc; // cc :70
                    }
                }
            }
            None // cc :72
        })
    }
}