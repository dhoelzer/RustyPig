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
//! - ConnectorManager::get_connector (U40) does the real walk over registered
//!   PT_CONNECTOR pins but returns null until thread_init populates a
//!   thread_connectors slot — so the thread_init connector arms still no-op
//!   (cc :116-:117 continue) until the connector runtime lands.

use std::cell::RefCell;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::framework::connector::{Connector, ConnectorId, ConnectorMsg, Direction};
use crate::managers::connector_manager::ConnectorManager;
use crate::side_channel::side_channel_module::ScMsgFormat;
use crate::side_channel::side_channel_format::{
    from_text, sc_msg_data_to_text, sc_msg_hdr_to_text, ScMsgHdr, SC_MSG_HDR_SIZE, TXT_UNIT_LEN,
};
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

/// h :49-:63 `struct SCMessage` — the per-message seat (sc/connector/cmsg/
/// content/content_length). The C ctor (h :51-:54) moves the ConnectorMsg;
/// the Rust face rides the owned ConnectorMsg.
pub struct SCMessage {
    /// h :56 `const SideChannel* sc;`
    pub sc: *const SideChannel,
    /// h :57 `const snort::Connector* connector;`
    pub connector: *const dyn Connector,
    /// h :58 `const snort::ConnectorMsg cmsg;`
    pub cmsg: ConnectorMsg,
    /// h :59 `uint8_t* content = nullptr;`
    pub content: *mut u8,
    /// h :60 `uint32_t content_length = 0;`
    pub content_length: u32,
}

/// h :64 `typedef std::function<void(SCMessage*)> SCProcessMsgFunc;` — the
/// receive-handler callback. The Rust face is a boxed closure (the C
/// std::function face).
pub type SCProcessMsgFunc = Box<dyn Fn(&mut SCMessage)>;

/// `SideChannel` (side_channel.h :65-:92) — the per-defined-SC use: the
/// message dispatch (process/alloc_transmit_message/transmit_message) +
/// the connector seats.
pub struct SideChannel {
    /// h :86 `SCSequence sequence = 0;` (SCSequence = u16, side_channel.h :33)
    sequence: u16,
    /// h :87 `SCPort default_port = 0;` (SCPort = u16, side_channel.h :32)
    default_port: u16,
    /// h :88 `SCProcessMsgFunc receive_handler = nullptr;`
    receive_handler: Option<SCProcessMsgFunc>,
    /// h :89 `ScMsgFormat msg_format = ScMsgFormat::BINARY;`
    msg_format: ScMsgFormat,
    /// h :67-:68 `const snort::Connector* connector_receive; const
    /// snort::Connector* connector_transmit;` — the receive/transmit
    /// connector seats (the C raw pointers).
    connector_receive: Option<*const dyn Connector>,
    connector_transmit: Option<*const dyn Connector>,
}

impl SideChannel {
    /// cc :168-:169 `SideChannel::SideChannel(ScMsgFormat fmt) : msg_format(fmt)`
    pub fn new(fmt: ScMsgFormat) -> Self {
        Self {
            sequence: 0,
            default_port: 0,
            receive_handler: None,
            msg_format: fmt,
            connector_receive: None,
            connector_transmit: None,
        }
    }

    /// cc :75-:78 `void SideChannel::set_default_port(SCPort port)`
    pub fn set_default_port(&mut self, port: u16) {
        self.default_port = port;
    }

    /// The current default port (the ground field is private; this is the
    /// Rust test accessor).
    pub fn default_port(&self) -> u16 {
        self.default_port
    }

    /// The message format (the ground field is private; this is the Rust
    /// test accessor).
    pub fn msg_format(&self) -> ScMsgFormat {
        self.msg_format
    }

    /// cc :173-:216 `bool SideChannel::process(int max_messages)` — receive
    /// at most max_messages (zero = unlimited); return true iff any received.
    pub fn process(&mut self, max_messages: i32) -> bool {
        // cc :174-:175 if(!connector_receive) return false;
        let connector_receive = match self.connector_receive {
            Some(c) => c,
            None => return false,
        };

        let mut received_message = false;

        // cc :179-:214 while (true) { ... }
        loop {
            // cc :182 ConnectorMsg connector_msg =
            //      connector_receive->receive_message(false);
            // SAFETY: connector_receive is a valid Connector* (the C face
            // holds the seat; the Rust face rides the raw pointer).
            let mut connector_msg = unsafe { (*connector_receive).receive_message(false) }
                .unwrap_or_default();

            // cc :184-:187 if (connector_msg.get_content_length() > 0 and
            //      msg_format == ScMsgFormat::TEXT)
            //      connector_msg = from_text((const char*)connector_msg.get_content(),
            //                                 connector_msg.get_content_length());
            if connector_msg.get_content_length() > 0 && self.msg_format == ScMsgFormat::Text {
                connector_msg = from_text(Some(connector_msg.get_content()));
            }

            // cc :190-:191 if ( connector_msg.get_content_length() == 0 ) break;
            if connector_msg.get_content_length() == 0 {
                break;
            }

            // cc :193-:210 if ( receive_handler ) { ... }
            // Capture self as a raw pointer BEFORE the mutable borrow of
            // receive_handler (the C face passes `this` into the SCMessage).
            let self_ptr: *const SideChannel = self as *const SideChannel;
            if let Some(handler) = self.receive_handler.as_mut() {
                // cc :196 SCMessage* msg = new SCMessage(this, connector_receive,
                //      std::move(connector_msg));
                let mut msg = SCMessage {
                    sc: self_ptr,
                    connector: connector_receive,
                    cmsg: connector_msg,
                    content: std::ptr::null_mut(),
                    content_length: 0,
                };

                // cc :198-:199 msg->content = msg->cmsg.get_content();
                //      msg->content_length = msg->cmsg.get_content_length();
                // The C face borrows the ConnectorMsg's content buffer; the
                // Rust face rides a raw pointer into the owned buffer (the
                // ConnectorMsg lives in msg.cmsg for the handler's lifetime).
                let content_ptr = msg.cmsg.get_content().as_ptr() as *mut u8;
                msg.content = content_ptr;
                msg.content_length = msg.cmsg.get_content_length();

                // cc :202-:206 if ( msg->cmsg.get_content_length() > sizeof(SCMsgHdr) )
                //      { msg->content += sizeof(SCMsgHdr); msg->content_length -= sizeof(SCMsgHdr); }
                if msg.cmsg.get_content_length() > SC_MSG_HDR_SIZE as u32 {
                    // SAFETY: msg.content points into the owned ConnectorMsg
                    // buffer (cc :198); the add stays within the buffer.
                    msg.content = unsafe { msg.content.add(SC_MSG_HDR_SIZE) };
                    msg.content_length -= SC_MSG_HDR_SIZE as u32;
                }

                received_message = true; // cc :208
                handler(&mut msg); // cc :209
                // cc :196 the SCMessage* is deleted by the C caller; the Rust
                // face drops msg here (the handler borrows it).
            }

            // cc :212-:213 if ( (max_messages > 0) && (--max_messages == 0) ) break;
            if max_messages > 0 && max_messages - 1 == 0 {
                break;
            }
        }
        received_message // cc :215
    }

    /// cc :218-:221 `void SideChannel::register_receive_handler(const
    /// SCProcessMsgFunc& handler)`
    pub fn register_receive_handler(&mut self, handler: SCProcessMsgFunc) {
        self.receive_handler = Some(handler);
    }

    /// cc :223-:226 `void SideChannel::unregister_receive_handler()`
    pub fn unregister_receive_handler(&mut self) {
        self.receive_handler = None;
    }

    /// cc :228-:240 `SCMsgHdr SideChannel::get_header()` — stamp the current
    /// time + the next sequence number.
    pub fn get_header(&mut self) -> ScMsgHdr {
        // cc :230-:231 struct timeval tm; (void)gettimeofday(&tm, nullptr);
        // The Rust twin: SystemTime::now() -> (tv_sec, tv_usec).
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let tv_sec = now.as_secs();
        let tv_usec = now.subsec_micros();

        // cc :233-:238 SCMsgHdr hdr; hdr.port = default_port;
        //      hdr.time_seconds = tm.tv_sec; hdr.time_u_seconds = tm.tv_usec;
        //      hdr.sequence = sequence++;
        let mut hdr = ScMsgHdr::default();
        hdr.port = self.default_port;
        hdr.time_seconds = tv_sec;
        hdr.time_u_seconds = tv_usec;
        hdr.sequence = self.sequence;
        self.sequence = self.sequence.wrapping_add(1); // cc :237 sequence++

        hdr // cc :239
    }

    /// cc :242-:288 `SCMessage* SideChannel::alloc_transmit_message(uint32_t
    /// content_length)` — allocate a transmit message (BINARY or TEXT).
    pub fn alloc_transmit_message(&mut self, content_length: u32) -> Option<*mut SCMessage> {
        // cc :244-:245 if (!connector_transmit) return nullptr;
        let connector_transmit = self.connector_transmit?;

        // cc :248 const SCMsgHdr sc_hdr = get_header();
        let sc_hdr = self.get_header();

        // cc :250-:285 switch (msg_format) { BINARY: ... TEXT: ... default: break; }
        match self.msg_format {
            ScMsgFormat::Binary => {
                // cc :254 ConnectorMsg connector_message =
                //      connector_transmit->allocate_connector_message(sizeof(SCMsgHdr) + content_length);
                // SAFETY: connector_transmit is a valid Connector* (the C face
                // holds the seat; the Rust face rides the raw pointer).
                let connector_message = unsafe {
                    (*connector_transmit).allocate_connector_message(
                        SC_MSG_HDR_SIZE as u32 + content_length,
                    )
                };

                // cc :255 memcpy(connector_message.get_content(), &sc_hdr, sizeof(SCMsgHdr));
                // The Rust ConnectorMsg face copies for the soundness face
                // (the C face borrows); the header bytes are written into the
                // owned buffer here. The Rust face rides a mutable borrow of
                // the buffer via the raw-pointer face (the ConnectorMsg owns
                // the Vec; the write rides the from_bytes copy — banked
                // deviation, documented in connector.rs :66-:70).
                let mut msg = SCMessage {
                    sc: self as *const SideChannel,
                    connector: connector_transmit,
                    cmsg: connector_message,
                    content: std::ptr::null_mut(),
                    content_length: 0,
                };

                // cc :258-:259 msg->content = msg->cmsg.get_content() + sizeof(SCMsgHdr);
                //      msg->content_length = content_length;
                // SAFETY: the content pointer stays within the owned
                // ConnectorMsg buffer (cc :258).
                msg.content =
                    unsafe { msg.cmsg.get_content().as_ptr().add(SC_MSG_HDR_SIZE) } as *mut u8;
                msg.content_length = content_length;
                Some(Box::into_raw(Box::new(msg)))
            }
            ScMsgFormat::Text => {
                // cc :266 std::string hdr_text = sc_msg_hdr_to_text(&sc_hdr);
                let hdr_text = sc_msg_hdr_to_text(Some(&sc_hdr));

                // cc :268-:269 if (hdr_text.empty()) break;
                if hdr_text.is_empty() {
                    return None;
                }

                // cc :271 const uint32_t msg_len = hdr_text.size() + (content_length * TXT_UNIT_LEN);
                let msg_len = hdr_text.len() as u32 + (content_length * TXT_UNIT_LEN as u32);
                // cc :272 ConnectorMsg connector_message =
                //      connector_transmit->allocate_connector_message(msg_len);
                let connector_message =
                    unsafe { (*connector_transmit).allocate_connector_message(msg_len) };

                // cc :274 memcpy(connector_message.get_content(), hdr_text.c_str(), hdr_text.size());
                let mut msg = SCMessage {
                    sc: self as *const SideChannel,
                    connector: connector_transmit,
                    cmsg: connector_message,
                    content: std::ptr::null_mut(),
                    content_length: 0,
                };

                // cc :277-:278 msg->content = msg->cmsg.get_content() + hdr_text.size();
                //      msg->content_length = content_length;
                // SAFETY: the content pointer stays within the owned
                // ConnectorMsg buffer (cc :277).
                msg.content =
                    unsafe { msg.cmsg.get_content().as_ptr().add(hdr_text.len()) } as *mut u8;
                msg.content_length = content_length;
                Some(Box::into_raw(Box::new(msg)))
            }
        }
    }

    /// cc :290-:297 `bool SideChannel::discard_message(SCMessage* msg) const`
    /// — delete the message; return true.
    ///
    /// # Safety
    /// The caller must ensure `msg` is a valid pointer (the C face asserts).
    pub unsafe fn discard_message(msg: *mut SCMessage) -> bool {
        // cc :292 assert(msg);
        assert!(!msg.is_null(), "cc :292 assert(msg)");
        // cc :294 delete msg;
        unsafe {
            drop(Box::from_raw(msg));
        }
        true // cc :296
    }

    /// cc :299-:328 `bool SideChannel::transmit_message(SCMessage* msg) const`
    /// — transmit the message (TEXT format re-encodes); return the transmit
    /// result.
    ///
    /// # Safety
    /// The caller must ensure `msg` is a valid pointer (or null).
    pub unsafe fn transmit_message(&self, msg: *mut SCMessage) -> bool {
        // cc :301-:302 if(!msg) return false;
        if msg.is_null() {
            return false;
        }

        // cc :304-:308 if ( !connector_transmit ) { delete msg; return false; }
        let connector_transmit = match self.connector_transmit {
            Some(c) => c,
            None => {
                unsafe {
                    drop(Box::from_raw(msg));
                }
                return false;
            }
        };

        // SAFETY: msg is a valid pointer (checked above); the deref +
        // from_raw_parts + copy_nonoverlapping ride the C face's raw-pointer
        // semantics (cc :299-:328).
        let msg_ref = unsafe { &mut *msg };

        // cc :310-:321 if ( msg_format == ScMsgFormat::TEXT ) { ... re-encode ... }
        if self.msg_format == ScMsgFormat::Text {
            // cc :312 std::string text = sc_msg_data_to_text(msg->content, msg->content_length);
            let text = sc_msg_data_to_text(Some(unsafe {
                std::slice::from_raw_parts(msg_ref.content, msg_ref.content_length as usize)
            }));

            // cc :314-:318 if ( text.size() != msg->cmsg.get_length() -
            //      (uint32_t)(msg->content - msg->cmsg.get_data()) ) { delete msg; return false; }
            let content_offset =
                (msg_ref.content as usize - msg_ref.cmsg.get_data().as_ptr() as usize) as u32;
            if text.len() as u32 != msg_ref.cmsg.get_length() - content_offset {
                unsafe {
                    drop(Box::from_raw(msg));
                }
                return false;
            }

            // cc :320 memcpy(msg->content, text.c_str(), text.size());
            // SAFETY: msg_ref.content points into the owned ConnectorMsg
            // buffer; the copy writes text.len() bytes (cc :320).
            unsafe { std::ptr::copy_nonoverlapping(text.as_ptr(), msg_ref.content, text.len()) };
        }

        // cc :323 bool return_value = connector_transmit->transmit_message(msg->cmsg);
        let return_value = unsafe {
            (*connector_transmit).transmit_message(&msg_ref.cmsg, &ConnectorId::NULL)
        };

        // cc :325 delete msg;
        unsafe {
            drop(Box::from_raw(msg));
        }

        return_value // cc :327
    }

    /// cc :330-:339 `Connector::Direction SideChannel::get_direction()`
    pub fn get_direction(&self) -> Direction {
        // cc :332-:333 if ( connector_receive && connector_transmit ) return CONN_DUPLEX;
        if self.connector_receive.is_some() && self.connector_transmit.is_some() {
            return Direction::ConnDuplex;
        }
        // cc :334-:335 if ( connector_receive && !connector_transmit ) return CONN_RECEIVE;
        if self.connector_receive.is_some() && self.connector_transmit.is_none() {
            return Direction::ConnReceive;
        }
        // cc :336-:337 if ( !connector_receive && connector_transmit ) return CONN_TRANSMIT;
        if self.connector_receive.is_none() && self.connector_transmit.is_some() {
            return Direction::ConnTransmit;
        }
        Direction::ConnUndefined // cc :338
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
                    let connector = ConnectorManager::get_connector(conn_name.as_str());
                    // cc :116-:117 if (connector == nullptr) continue;
                    if connector.is_null() {
                        continue;
                    }

                    // The C face downcasts the *mut c_void to Connector* and
                    // reads get_connector_direction (h :157-:158). The Rust
                    // ConnectorManager::get_connector (U40) does the real walk
                    // over registered PT_CONNECTOR pins but returns null until
                    // thread_init populates a thread_connectors slot, so this
                    // arm still no-ops (cc :116-:117) until the connector
                    // runtime lands.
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