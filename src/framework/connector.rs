//! `framework/connector.h` (197 L, md5 `0bb9582ca891410522c589c291879d92` @ `fe29cbe7403a`)
//! rides the connector family: `ConnectorMsg` (the owned byte buffer with
//! the content-offset face), `Connector::Direction` (the four-arm enum),
//! `ConnectorConfig` (the direction + name pair), `ConnectorCommon` (the
//! config-set holder), and the `ConnectorApi` plugin seat.
//!
//! The C `std::variant<const char*, int>` ID rides the Rust enum
//! `ConnectorId`. The C raw-pointer ownership model rides the Rust
//! `Vec<u8>` owned-buffer face (the C `owns` flag rides the Rust face as
//! an always-true accessor — the Rust `Vec` owns its buffer by
//! construction). The C virtual-interface ladder rides the Rust trait
//! `Connector`. The `ConnectorApi` record folds the `BaseApi` prefix
//! fields inline and rides the fn-pointer slots as PRESENCE bools (the
//! landed 17w/17z/18c posture — `CodecApiRecord` precedent).

/// The connector API version (h:40): `(BASE_API_VERSION << 16) | 5` where
/// `BASE_API_VERSION == 29` (base_api.h:41).
pub const CONNECTOR_API_VERSION: u32 = (29 << 16) | 5;

/// The message direction (h:106-112).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    ConnUndefined = 0,
    ConnReceive = 1,
    ConnTransmit = 2,
    ConnDuplex = 3,
}

/// The connector identity (h:114): `std::variant<const char*, int>`.
/// The C `null` sentinel (h:144: `static constexpr ID null {nullptr}`)
/// rides the `Numeric(-1)` face — a negative int can NEVER collide with
/// a valid connector id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ConnectorId {
    Named(&'static str),
    Numeric(i32),
}

impl ConnectorId {
    /// The C `null` sentinel face.
    pub const NULL: ConnectorId = ConnectorId::Numeric(-1);
}

/// The connector message (h:50-101).
///
/// The C class owns a raw `uint8_t*` buffer with a content-offset face
/// and an ownership flag; the destructor deletes the buffer when
/// `owns` (h:59-60); the move ctor/assignment transfers ownership and
/// zeroes the source `owns` (h:65-82). The Rust face rides a `Vec<u8>`:
/// the move semantics are identical (the `Vec` move leaves the source
/// empty — the same "zero the source" posture), and the ownership flag
/// rides as an always-true accessor.
#[derive(Debug, Clone)]
pub struct ConnectorMsg {
    data: Vec<u8>,
    content_offset: usize,
}

impl ConnectorMsg {
    /// The C default constructor (h:53).
    pub fn new() -> Self {
        Self { data: Vec::new(), content_offset: 0 }
    }

    /// The C parameterized constructor (h:55-57): `ConnectorMsg(data,
    /// length, pass_ownership, content_offset)` — the content pointer is
    /// `data + content_offset`. The Rust face copies the bytes (the C
    /// face borrows unless `pass_ownership`; the Rust owned-buffer seat
    /// copies for the soundness face — banked deviation).
    pub fn from_bytes(data: &[u8], content_offset: usize) -> Self {
        Self { data: data.to_vec(), content_offset }
    }

    /// The C `get_data()` (h:84-85): the full buffer start.
    pub fn get_data(&self) -> &[u8] {
        &self.data
    }

    /// The C `get_content()` (h:87-88): the content slice
    /// (`data + content_offset`).
    pub fn get_content(&self) -> &[u8] {
        &self.data[self.content_offset..]
    }

    /// The C `get_length()` (h:90-91): the full buffer length.
    pub fn get_length(&self) -> u32 {
        self.data.len() as u32
    }

    /// The C `get_content_length()` (h:93-94):
    /// `length - (content - data)`.
    pub fn get_content_length(&self) -> u32 {
        (self.data.len() - self.content_offset) as u32
    }

    /// The C `owns` flag (h:100): the Rust `Vec` face always owns.
    pub fn owns(&self) -> bool {
        true
    }
}

impl Default for ConnectorMsg {
    fn default() -> Self {
        Self::new()
    }
}

/// The connector configuration (h:147-155): the direction + name pair.
/// The C `ConfigSet` typedef (h:150) rides `Vec<ConnectorConfig>` (the
/// `unique_ptr` ownership rides the `Vec` ownership).
#[derive(Debug, Clone)]
pub struct ConnectorConfig {
    pub direction: Direction,
    pub connector_name: String,
}

impl ConnectorConfig {
    pub fn new(direction: Direction, connector_name: impl Into<String>) -> Self {
        Self { direction, connector_name: connector_name.into() }
    }
}

/// The connector trait (h:103-145): the C virtual-interface ladder.
///
/// The C class stores a `const ConnectorConfig&` (h:143) and exposes the
/// direction/name through the config (h:157-162). The Rust trait rides
/// the direction/name as trait faces (the implementor supplies them —
/// the config-reference seat rides the implementor's own field).
///
/// The C `transmit_message` pair (h:128-129: const& and && overloads)
/// collapses to ONE Rust face (the Rust borrow model covers both).
/// The C `receive_message(bool block)` returns a `ConnectorMsg` by
/// value (h:131); the Rust face rides `Option<ConnectorMsg>` (the C
/// face has no failure return — the `None` arm is the Rust-side
/// timeout/empty face, banked deviation).
pub trait Connector {
    /// The C `get_id()` (h:119-120): the default is the `null` sentinel.
    fn get_id(&self, _name: &str) -> ConnectorId {
        ConnectorId::NULL
    }

    /// The C `transmit_message()` (h:128-129): the pure-virtual send face.
    fn transmit_message(&self, msg: &ConnectorMsg, id: &ConnectorId) -> bool;

    /// The C `receive_message(bool block)` (h:131): the pure-virtual
    /// receive face.
    fn receive_message(&self, block: bool) -> Option<ConnectorMsg>;

    /// The C `allocate_connector_message(uint32_t length)` (h:122-127):
    /// the default allocates a `length`-byte buffer and wraps it in a
    /// `ConnectorMsg(data, length, true)`. The Rust face allocates a
    /// zeroed Vec and wraps via `from_bytes` (the C `new uint8_t[]`
    /// ownership rides the Vec; the ConnectorMsg face copies for the
    /// soundness face — banked deviation).
    fn allocate_connector_message(&self, length: u32) -> ConnectorMsg {
        let buf = vec![0u8; length as usize];
        ConnectorMsg::from_bytes(&buf, 0)
    }

    /// The C `flush()` (h:133-134): the default is `true`.
    fn flush(&self) -> bool {
        true
    }

    /// The C `reinit()` (h:136-137): the default is a no-op.
    fn reinit(&self) {}

    /// The C `get_connector_direction()` (h:157-158): `config.direction`.
    fn get_connector_direction(&self) -> Direction;

    /// The C `get_connector_name()` (h:161-162): `config.connector_name`.
    fn get_connector_name(&self) -> &str;
}

/// The connector-common holder (h:164-174): the config-set seat.
/// The C ctor takes `ConnectorConfig::ConfigSet&&` (h:167-169); the
/// Rust face takes the `Vec` by value (the move rides the by-value arm).
#[derive(Debug)]
pub struct ConnectorCommon {
    pub config_set: Vec<ConnectorConfig>,
}

impl ConnectorCommon {
    pub fn new(config_set: Vec<ConnectorConfig>) -> Self {
        Self { config_set }
    }
}

/// The connector plugin API (h:182-194).
///
/// The C struct: `BaseApi base` (the base_api.h:74-87 prefix) + `unsigned
/// flags` (h:185) + the six fn-pointer seats pinit/pterm/tinit/tterm/
/// ctor/dtor (h:187-193). The `BaseApi` prefix fields fold inline (the
/// landed `CodecApiRecord` 18c posture — the `BaseApi` Rust seat is NOT
/// landed; the fold is the house face). The fn-pointer slots ride
/// PRESENCE bools (the 17w/17z posture: the vectors read nullptr vs set;
/// nothing calls through a null slot).
#[derive(Debug)]
pub struct ConnectorApiRecord {
    // --- the BaseApi prefix fold (base_api.h:74-87) ---
    pub ptype: u32, // PlugType — PT_CONNECTOR (base_api.h:59)
    pub size: u32,  // sizeof(plugin-api) (:77)
    pub api_version: u32, // (BASE_API_VERSION << 16) | CONNECTOR_API_VERSION (:78)
    pub version: u32, // (:79)
    pub features: u64, // any PLUGIN_* (:80)
    pub options: u32, // API_OPTIONS (:81)
    pub name: &'static str, // (:82)
    pub help: &'static str, // (:83)
    pub mod_ctor: bool, // ModNewFunc (:84)
    pub mod_dtor: bool, // ModDelFunc (:85)
    // --- the connector-specific seats (connector.h:185-193) ---
    pub flags: u32,      // h:185
    pub pinit: bool,     // h:187 ConnectorFunc — plugin init
    pub pterm: bool,     // h:188 ConnectorFunc — cleanup pinit()
    pub tinit: bool,     // h:189 ConnectorThreadInitFunc — thread local init
    pub tterm: bool,     // h:190 ConnectorThreadTermFunc — cleanup tinit()
    pub ctor: bool,      // h:192 ConnectorNewFunc
    pub dtor: bool,      // h:193 ConnectorDelFunc
}