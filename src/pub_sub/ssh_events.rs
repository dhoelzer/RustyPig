//! Row 83 — port of snort3 `pub_sub/ssh_events.cc` (73 L / 2713 B,
//! md5 `7765f7eaf973dd9abf17f2e6b70a1def`) + `pub_sub/ssh_events.h`
//! (113 L / 4045 B, md5 `3346dbaafd42ab47bf222159c6778ccd`) — ONE module
//! for the `.cc`+`.h` pair; C names VERBATIM (the misc9 :461
//! naming-landmine law): `SshEvent`, `SshAlgoEvent`, `SshEventIds`,
//! `ssh_pub_key`, `SshEventType`, `SshValidationResult`, `Algorithms`,
//! every `get_*` accessor. Row 83 is the THIRD `pub_sub/` row (row 75
//! opened the chapter; row 80 landed cip_events).
//!
//! Ground test: NONE dedicated (no ssh_events unit test; the SSH
//! inspector test service_inspectors/ssh/test/ssh_kexinit_test.cc
//! CONSUMES SshAlgoEvent at :116 via `static_cast`, but it is a full
//! inspector KEXINIT replay, not a unit test of this event — the
//! row-80 cip_paf_test.cc precedent). The twin
//! tests/ssh_events_parity_test.rs rides the ground-PAIR md5 identity
//! + line counts + the struct shape + the ctor/getter faces.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 83):
//! - The C base `snort::DataEvent` (framework/data_bus.h) has NO Rust
//!   analog in the ported code (the row-75 http_body_event.rs:15 and
//!   row-80 cip_events.rs:18 precedents record the same absence), so
//!   BOTH structs ride STANDALONE with the base omitted. The h:47 /
//!   h:76 `: public snort::DataEvent` never crosses the wall. A3.3b
//!   lands the event_kind discriminant for SshAlgoEvent ONLY (the A1
//!   DataEvent trait, `impl DataEvent for SshAlgoEvent` below); SshEvent
//!   still rides standalone, and SshAlgoEvent's other base faces stay at
//!   the A1 trait defaults (ground h:76-:111 overrides none).
//! - The C `const snort::Packet* packet` member (h:71) rides `*const
//!   u8` for the same reason `snort::Packet` is not landed as a Rust
//!   struct (the row-80 cip_events.rs:29 precedent); the event only
//!   stores + returns the pointer.
//! - The C `const char* login_direction` member (h:72) and the eight
//!   `const char*` algorithm members ride `*const u8` opaque seats (the
//!   row-80 buffer_data.rs:59 house raw-pointer precedent).
//! - The h:31 namespace-scope `const snort::PubKey ssh_pub_key { "ssh",
//!   SshEventIds::num_ids };` rides `pub const SSH_PUB_KEY: (&str, u32)
//!   = ("ssh", SSH_EVENT_IDS_NUM_IDS);` — the C `PubKey` struct has no
//!   Rust analog (the file_log.rs:101 / row-80 cip_events.rs:32
//!   precedent).
//! - The h:109 `const Algorithms& algos;` REFERENCE member rides an
//!   OWNED `Algorithms` seat (a Rust struct cannot hold a borrowed C
//!   reference without a lifetime the C ctor does not model); the
//!   ssh.cc:446-:490 caller keeps `algos` alive across the publish, so
//!   the owned seat is the honest transcription.
//! - The C union `Algorithms` (h:79-:93) rides `#[repr(C)] pub union
//!   Algorithms` with the named arm as a sibling struct and the
//!   `unnamed[NUM_KEXINIT_LISTS]` arm verbatim; union-field access is
//!   `unsafe` in Rust (the C type-punning leg), so each getter wraps
//!   the read in `unsafe`.
//!
//! A3.3b update: the C base `snort::DataEvent` now crosses the wall for
//! SshAlgoEvent ONLY — the A1 trait (crate::framework::data_bus::DataEvent,
//! data_bus.rs:102-118) is landed and `impl DataEvent for SshAlgoEvent`
//! rides below with the event_kind discriminant (SSH_ALGO_EVENT_KIND, the
//! dns A2 precedent dns_events.rs:83 + :504-509; ground ssh_events.h:76
//! `: public snort::DataEvent`). SshEvent still rides STANDALONE, and
//! SshAlgoEvent's other base faces (get_packet/get_data/get_data_with_len/
//! get_normalized_data) stay at the A1 trait defaults (ground h:76-:111
//! overrides none).

use crate::framework::data_bus::DataEvent;

/// C `struct SshEventIds { enum : unsigned { STATE_CHANGE, ALGORITHM,
/// num_ids }; };` (h:29). The `STATE_CHANGE`/`ALGORITHM` enumerators
/// ride `pub const` faces (the house enum-constant convention, the
/// row-80 cip_events.rs:38 precedent); `num_ids` rides
/// `pub const SSH_EVENT_IDS_NUM_IDS: u32 = 2;` (the C `num_ids` is the
/// count-of-enumerators sentinel; suffixed to avoid a bare-`num_ids`
/// collision inside the module).
pub struct SshEventIds;

impl SshEventIds {
    /// h:29 `enum : unsigned { STATE_CHANGE, ALGORITHM, num_ids };`
    pub const STATE_CHANGE: u32 = 0;
    pub const ALGORITHM: u32 = 1;
    pub const SSH_EVENT_IDS_NUM_IDS: u32 = 2;
}

/// A3.3b: the typed-event discriminant for SshAlgoEvent — kind 1
/// (SshEventIds::ALGORITHM; 0 is the DataEvent untyped default,
/// data_bus.rs:118). The typed-handler bridge (A3.3c) checks this
/// BEFORE the guarded cast — the Rust encoding of ground's compile-time
/// `static_cast<const SshAlgoEvent*>` justification (extractor_ssh.cc:502,
/// the (pub_key, evt_id) subscription pairing). PER-TYPE discriminant:
/// dns uses DNS_RESPONSE_EVENT_KIND=1 for DnsResponseEvent (dns_events.rs:83);
/// ssh uses SSH_ALGO_EVENT_KIND=1 for SshAlgoEvent. Both being 1 is correct
/// (ground pairs (pub_key, evt_id) per module: ssh_pub_key = ("ssh", 2),
/// dns_pub_key = ("dns", ...)) — NOT a global registry.
pub const SSH_ALGO_EVENT_KIND: u32 = SshEventIds::ALGORITHM;

/// A3.3c-ii.a: the typed-event discriminant for SshEvent — kind 0
/// (SshEventIds::STATE_CHANGE; ground ssh_events.h:29 makes STATE_CHANGE
/// the FIRST enumerator). It COINCIDES with the DataEvent untyped default
/// (data_bus.rs:118) — that is FAITHFUL, not a defect: ground subscribes
/// the Version handler to (ssh_pub_key, SshEventIds::STATE_CHANGE)
/// (extractor_ssh.cc:329-331) and casts `&event` to `SshEvent` with no
/// runtime check (extractor_ssh.cc:426). The discriminant's job in the
/// bridge is to LICENSE the guarded cast, not to be globally unique.
pub const SSH_STATE_EVENT_KIND: u32 = SshEventIds::STATE_CHANGE;

/// C h:31 `const snort::PubKey ssh_pub_key { "ssh",
/// SshEventIds::num_ids };` — the C `PubKey` struct (framework/
/// data_bus.h) has NO Rust analog (file_log.rs:101 precedent); the
/// tuple seat carries the two C fields verbatim.
pub const SSH_PUB_KEY: (&str, u32) = ("ssh", SshEventIds::SSH_EVENT_IDS_NUM_IDS);

/// C `enum SshEventType { SSH_VERSION_STRING, SSH_VALIDATION };`
/// (h:33-:37). The C enum TYPE rides `pub enum` with the C identifiers
/// translated to PascalCase variants (the dtn.rs:139 `TraceOption`
/// house precedent), each variant citing its C name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SshEventType {
    /// h:35 `SSH_VERSION_STRING`
    SshVersionString = 0,
    /// h:36 `SSH_VALIDATION`
    SshValidation = 1,
}

/// C `enum SshValidationResult { SSH_NOT_FINISHED, SSH_VALID_KEXINIT,
/// SSH_INVALID_VERSION, SSH_INVALID_KEXINIT };` (h:39-:45).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SshValidationResult {
    /// h:41 `SSH_NOT_FINISHED`
    SshNotFinished = 0,
    /// h:42 `SSH_VALID_KEXINIT`
    SshValidKexinit = 1,
    /// h:43 `SSH_INVALID_VERSION`
    SshInvalidVersion = 2,
    /// h:44 `SSH_INVALID_KEXINIT`
    SshInvalidKexinit = 3,
}

/// C `constexpr int NUM_KEXINIT_LISTS = 10;`
/// (service_inspectors/ssh/ssh_types.h:24) — the bound of the
/// `Algorithms::unnamed` arm (h:92).
pub const NUM_KEXINIT_LISTS: usize = 10;

/// C `SshAlgoEvent::Algorithms::named` anonymous struct (h:81-:91):
/// the eight `const char*` algorithm lists. Rides a sibling struct
/// (Rust unions cannot nest an anonymous struct with named fields
/// verbatim) of `*const u8` opaque seats (the house raw-pointer
/// precedent). `#[derive(Clone, Copy)]`: all-eight raw pointers are
/// Copy, and the derive satisfies the rustc E0740 union-field Copy
/// requirement (probed 2026-12-08, rustc --edition 2024).
#[derive(Clone, Copy)]
#[repr(C)]
pub struct AlgorithmsNamed {
    pub kex_algorithms: *const u8,
    pub server_host_key_algorithms: *const u8,
    pub encryption_algorithms_client_to_server: *const u8,
    pub encryption_algorithms_server_to_client: *const u8,
    pub mac_algorithms_client_to_server: *const u8,
    pub mac_algorithms_server_to_client: *const u8,
    pub compression_algorithms_client_to_server: *const u8,
    pub compression_algorithms_server_to_client: *const u8,
}

/// C `union Algorithms { struct { ... } named; const char*
/// unnamed[NUM_KEXINIT_LISTS]; };` (h:79-:93). The two arms type-pun
/// the same memory; Rust rides `#[repr(C)] pub union` and every
/// field read is `unsafe` (the C type-punning leg).
#[derive(Clone, Copy)]
#[repr(C)]
pub union Algorithms {
    /// h:81-:91 the `named` arm.
    pub named: AlgorithmsNamed,
    /// h:92 the `unnamed[NUM_KEXINIT_LISTS]` arm.
    pub unnamed: [*const u8; NUM_KEXINIT_LISTS],
}

/// C `class SO_PUBLIC SshEvent : public snort::DataEvent` (h:47-:74).
/// The h:23-:24 comment kept verbatim: this event allows the SSH
/// service inspector to publish extracted metadata for use by data bus
/// subscribers. The base `snort::DataEvent` is unlanded (the module-doc
/// deviation); the struct rides STANDALONE.
pub struct SshEvent {
    event_type: SshEventType,                  // h:67 `const SshEventType event_type;`
    result: SshValidationResult,               // h:68 `const SshValidationResult result;`
    version_str: String,                       // h:69 `const std::string version_str;`
    direction: u8,                             // h:70 `const uint8_t direction;`
    packet: *const u8,                         // h:71 `const snort::Packet* packet;`
    login_direction: *const u8,                // h:72 `const char* login_direction;`
    ssh_version: u8,                           // h:73 `const uint8_t ssh_version;`
}

impl SshEvent {
    /// h:50-:56 ctor `SshEvent(const SshEventType, const
    /// SshValidationResult, const std::string&, const uint8_t, const
    /// snort::Packet*, const char*, uint8_t)` with the member-init
    /// list. STRUCTURALLY FORCED: the C raw pointers cannot be
    /// retained as typed Rust faces (`snort::Packet` is unlanded), so
    /// `packet` + `login_direction` ride opaque `*const u8` seats.
    /// The 7-arg seat stays under the clippy too_many_arguments bar.
    pub fn new(
        event_type: SshEventType,
        result: SshValidationResult,
        version_str: String,
        direction: u8,
        packet: *const u8,
        login_direction: *const u8,
        ssh_version: u8,
    ) -> Self {
        Self {
            event_type,
            result,
            version_str,
            direction,
            packet,
            login_direction,
            ssh_version,
        }
    }

    /// cc:26-:27 `SshEventType SshEvent::get_event_type() const {
    /// return event_type; }`
    pub fn get_event_type(&self) -> SshEventType {
        self.event_type
    }

    /// cc:29-:30 `SshValidationResult SshEvent::get_validation_result()
    /// const { return result; }`
    pub fn get_validation_result(&self) -> SshValidationResult {
        self.result
    }

    /// cc:32-:33 `const std::string& SshEvent::get_version_str() const
    /// { return version_str; }`
    pub fn get_version_str(&self) -> &String {
        &self.version_str
    }

    /// cc:35-:36 `uint8_t SshEvent::get_direction() const { return
    /// direction; }`
    pub fn get_direction(&self) -> u8 {
        self.direction
    }

    /// cc:38-:39 `const snort::Packet* SshEvent::get_packet() const
    /// override { return packet; }`. The `override` never crosses the
    /// wall (the C base `snort::DataEvent` is unlanded); the face
    /// returns the opaque seat unchanged.
    pub fn get_packet(&self) -> *const u8 {
        self.packet
    }

    /// cc:41-:42 `const char* SshEvent::get_login_direction() const {
    /// return login_direction; }` — returns the opaque seat unchanged.
    pub fn get_login_direction(&self) -> *const u8 {
        self.login_direction
    }

    /// cc:44-:45 `uint8_t SshEvent::get_ssh_version() const { return
    /// ssh_version; }`
    pub fn get_ssh_version(&self) -> u8 {
        self.ssh_version
    }
}

/// C `class SO_PUBLIC SshAlgoEvent : public snort::DataEvent`
/// (h:76-:111). The base `snort::DataEvent` is unlanded (the module-doc
/// deviation); the struct rides STANDALONE. The nested C `Algorithms`
/// union rides the module-level `Algorithms` above (Rust cannot nest a
/// type inside a struct verbatim).
pub struct SshAlgoEvent {
    algos: Algorithms,   // h:109 `const Algorithms& algos;` (owned seat; deviation cited)
    direction: u8,       // h:110 `uint8_t direction;`
}

impl SshAlgoEvent {
    /// h:95-:96 ctor `SshAlgoEvent(const Algorithms& algos, uint8_t
    /// dir) : algos(algos), direction(dir)`. STRUCTURALLY FORCED: the
    /// C reference member rides an owned seat (the module-doc
    /// deviation).
    pub fn new(algos: Algorithms, dir: u8) -> Self {
        Self { algos, direction: dir }
    }

    /// cc:47-:48 `const char* SshAlgoEvent::get_kex_algorithms() const
    /// { return algos.named.kex_algorithms; }` — the union-field read
    /// is `unsafe` (the C type-punning leg).
    pub fn get_kex_algorithms(&self) -> *const u8 {
        unsafe { self.algos.named.kex_algorithms }
    }

    /// cc:50-:51 `const char*
    /// SshAlgoEvent::get_server_host_key_algorithms() const { return
    /// algos.named.server_host_key_algorithms; }`
    pub fn get_server_host_key_algorithms(&self) -> *const u8 {
        unsafe { self.algos.named.server_host_key_algorithms }
    }

    /// cc:53-:54 `const char*
    /// SshAlgoEvent::get_encryption_algorithms_client_to_server() const
    /// { return algos.named.encryption_algorithms_client_to_server; }`
    pub fn get_encryption_algorithms_client_to_server(&self) -> *const u8 {
        unsafe { self.algos.named.encryption_algorithms_client_to_server }
    }

    /// cc:56-:57 `const char*
    /// SshAlgoEvent::get_encryption_algorithms_server_to_client() const
    /// { return algos.named.encryption_algorithms_server_to_client; }`
    pub fn get_encryption_algorithms_server_to_client(&self) -> *const u8 {
        unsafe { self.algos.named.encryption_algorithms_server_to_client }
    }

    /// cc:59-:60 `const char* SshAlgoEvent::get_mac_algorithms_client_to_server()
    /// const { return algos.named.mac_algorithms_client_to_server; }`
    pub fn get_mac_algorithms_client_to_server(&self) -> *const u8 {
        unsafe { self.algos.named.mac_algorithms_client_to_server }
    }

    /// cc:62-:63 `const char* SshAlgoEvent::get_mac_algorithms_server_to_client()
    /// const { return algos.named.mac_algorithms_server_to_client; }`
    pub fn get_mac_algorithms_server_to_client(&self) -> *const u8 {
        unsafe { self.algos.named.mac_algorithms_server_to_client }
    }

    /// cc:65-:66 `const char*
    /// SshAlgoEvent::get_compression_algorithms_client_to_server() const
    /// { return algos.named.compression_algorithms_client_to_server; }`
    pub fn get_compression_algorithms_client_to_server(&self) -> *const u8 {
        unsafe { self.algos.named.compression_algorithms_client_to_server }
    }

    /// cc:68-:69 `const char*
    /// SshAlgoEvent::get_compression_algorithms_server_to_client() const
    /// { return algos.named.compression_algorithms_server_to_client; }`
    pub fn get_compression_algorithms_server_to_client(&self) -> *const u8 {
        unsafe { self.algos.named.compression_algorithms_server_to_client }
    }

    /// cc:71-:72 `uint8_t SshAlgoEvent::get_direction() const { return
    /// direction; }`
    pub fn get_direction(&self) -> u8 {
        self.direction
    }
}

/// A3.3b: ground ssh_events.h:76 `class SO_PUBLIC SshAlgoEvent : public
/// snort::DataEvent` — the A1 substrate for the ssh bridge (A3.3c). Mirrors
/// the dns A2 precedent (dns_events.rs:504-509): the ONE addition is the
/// event_kind() discriminant; the base faces (get_packet/get_data/
/// get_data_with_len/get_normalized_data) stay at the A1 trait DEFAULTS
/// (data_bus.rs:102-118). SshAlgoEvent is the discriminant target of the ssh
/// handle's cast (extractor_ssh.cc:502 casts `&event` to `SshAlgoEvent`).
impl DataEvent for SshAlgoEvent {
    /// The path adjustment (brief Task 1 step 3): SSH_ALGO_EVENT_KIND lives
    /// in THIS module (ssh_events.rs), so the const rides bare — no `super::`.
    fn event_kind(&self) -> u32 {
        SSH_ALGO_EVENT_KIND
    }
}

/// A3.3c-ii.a: ground ssh_events.h:47 `class SO_PUBLIC SshEvent : public
/// snort::DataEvent` — the SECOND half of the ssh DataEvent substrate
/// (A3.3b landed the SshAlgoEvent/ALGORITHM half). Mirrors the A3.3b and
/// dns A2 precedents exactly: the ONE addition is the `event_kind()`
/// discriminant; the four base faces stay at the A1 trait DEFAULTS
/// (data_bus.rs:102-118), because ground h:47-:74 overrides none of them.
///
/// SshEvent is the cast target of ground's `*((SshEvent*)&event)` at
/// extractor_ssh.cc:426 (`Version::handle`), reached after the
/// (ssh_pub_key, STATE_CHANGE) subscription pairing.
///
/// The INHERENT `get_packet(&self) -> *const u8` (:233, the opaque seat
/// standing in for C's `const snort::Packet*`) does NOT cross the trait
/// wall: on the concrete type the inherent method wins resolution, and
/// through `&dyn DataEvent` the A1 default (null `*const Packet`) applies.
/// Same posture as `SshAlgoEvent`.
impl DataEvent for SshEvent {
    /// SSH_STATE_EVENT_KIND lives in THIS module (ssh_events.rs), so the
    /// const rides bare — no `super::` (the A3.3b path adjustment).
    fn event_kind(&self) -> u32 {
        SSH_STATE_EVENT_KIND
    }
}