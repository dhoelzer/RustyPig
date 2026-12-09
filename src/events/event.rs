// Event - ported from events/event.h (78 L) + events/event.cc (170 L)
// Original: 248 lines total @ fe29cbe7403a

use crate::detection::treenodes::SigInfo;

/// Event represents a detection event
///
/// Ground: class Event (events/event.h:24-77)
/// Cites: event.h:24-77, event.cc:1-170
pub struct Event {
    sig_info: &'static SigInfo,
    action: Option<&'static str>,
    buffs_to_dump: Option<&'static [&'static str]>,
    ts_sec: u32,
    ts_usec: u32,
    event_id: u32,
    event_reference: u32,
}

impl Event {
    /// Create a new empty event
    ///
    /// Ground: Event::Event() (event.cc:30-36)
    /// Cites: event.cc:30-36
    pub fn new() -> Self {
        Event {
            sig_info: &SigInfo::default(),
            action: None,
            buffs_to_dump: None,
            ts_sec: 0,
            ts_usec: 0,
            event_id: 0,
            event_reference: 0,
        }
    }

    /// Create an event with timestamp and signature info
    ///
    /// Ground: Event::Event(uint32_t sec, uint32_t usec, const SigInfo&, const char** buffers, const char* action)
    /// Cites: event.cc:38-48
    pub fn with_timestamp(
        sec: u32,
        usec: u32,
        sig_info: &'static SigInfo,
        buffers: Option<&'static [&'static str]>,
        action: Option<&'static str>,
    ) -> Self {
        Event {
            sig_info,
            action,
            buffs_to_dump: buffers,
            ts_sec: sec,
            ts_usec: usec,
            event_id: 0,
            event_reference: 0,
        }
    }

    /// Get the current sequence number
    ///
    /// Ground: static uint16_t Event::get_curr_seq_num() (event.cc:50-53)
    /// Cites: event.cc:50-53
    pub fn get_curr_seq_num() -> u16 {
        // TODO: Implement sequence number tracking
        0
    }

    /// Get the next sequence number
    ///
    /// Ground: static uint16_t Event::get_next_seq_num() (event.cc:55-58)
    /// Cites: event.cc:55-58
    pub fn get_next_seq_num() -> u16 {
        // TODO: Implement sequence number tracking
        0
    }

    /// Get the next event ID
    ///
    /// Ground: static uint32_t Event::get_next_event_id() (event.cc:60-63)
    /// Cites: event.cc:60-63
    pub fn get_next_event_id() -> u32 {
        // TODO: Implement event ID tracking
        0
    }

    /// Get seconds from timestamp
    ///
    /// Ground: uint32_t Event::get_seconds() const (event.cc:65-68)
    /// Cites: event.cc:65-68
    pub fn get_seconds(&self) -> u32 {
        self.ts_sec
    }

    /// Get timestamp (seconds and microseconds)
    ///
    /// Ground: void Event::get_timestamp(uint32_t& sec, uint32_t& usec) const (event.cc:70-74)
    /// Cites: event.cc:70-74
    pub fn get_timestamp(&self) -> (u32, u32) {
        (self.ts_sec, self.ts_usec)
    }

    /// Get event ID
    ///
    /// Ground: uint32_t Event::get_event_id() const (event.cc:76-79)
    /// Cites: event.cc:76-79
    pub fn get_event_id(&self) -> u32 {
        self.event_id
    }

    /// Get event reference
    ///
    /// Ground: uint32_t Event::get_event_reference() const (event.cc:81-84)
    /// Cites: event.cc:81-84
    pub fn get_event_reference(&self) -> u32 {
        self.event_reference
    }

    /// Get buffers to dump
    ///
    /// Ground: const char** Event::get_buffers() const (event.cc:86-89)
    /// Cites: event.cc:86-89
    pub fn get_buffers(&self) -> Option<&'static [&'static str]> {
        self.buffs_to_dump
    }

    /// Get action string
    ///
    /// Ground: const char* Event::get_action() const (event.cc:91-94)
    /// Cites: event.cc:91-94
    pub fn get_action(&self) -> Option<&'static str> {
        self.action
    }

    /// Get GID (generator ID)
    ///
    /// Ground: uint32_t Event::get_gid() const (event.cc:96-99)
    /// Cites: event.cc:96-99
    pub fn get_gid(&self) -> u32 {
        self.sig_info.gid
    }

    /// Get SID (signature ID)
    ///
    /// Ground: uint32_t Event::get_sid() const (event.cc:101-104)
    /// Cites: event.cc:101-104
    pub fn get_sid(&self) -> u32 {
        self.sig_info.sid
    }

    /// Get revision
    ///
    /// Ground: uint32_t Event::get_rev() const (event.cc:106-109)
    /// Cites: event.cc:106-109
    pub fn get_rev(&self) -> u32 {
        self.sig_info.rev
    }

    /// Get signature IDs (gid, sid, rev)
    ///
    /// Ground: void Event::get_sig_ids(uint32_t& gid, uint32_t& sid, uint32_t& rev) const (event.cc:111-116)
    /// Cites: event.cc:111-116
    pub fn get_sig_ids(&self) -> (u32, u32, u32) {
        (self.sig_info.gid, self.sig_info.sid, self.sig_info.rev)
    }

    /// Get message
    ///
    /// Ground: const char* Event::get_msg() const (event.cc:118-121)
    /// Cites: event.cc:118-121
    pub fn get_msg(&self) -> &str {
        &self.sig_info.message
    }

    /// Get class type
    ///
    /// Ground: const char* Event::get_class_type() const (event.cc:123-127)
    /// Cites: event.cc:123-127
    pub fn get_class_type(&self) -> Option<&str> {
        self.sig_info.class_type.as_deref()
    }

    /// Get class ID
    ///
    /// Ground: uint32_t Event::get_class_id() const (event.cc:129-132)
    /// Cites: event.cc:129-132
    pub fn get_class_id(&self) -> u32 {
        self.sig_info.class_id
    }

    /// Get priority
    ///
    /// Ground: uint32_t Event::get_priority() const (event.cc:134-137)
    /// Cites: event.cc:134-137
    pub fn get_priority(&self) -> u32 {
        self.sig_info.priority
    }

    // TODO: Implement get_reference and get_target methods
    // These require ReferenceNode and target tracking which are not yet ported
}
