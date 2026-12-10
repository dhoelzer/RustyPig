//! Literal port of service_inspectors/http_inspect/http_event.h (73 L, md5
//! f1d378c7927144402788389fcb9c584c @ fe29cbe7403a) — row 897.
//!
//! Ground shape (http_event.h):
//!   using HttpInfractions = Infractions<INF__MAX_VALUE>;                       // :23
//!   using HttpEventGen    = EventGen<EVENT__MAX_VALUE, EVENT__NONE, HTTP_GID>; // :26
//!   class HttpEventGen : public EventGen<...>                                   // :40
//!   { public:
//!       void create_event_if_new(int sid);          // :46-54  (reads suppressed, does NOT set)
//!       bool is_event_suppressed(int sid) const;    // :56-59  (reads inherited bitset)
//!   };
//!
//! The two EventGen-derived faces (create_event_if_new + is_event_suppressed)
//! ride the helpers/event_gen.rs EventGen port directly — they are inherent
//! fns on the EventGen<EVENT__MAX_VALUE, EVENT__NONE, HTTP_GID>
//! instantiation, so the protected events_suppressed store is reached exactly
//! as the C++ protected member is. This module supplies the two using-aliases
//! (the const-generic instantiations) + the local const faces the aliases need.
//!
//! DEVIATION: the const generics ride local i32 consts (EVENT__NONE=-1,
//! EVENT__MAX_VALUE=307) transcribed from http_enum's EventSid variants, NOT
//! the enum itself — a const generic param needs a plain integer const, exactly
//! as file_lib.rs:1734/1736 does for the file-side FileEventGen. HTTP_GID=119
//! rides http_enum's existing pub const; INF__MAX_VALUE=149 rides http_enum's
//! Infraction sentinel (#[repr(i32)], cast to usize at the alias).

use crate::helpers::event_gen::EventGen;
use crate::helpers::infractions::Infractions;
use crate::service_inspectors::http_inspect::http_enum::{Infraction, HTTP_GID};

/// http_enum.h:341 `EVENT__NONE = -1` — the EventGen sentinel const face (the
/// EventSid enum variant is -1; the const generic needs the plain integer).
pub const EVENT__NONE: i32 = -1;

/// http_enum.h:501 `EVENT__MAX_VALUE` (307, sentinel; C implicit ordinal) — the
/// EventGen bound const face.
pub const EVENT__MAX_VALUE: i32 = 307;

/// http_event.h:23 `using HttpInfractions = Infractions<INF__MAX_VALUE>;` —
/// INF__MAX_VALUE=149 rides http_enum's Infraction sentinel (#[repr(i32)]).
pub type HttpInfractions = Infractions<{ Infraction::INF__MAX_VALUE as usize }>;

/// http_event.h:26 `using HttpEventGen = EventGen<EVENT__MAX_VALUE,
/// EVENT__NONE, HTTP_GID>;` — HTTP_GID=119 rides http_enum's pub const.
pub type HttpEventGen = EventGen<EVENT__MAX_VALUE, EVENT__NONE, HTTP_GID>;