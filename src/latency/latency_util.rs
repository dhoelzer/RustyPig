//! Literal port of latency/latency_util.h (36 L / 1310 B / md5
//! 8e63354a3dcbd09a954c17ffae8305b3, @ fe29cbe7403a) — the row-118
//! wrapper-interface seat of the latency/ chapter (rows 115/116/117
//! landed the config triple + GID/SID + stats struct).
//!
//! Ground identity (@ fe29cbe7403a):
//! - latency_util.h  36 L / 1310 B / md5 8e63354a3dcbd09a954c17ffae8305b3
//!
//! VERBATIM faces: `template<typename T> struct ReferenceWrapper`
//! (:23-:26, one pure virtual `const T* operator->() const`) and
//! `template<typename Event> struct EventingWrapper` (:28-:31, one pure
//! virtual `void handle(const Event&)`). Users: packet_latency.cc :82-:83
//! + rule_latency.cc :94-:95 (both LEFT-OPEN with their own rows).
//!
//! DEVIATIONS:
//! * The C pure-virtual templates ride the house pure-virtual trait
//!   law (perf_formatter.rs :71-:73 PerfFormatterVirt /
//!   tracer.rs :108 TraceLogPlugVirt precedent): the virtuals land as
//!   Rust traits. The C `operator->` sugar has no Rust analogue — the
//!   accessor rides a `get()` method per the tracer.rs :108-:112 shape.

/// :23-:26 `ReferenceWrapper<T>` — pure-virtual config-reference face.
pub trait ReferenceWrapperVirt<T>
{
    fn get(&self) -> &T;
}

/// :28-:31 `EventingWrapper<Event>` — pure-virtual event-handler face.
pub trait EventingWrapperVirt<Event>
{
    fn handle(&self, event: &Event);
}
