//! Port of snort3 src/network_inspectors/appid/appid_http_event_handler.h
//! data face: HttpEventType. Ground: appid_http_event_handler.h
//! :1-:59.
//!
//! Fold notes (house style — every implemented face cites its ground
//! line range):
//! * `enum HttpEventType` (h:41-44, nested in the HttpEventHandler
//!   class) folds to a top-level Rust enum — Rust enums are not
//!   nested, and the discriminants are the ground NSDMI order
//!   (REQUEST_EVENT=0, RESPONSE_EVENT=1).
//! * `class HttpEventHandler : public snort::DataHandler` (h:38-57)
//!   DOCUMENTED-DEFERRED — the DataHandler handle seat needs the
//!   appid DataBus dispatch (deferred unit).

/// Port of the ground `enum HttpEventType` (h:41-44, nested in
/// `class HttpEventHandler`). Ground discriminants: REQUEST_EVENT=0,
/// RESPONSE_EVENT=1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpEventType {
    /// Ground h:43 `REQUEST_EVENT`.
    RequestEvent = 0,
    /// Ground h:44 `RESPONSE_EVENT`.
    ResponseEvent = 1,
}
