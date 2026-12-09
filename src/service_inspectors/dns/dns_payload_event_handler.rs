// dns_payload_event_handler - ported from service_inspectors/dns/dns_payload_event_handler.h (42 L)
// Original: 42 lines, md5: e2e84da72cc0df7f4949e2c57b6cf2c2 @ fe29cbe7403a
//
// DNS payload event handler.
//
// Deviations (documented):
// - Stub implementation; full event handling deferred.

use crate::protocols::packet::Packet;

/// DNS payload event handler (stub)
pub struct DnsPayloadEventHandler {
    // TODO: Add fields from ground header
}

impl DnsPayloadEventHandler {
    pub fn new() -> Self {
        Self {}
    }
}

impl Default for DnsPayloadEventHandler {
    fn default() -> Self {
        Self::new()
    }
}
