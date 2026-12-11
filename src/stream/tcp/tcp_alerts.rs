// tcp_alerts - ported from stream/tcp/tcp_alerts.h (73 L)
// Original: 73 lines, md5: bc933c0dd84b560f88e8b65253d57c9c @ fe29cbe7403a
//
// TcpAlerts - per-direction TCP alert deduplication store.
//
// Deviations (documented):
// - ground uses snort::AlertInfo base class; Rust uses composition
//   (StreamAlertInfo { info: AlertInfo, seq }).
// - ground purge_alerts(Packet&, bool) static overload requires the
//   held_packet_queue static (not yet ported); omitted, annotated.
// - ground purge_alerts(Flow*) calls Flow::get_flow_stats() which is not
//   ported; the stats leg is skipped, annotated.

use crate::stream::stream::{seq_eq, AlertInfo, StreamAlertInfo};

/// TcpAlerts - ground: stream/tcp/tcp_alerts.h:38-71 (class TcpAlerts)
///
/// Per-tracker alert store: xtradata mask + dedup vector of StreamAlertInfo.
pub struct TcpAlerts {
    /// ground: uint32_t xtradata_mask = 0 (tcp_alerts.h:68, private)
    xtradata_mask: u32,

    /// ground: std::vector<StreamAlertInfo> alerts (tcp_alerts.h:69, private)
    alerts: Vec<StreamAlertInfo>,
}

impl TcpAlerts {
    /// ground: TcpAlerts() = default (tcp_alerts.h:40)
    pub fn new() -> Self {
        Self { xtradata_mask: 0, alerts: Vec::new() }
    }

    /// ground: void clear() { xtradata_mask = 0; alerts.clear(); }
    /// (tcp_alerts.h:42-46)
    pub fn clear(&mut self) {
        self.xtradata_mask = 0;
        self.alerts.clear();
    }

    /// ground: bool add_alert(uint32_t gid, uint32_t sid)
    /// (tcp_alerts.cc:35-50)
    ///
    /// Returns true if a NEW alert was added; false if already alerted
    /// (dedup by gid+sid with seq == 0 marker entry).
    pub fn add_alert(&mut self, gid: u32, sid: u32) -> bool {
        for alert in self.alerts.iter() {
            if alert.info.gid == gid
                && alert.info.sid == sid
                && seq_eq(alert.seq, 0)
            {
                return false;
            }
        }

        self.alerts
            .push(StreamAlertInfo::new(gid, sid, 0, 0, 0));

        true
    }

    /// ground: bool check_alerted(uint32_t gid, uint32_t sid)
    /// (tcp_alerts.cc:52-57)
    ///
    /// Returns true if an alert with matching gid+sid exists.
    pub fn check_alerted(&self, gid: u32, sid: u32) -> bool {
        for alert in self.alerts.iter() {
            if alert.info.gid == gid && alert.info.sid == sid {
                return true;
            }
        }

        false
    }

    /// ground: int update_alert(uint32_t gid, uint32_t sid, uint32_t event_id,
    ///         uint32_t event_second)
    /// (tcp_alerts.cc:59-75)
    ///
    /// Returns:
    ///   - 0 if updated existing entry (seq match, same second -> no new alert)
    ///   - 1 if a new entry was created (not found, or second changed)
    ///   - -1 if event_second == 0 and no existing entry (invalid)
    pub fn update_alert(&mut self, gid: u32, sid: u32, event_id: u32, event_second: u32) -> i32 {
        for alert in self.alerts.iter_mut() {
            if alert.info.gid == gid
                && alert.info.sid == sid
                && seq_eq(alert.seq, event_id)
            {
                if alert.info.event_second == event_second {
                    return 0;
                }
                alert.info.event_second = event_second;
                return 1;
            }
        }

        if event_second == 0 {
            return -1;
        }

        self.alerts
            .push(StreamAlertInfo::new(gid, sid, event_id, event_id, event_second));

        1
    }

    /// ground: void purge_alerts(snort::Flow* flow)
    /// (tcp_alerts.cc:77-105)
    ///
    /// DEV: ground's Flow::get_flow_stats() leg is not ported; the stats
    /// bookkeeping (alert_sent count, etc.) is skipped. Dedup pruning by
    /// seq-match is ported faithfully.
    pub fn purge_alerts(&mut self, _flow: *mut crate::flow::flow::Flow) {
        let mut j: usize = 0;
        let mut i: usize = 0;

        while i < self.alerts.len() {
            // ground: bool found = false; for (...) if (...) { found = true; break; }
            let mut found = false;
            let mut k: usize = 0;
            while k < self.alerts.len() {
                if i != k && seq_eq(self.alerts[i].seq, self.alerts[k].seq) {
                    found = true;
                    break;
                }
                k += 1;
            }

            if !found {
                self.alerts[j] = self.alerts[i];
                j += 1;
            }

            i += 1;
        }

        self.alerts.truncate(j);
    }

    /// ground: void set_xtradata_mask(uint32_t mask) { xtradata_mask = mask; }
    /// (tcp_alerts.h:60-63)
    pub fn set_xtradata_mask(&mut self, mask: u32) {
        self.xtradata_mask = mask;
    }

    /// ground: uint32_t get_xtradata_mask() const { return xtradata_mask; }
    /// (tcp_alerts.h:65-68)
    pub fn get_xtradata_mask(&self) -> u32 {
        self.xtradata_mask
    }

    /// ground: std::vector<StreamAlertInfo> alerts (tcp_alerts.h:69, private)
    /// Exposed read-only for logging/purge callers.
    pub fn alerts(&self) -> &[StreamAlertInfo] {
        &self.alerts
    }
}

impl Default for TcpAlerts {
    fn default() -> Self {
        Self::new()
    }
}
