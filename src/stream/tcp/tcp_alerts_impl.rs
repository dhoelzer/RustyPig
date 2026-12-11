// tcp_alerts - ported from stream/tcp/tcp_alerts.cc (107 L)
// Original: 107 lines, md5: f7d222eb9b389e880f8506a6551f3d3a @ fe29cbe7403a
//
// Alerts implementation.
//
// Deviations (documented):
// - ground Alerts methods (add_alert/check_alerted/update_alert/purge_alerts)
//   are now real methods on TcpAlerts in tcp_alerts.rs; this shim remains
//   for module symmetry.

use crate::stream::tcp::tcp_alerts::TcpAlerts;

/// ground: TcpAlerts::process leg (tcp_alerts.cc:35-50) lives on TcpAlerts::add_alert
pub fn tcp_alerts_add_alert(alerts: &mut TcpAlerts, gid: u32, sid: u32) -> bool {
    alerts.add_alert(gid, sid)
}
