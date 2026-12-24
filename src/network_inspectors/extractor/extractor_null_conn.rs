//! `network_inspectors/extractor/extractor_null_conn.h` (47 L / 1748 B,
//! md5 `9f39419919d367d02f64fce98c217568`) — the extractor null connector
//! seat: the `ExtractorNullConnector` class (h :25-:45), the do-nothing
//! connector the logger factory falls back to when the ConnectorManager
//! has no seat for the requested name (extractor_logger.cc :46).
//!
//! Ground author line (h :18, rides verbatim):
//! "extractor_null_conn.h author Vitalii Horbatov <vhorbato@cisco.com>".
//!
//! The C class derives `snort::Connector` and overrides four faces; the
//! rest (get_id -> the `null` sentinel, flush -> true, allocate_connector_
//! message, reinit) are INHERITED base defaults (connector.h :119-:137),
//! which ride the landed `Connector` trait's default methods
//! (framework/connector.rs :138-:166) — the trait's defaults reproduce
//! the base-class defaults verbatim, so the null connector inherits them
//! exactly as the C class does.
//!
//! Deviations (ALL structurally forced):
//! - The C `transmit_message` overload pair (h :34-:35 lvalue + h :37-:38
//!   rvalue) collapses to ONE Rust trait face — the landed connector.rs
//!   :130-:131 posture (the Rust borrow model covers both; the C pair
//!   exists only for the overload ladder).
//! - The C `receive_message(bool)` returns a default `ConnectorMsg()` BY
//!   VALUE (h :40-:41 — the C face never fails); the landed trait face
//!   rides `Option<ConnectorMsg>` (connector.rs :131-:135, the banked
//!   deviation), so the empty-message return rides `Some(ConnectorMsg::
//!   new())` — the `None` arm is the Rust-side timeout/failure face the
//!   C class does not have.
//! - The C private `snort::ConnectorConfig conf` seat (h :44) rides a
//!   private `ConnectorConfig` field; the ctor's two assignments (h :30-:31)
//!   ride `ConnectorConfig::new(Direction::ConnDuplex, "null")` (the
//!   landed config ctor, connector.rs :118).
//! - The stub's placeholder name `ExtractorNullConn` RENAMES to the
//!   ground class name `ExtractorNullConnector` (the ground-name law;
//!   zero inbound references to the old name).

use crate::framework::connector::{
    Connector, ConnectorConfig, ConnectorId, ConnectorMsg, Direction,
};

/// The ground `ExtractorNullConnector` class (extractor_null_conn.h
/// :25-:45): `class ExtractorNullConnector : public snort::Connector` —
/// the do-nothing connector (the logger factory's default fallback).
pub struct ExtractorNullConnector {
    /// h :44 `snort::ConnectorConfig conf;` — the private config seat
    /// (the C class stores the config as a member; the base class holds
    /// a `const ConnectorConfig&` to it — the Rust face rides the owned
    /// config directly, the reference seat is structural).
    conf: ConnectorConfig,
}

impl ExtractorNullConnector {
    /// h :28-:32 the ctor:
    /// ```text
    /// ExtractorNullConnector() : snort::Connector(conf)
    /// {
    ///     conf.connector_name = "null";
    ///     conf.direction = snort::Connector::CONN_DUPLEX;
    /// }
    /// ```
    /// The C base-ctor call `snort::Connector(conf)` binds the base's
    /// config reference; the Rust face rides the landed
    /// `ConnectorConfig::new(direction, connector_name)` (connector.rs
    /// :118) with the two assignments' values.
    pub fn new() -> Self {
        Self {
            conf: ConnectorConfig::new(Direction::ConnDuplex, "null"),
        }
    }
}

impl Default for ExtractorNullConnector {
    fn default() -> Self {
        Self::new()
    }
}

impl Connector for ExtractorNullConnector {
    /// h :34-:35 + h :37-:38: the C `transmit_message` overload pair
    /// (const& and && overloads, both `const ID& = null`) -> `true`.
    /// The two C overloads collapse to ONE Rust trait face (the landed
    /// connector.rs :130-:131 posture — the Rust borrow model covers
    /// both arms; the C pair exists only for the overload ladder).
    fn transmit_message(&self, _msg: &ConnectorMsg, _id: &ConnectorId) -> bool {
        true
    }

    /// h :40-:41: `snort::ConnectorMsg receive_message(bool) override
    /// { return snort::ConnectorMsg(); }` — the C face returns a default
    /// (empty) message by value and NEVER fails. The landed trait face
    /// rides `Option<ConnectorMsg>` (connector.rs :131-:135): the empty
    /// message rides `Some(ConnectorMsg::new())`; the `None` arm is the
    /// Rust-side timeout/failure face the C class does not have (the
    /// banked deviation — the C return is faithful here).
    fn receive_message(&self, _block: bool) -> Option<ConnectorMsg> {
        Some(ConnectorMsg::new())
    }

    /// h :31: `conf.direction` — the base class's
    /// `get_connector_direction()` reads `config.direction`
    /// (connector.h :157-:158); the null connector's config direction is
    /// CONN_DUPLEX (h :31).
    fn get_connector_direction(&self) -> Direction {
        self.conf.direction
    }

    /// h :30: `conf.connector_name` — the base class's
    /// `get_connector_name()` reads `config.connector_name`
    /// (connector.h :161-:162); the null connector's name is "null".
    fn get_connector_name(&self) -> &str {
        &self.conf.connector_name
    }

    // INHERITED base defaults (the C class overrides NONE of these —
    // connector.h :119-:137), riding the landed trait defaults verbatim:
    //   get_id()                  -> ConnectorId::NULL  (connector.h :119-:120)
    //   allocate_connector_message -> the zeroed buffer wrap (connector.h :122-:127)
    //   flush()                   -> true               (connector.h :133-:134)
    //   reinit()                  -> no-op              (connector.h :136-:137)
}
