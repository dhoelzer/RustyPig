//! TCP connector — `connectors/tcp_connector/tcp_connector.h` (row 158).
//!
//! Ground: `connectors/tcp_connector/tcp_connector.h` (80 L, md5 a22db8b64fc447ce4de53f13f9f0cd03).
//! Author: Ed Borgoyn

/// TCP format version (h:26).
pub const TCP_FORMAT_VERSION: u8 = 1;

/// TCP connector message header (h:34-44).
///
/// The C class is a packed structure for message framing.
pub struct TcpConnectorMsgHdr {
    /// Version byte (h:42).
    pub version: u8,
    /// Message length (h:43).
    pub connector_msg_length: u16,
}

impl TcpConnectorMsgHdr {
    /// Create a new message header with length (h:40-43).
    pub fn new(length: u16) -> Self {
        Self {
            version: TCP_FORMAT_VERSION,
            connector_msg_length: length,
        }
    }
}

/// TCP connector (h:46-77).
///
/// The C class inherits from `snort::Connector` and manages TCP socket communication.
pub struct TcpConnector {
    /// Socket file descriptor (h:55).
    pub sock_fd: i32,
}

impl TcpConnector {
    /// Create a new TCP connector (h:48).
    ///
    /// The C constructor takes a config reference and socket file descriptor.
    pub fn new(sock_fd: i32) -> Self {
        Self {
            sock_fd,
        }
    }
}
