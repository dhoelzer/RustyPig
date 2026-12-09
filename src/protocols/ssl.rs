//! Ported from protocols/ssl.h (snort3 @ fe29cbe7)
//! Original: 123 lines, md5: 6445f6f5cf9e996b21559cf14cbc0f07

/// SSL/TLS header (placeholder for actual SSL implementation)
#[derive(Debug, Clone)]
pub struct Ssl {
    pub version: u16,
    pub content_type: u8,
    pub length: u16,
}

impl Ssl {
    /// Create a new SSL header
    pub fn new(version: u16, content_type: u8, length: u16) -> Self {
        Self {
            version,
            content_type,
            length,
        }
    }
    
    /// Get SSL version
    pub fn version(&self) -> u16 {
        self.version
    }
    
    /// Get content type
    pub fn content_type(&self) -> u8 {
        self.content_type
    }
    
    /// Get length
    pub fn length(&self) -> u16 {
        self.length
    }
}

/// SSL/TLS content types
pub mod ssl_content_types {
    pub const CHANGE_CIPHER_SPEC: u8 = 20;
    pub const ALERT: u8 = 21;
    pub const HANDSHAKE: u8 = 22;
    pub const APPLICATION_DATA: u8 = 23;
}

/// SSL/TLS versions
pub mod ssl_versions {
    pub const SSL_3_0: u16 = 0x0300;
    pub const TLS_1_0: u16 = 0x0301;
    pub const TLS_1_1: u16 = 0x0302;
    pub const TLS_1_2: u16 = 0x0303;
    pub const TLS_1_3: u16 = 0x0304;
}
