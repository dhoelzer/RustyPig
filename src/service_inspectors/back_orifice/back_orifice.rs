//! back_orifice — ported from service_inspectors/back_orifice/back_orifice.cc (554 L)
//! Original: 554 lines @ fe29cbe7403a
//!
//! Back Orifice detection implementation.
//!
//! Deviations (documented):
//! - Simplified detection engine integration (return detection codes instead of queueing events)
//! - Lookup tables computed on-demand instead of precalculated at init
//! - Statistics simplified

/// Back Orifice default key (ground back_orifice.cc:119)
pub const BO_DEFAULT_KEY: u64 = 31337;

/// Back Orifice magic size (ground back_orifice.cc:120)
pub const BO_MAGIC_SIZE: usize = 8;

/// Back Orifice minimum size (ground back_orifice.cc:121)
pub const BO_MIN_SIZE: usize = 18;

/// Back Orifice default port (ground back_orifice.cc:122)
pub const BO_DEFAULT_PORT: u16 = 31337;

/// Back Orifice type ping (ground back_orifice.cc:124)
pub const BO_TYPE_PING: u8 = 1;

/// Back Orifice from unknown (ground back_orifice.cc:125)
pub const BO_FROM_UNKNOWN: i32 = 0;

/// Back Orifice from client (ground back_orifice.cc:126)
pub const BO_FROM_CLIENT: i32 = 1;

/// Back Orifice from server (ground back_orifice.cc:127)
pub const BO_FROM_SERVER: i32 = 2;

/// Back Orifice buffer size (ground back_orifice.cc:129)
pub const BO_BUF_SIZE: usize = 8;

/// Back Orifice buffer attack size (ground back_orifice.cc:130)
pub const BO_BUF_ATTACK_SIZE: u32 = 1024;

/// Back Orifice GID (ground back_orifice.cc:153)
pub const GID_BO: u16 = 105;

/// Back Orifice traffic detect (ground back_orifice.cc:155)
pub const BO_TRAFFIC_DETECT: u16 = 1;

/// Back Orifice client traffic detect (ground back_orifice.cc:156)
pub const BO_CLIENT_TRAFFIC_DETECT: u16 = 2;

/// Back Orifice server traffic detect (ground back_orifice.cc:157)
pub const BO_SERVER_TRAFFIC_DETECT: u16 = 3;

/// Back Orifice snort buffer attack (ground back_orifice.cc:158)
pub const BO_SNORT_BUFFER_ATTACK: u16 = 4;

/// Back Orifice magic cookie (ground back_orifice.cc:238)
pub const BO_MAGIC_COOKIE: &[u8] = b"*!*QWTY?";

/// Back Orifice random number generator state (ground back_orifice.cc:140)
#[derive(Debug)]
pub struct BoRandState {
    holdrand: u64,
}

impl BoRandState {
    pub fn new() -> Self {
        Self { holdrand: 1 }
    }

    /// Back Orifice "encryption" algorithm (ground back_orifice.cc:224-228)
    pub fn bo_rand(&mut self) -> u8 {
        self.holdrand = self.holdrand.wrapping_mul(214013).wrapping_add(2531011);
        ((self.holdrand >> 16) & 0xFF) as u8
    }

    pub fn set_key(&mut self, key: u64) {
        self.holdrand = key;
    }
}

impl Default for BoRandState {
    fn default() -> Self {
        Self::new()
    }
}

/// Back Orifice detection result
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoDetection {
    NoDetection,
    TrafficDetect,
    ClientTrafficDetect,
    ServerTrafficDetect,
    SnortBufferAttack,
}

/// Back Orifice inspector (simplified)
#[derive(Debug)]
pub struct BackOrificeInspector {
    rand_state: BoRandState,
}

impl BackOrificeInspector {
    pub fn new() -> Self {
        Self {
            rand_state: BoRandState::new(),
        }
    }

    /// Get direction of Back Orifice traffic (ground back_orifice.cc:317-414)
    pub fn get_direction(&mut self, dst_port: u16, src_port: u16, packet_data: &[u8]) -> i32 {
        // Check for default port on either side
        if dst_port == BO_DEFAULT_PORT {
            return BO_FROM_CLIENT;
        } else if src_port == BO_DEFAULT_PORT {
            return BO_FROM_SERVER;
        }

        // Didn't find default port, so look for ping packet
        if packet_data.len() < 4 {
            return BO_FROM_UNKNOWN;
        }

        // Get length from BO header - 32 bit int
        let mut len = 0u32;
        for i in 0..4 {
            let plaintext = packet_data[i] ^ self.rand_state.bo_rand();
            let l = plaintext as u32;
            len += l << (8 * i);
        }

        // Get ID from BO header - 32 bit int
        // Skip 4 bytes for ID

        // Do more len checking
        if len >= BO_BUF_ATTACK_SIZE {
            return BO_FROM_UNKNOWN;
        }

        // Adjust for BO packet header length
        if (len as usize) <= BO_MIN_SIZE {
            // Need some data, or we can't figure out client or server
            return BO_FROM_UNKNOWN;
        } else {
            len -= BO_MIN_SIZE as u32;
        }

        if len > 7 {
            len = 7; // we need no more than 7 variable chars
        }

        // Continue parsing BO header
        let type_byte = packet_data[8] ^ self.rand_state.bo_rand();
        let type_masked = type_byte & 0x3F;

        // Only examine data if this is a ping request or response
        if type_masked == BO_TYPE_PING {
            if len < 7 {
                return BO_FROM_CLIENT;
            }

            let mut buf1 = [0u8; BO_BUF_SIZE];
            for i in 0..len as usize {
                if 9 + i >= packet_data.len() {
                    return BO_FROM_UNKNOWN;
                }
                buf1[i] = packet_data[9 + i] ^ self.rand_state.bo_rand();

                if buf1[i] == 0 {
                    return BO_FROM_UNKNOWN;
                }
            }

            if (buf1[3] == b'P' || buf1[3] == b'p') &&
               (buf1[4] == b'O' || buf1[4] == b'o') &&
               (buf1[5] == b'N' || buf1[5] == b'n') &&
               (buf1[6] == b'G' || buf1[6] == b'g') {
                return BO_FROM_SERVER;
            } else {
                return BO_FROM_CLIENT;
            }
        }

        BO_FROM_UNKNOWN
    }

    /// Check for Back Orifice magic cookie (ground back_orifice.cc:428-491)
    pub fn eval(&mut self, packet_data: &[u8], dst_port: u16, src_port: u16) -> BoDetection {
        // Make sure it's at least 19 bytes long
        if packet_data.len() < BO_MIN_SIZE {
            return BoDetection::NoDetection;
        }

        // Take the first two characters of the packet and generate the reference
        let cyphertext_referent = ((packet_data[0] as u16) << 8) | (packet_data[1] as u16);
        let cyphertext_suffix = ((packet_data[6] as u16) << 8) | (packet_data[7] as u16);

        // Try to decrypt with different keys
        for key_seed in 0..65536u64 {
            self.rand_state.set_key(key_seed);

            // Generate cyphertext for this key
            let mut cookie_cyphertext = [0u8; BO_MAGIC_SIZE];
            for i in 0..BO_MAGIC_SIZE {
                cookie_cyphertext[i] = BO_MAGIC_COOKIE[i] ^ self.rand_state.bo_rand();
            }

            // Check if the first two bytes match
            let referent = ((cookie_cyphertext[0] as u16) << 8) | (cookie_cyphertext[1] as u16);
            if referent != cyphertext_referent {
                continue;
            }

            // Check if the last two bytes match
            let suffix = ((cookie_cyphertext[6] as u16) << 8) | (cookie_cyphertext[7] as u16);
            if suffix != cyphertext_suffix {
                continue;
            }

            // Full decryption check
            self.rand_state.set_key(key_seed);
            let mut magic_data = 0;
            let mut pkt_data = 0;

            while pkt_data < BO_MAGIC_SIZE && pkt_data < packet_data.len() {
                let plaintext = packet_data[pkt_data] ^ self.rand_state.bo_rand();
                if BO_MAGIC_COOKIE[magic_data] != plaintext {
                    break;
                }
                magic_data += 1;
                pkt_data += 1;
            }

            if pkt_data == BO_MAGIC_SIZE {
                // Magic cookie matched, detect direction
                let direction = self.get_direction(dst_port, src_port, &packet_data[BO_MAGIC_SIZE..]);
                
                return match direction {
                    BO_FROM_CLIENT => BoDetection::ClientTrafficDetect,
                    BO_FROM_SERVER => BoDetection::ServerTrafficDetect,
                    _ => BoDetection::TrafficDetect,
                };
            }
        }

        BoDetection::NoDetection
    }
}

impl Default for BackOrificeInspector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bo_rand_state() {
        let mut rand = BoRandState::new();
        
        // Test with default key
        rand.set_key(BO_DEFAULT_KEY);
        let first = rand.bo_rand();
        let second = rand.bo_rand();
        
        // Just verify it produces different values
        assert_ne!(first, second);
    }

    #[test]
    fn test_back_orifice_inspector_new() {
        let inspector = BackOrificeInspector::new();
        assert_eq!(inspector.rand_state.holdrand, 1);
    }

    #[test]
    fn test_eval_too_short() {
        let mut inspector = BackOrificeInspector::new();
        let packet_data = vec![0u8; 10]; // Too short
        
        let result = inspector.eval(&packet_data, 31337, 12345);
        assert_eq!(result, BoDetection::NoDetection);
    }

    #[test]
    fn test_eval_no_detection() {
        let mut inspector = BackOrificeInspector::new();
        let packet_data = vec![0u8; 20]; // Random data
        
        let result = inspector.eval(&packet_data, 31337, 12345);
        assert_eq!(result, BoDetection::NoDetection);
    }

    #[test]
    fn test_get_direction_default_port() {
        let mut inspector = BackOrificeInspector::new();
        let packet_data = vec![0u8; 20];
        
        // Default port on destination -> client
        let dir = inspector.get_direction(31337, 12345, &packet_data);
        assert_eq!(dir, BO_FROM_CLIENT);
        
        // Default port on source -> server
        let dir = inspector.get_direction(12345, 31337, &packet_data);
        assert_eq!(dir, BO_FROM_SERVER);
    }

    #[test]
    fn test_get_direction_unknown() {
        let mut inspector = BackOrificeInspector::new();
        let packet_data = vec![0u8; 20];
        
        // No default port -> unknown
        let dir = inspector.get_direction(12345, 54321, &packet_data);
        assert_eq!(dir, BO_FROM_UNKNOWN);
    }

    #[test]
    fn test_constants() {
        assert_eq!(BO_DEFAULT_KEY, 31337);
        assert_eq!(BO_MAGIC_SIZE, 8);
        assert_eq!(BO_MIN_SIZE, 18);
        assert_eq!(BO_DEFAULT_PORT, 31337);
        assert_eq!(BO_TYPE_PING, 1);
        assert_eq!(GID_BO, 105);
        assert_eq!(BO_MAGIC_COOKIE, b"*!*QWTY?");
    }
}