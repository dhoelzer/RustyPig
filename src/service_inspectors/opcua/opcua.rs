//! opcua — ported from service_inspectors/opcua/opcua.cc (208 L)
//! Original: 208 lines @ fe29cbe7403a
//!
//! Main OPC UA inspector.
//!
//! Deviations (documented):
//! - Simplified OPC UA flow data structure (no OpcuaFlowData type)
//! - Partial inspector logic (no packet processing, no stats tracking)

/// OPC UA statistics (ground opcua.cc:43)
#[derive(Debug, Default)]
pub struct OpcuaStats {
    pub sessions: u64,
    pub frames: u64,
    pub concurrent_sessions: u64,
    pub max_concurrent_sessions: u64,
}

/// OPC UA inspector (ground opcua.cc:78-124)
#[derive(Debug)]
pub struct Opcua {
    pub stats: OpcuaStats,
}

impl Opcua {
    pub fn new() -> Self {
        Self {
            stats: OpcuaStats::default(),
        }
    }

    /// Evaluate a packet (ground opcua.cc:93-124)
    /// Simplified: just increments stats
    pub fn eval(&mut self) {
        self.stats.frames += 1;
    }
}

impl Default for Opcua {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_opcua_new() {
        let opcua = Opcua::new();
        assert_eq!(opcua.stats.sessions, 0);
        assert_eq!(opcua.stats.frames, 0);
    }

    #[test]
    fn test_opcua_eval() {
        let mut opcua = Opcua::new();
        opcua.eval();
        assert_eq!(opcua.stats.frames, 1);
        opcua.eval();
        assert_eq!(opcua.stats.frames, 2);
    }

    #[test]
    fn test_opcua_stats_default() {
        let stats = OpcuaStats::default();
        assert_eq!(stats.sessions, 0);
        assert_eq!(stats.frames, 0);
        assert_eq!(stats.concurrent_sessions, 0);
        assert_eq!(stats.max_concurrent_sessions, 0);
    }
}