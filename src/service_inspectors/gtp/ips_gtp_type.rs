//! gtp_type — ported from service_inspectors/gtp/ips_gtp_type.cc (270 L)
//! Original: 270 lines @ fe29cbe7403a
//!
//! GTP message type rule option implementation.
//!
//! Deviations (documented):
//! - Simplified option structure (uses constants instead of class hierarchy)
//! - Rule matching logic simplified for Rust integration

/// GTP message types
pub const GTP_ECHO_REQ: u8 = 1;
pub const GTP_ECHO_RESP: u8 = 2;
pub const GTP_VERSION_NOT_SUPPORTED: u8 = 3;
pub const GTP_NODE_NOT_SUPPORTED: u8 = 20;
pub const GTP_LOCATION_REQ: u8 = 31;
pub const GTP_LOCATION_RESP: u8 = 32;
pub const GTP_IDENTIFICATION_REQ: u8 = 33;
pub const GTP_IDENTIFICATION_RESP: u8 = 34;
pub const GTP_SGSN_CONTEXT_REQ: u8 = 35;
pub const GTP_SGSN_CONTEXT_RESP: u8 = 36;
pub const GTP_SGSN_CONTEXT_ACK: u8 = 37;
pub const GTP_SGSN_CONTEXT_FAIL: u8 = 38;
pub const GTP_SGSN_CONTEXT_END: u8 = 39;
pub const GTP_IE_NOT_SUPPORTED: u8 = 40;
pub const GTP_SGSN_CONTEXT_PUSH: u8 = 41;
pub const GTP_RAN_CONTEXT_REL_REQ: u8 = 42;
pub const GTP_RAN_CONTEXT_REL_RESP: u8 = 43;
pub const GTP_RAN_CONTEXT_REL_CMD: u8 = 44;
pub const GTP_MSG_NOT_SUPPORTED: u8 = 52;
pub const GTP_VERSION_NOT_SUPPORTED2: u8 = 53;
pub const GTP_INVALID_MSG_TYPE: u8 = 54;
pub const GTP_MSR_INFO_REQ: u8 = 64;
pub const GTP_MSR_INFO_RESP: u8 = 65;
pub const GTP_MSR_INFO_ACK: u8 = 66;
pub const GTP_DOWNLOAD_SUB_REQ: u8 = 67;
pub const GTP_DOWNLOAD_SUB_RESP: u8 = 68;
pub const GTP_DOWNLOAD_SUB_ACK: u8 = 69;
pub const GTP_DELETE_SUB_REQ: u8 = 70;
pub const GTP_DELETE_SUB_RESP: u8 = 71;
pub const GTP_DELETE_SUB_ACK: u8 = 72;
pub const GTP_INIT_CTX_REQ: u8 = 73;
pub const GTP_INIT_CTX_RESP: u8 = 74;
pub const GTP_INIT_CTX_ERR: u8 = 75;
pub const GTP_INFO_FORW_REQ: u8 = 82;
pub const GTP_INFO_FORW_RESP: u8 = 83;
pub const GTP_FAILED_ACK_REQ: u8 = 84;
pub const GTP_FAILED_ACK_RESP: u8 = 85;
pub const GTP_ERR_INDICATION: u8 = 86;

/// GTP Type Option
#[derive(Debug, Clone)]
pub struct GtpTypeOption {
    pub message_type: u8,
}

impl GtpTypeOption {
    pub fn new(message_type: u8) -> Self {
        Self { message_type }
    }

    /// Check if a GTP message matches this type option
    pub fn matches(&self, message_type: u8) -> bool {
        message_type == self.message_type
    }

    /// Get the message type name
    pub fn type_name(msg_type: u8) -> &'static str {
        match msg_type {
            GTP_ECHO_REQ => "echo_req",
            GTP_ECHO_RESP => "echo_resp",
            GTP_VERSION_NOT_SUPPORTED => "version_not_supported",
            GTP_NODE_NOT_SUPPORTED => "node_not_supported",
            GTP_LOCATION_REQ => "location_req",
            GTP_LOCATION_RESP => "location_resp",
            GTP_SGSN_CONTEXT_REQ => "sgsn_context_req",
            GTP_SGSN_CONTEXT_RESP => "sgsn_context_resp",
            GTP_SGSN_CONTEXT_ACK => "sgsn_context_ack",
            GTP_SGSN_CONTEXT_FAIL => "sgsn_context_fail",
            GTP_SGSN_CONTEXT_END => "sgsn_context_end",
            GTP_IE_NOT_SUPPORTED => "ie_not_supported",
            GTP_SGSN_CONTEXT_PUSH => "sgsn_context_push",
            GTP_RAN_CONTEXT_REL_REQ => "ran_context_rel_req",
            GTP_RAN_CONTEXT_REL_RESP => "ran_context_rel_resp",
            GTP_RAN_CONTEXT_REL_CMD => "ran_context_rel_cmd",
            GTP_MSG_NOT_SUPPORTED => "msg_not_supported",
            GTP_INVALID_MSG_TYPE => "invalid_msg_type",
            GTP_MSR_INFO_REQ => "msr_info_req",
            GTP_MSR_INFO_RESP => "msr_info_resp",
            GTP_MSR_INFO_ACK => "msr_info_ack",
            GTP_DOWNLOAD_SUB_REQ => "download_sub_req",
            GTP_DOWNLOAD_SUB_RESP => "download_sub_resp",
            GTP_DOWNLOAD_SUB_ACK => "download_sub_ack",
            GTP_DELETE_SUB_REQ => "delete_sub_req",
            GTP_DELETE_SUB_RESP => "delete_sub_resp",
            GTP_DELETE_SUB_ACK => "delete_sub_ack",
            GTP_INIT_CTX_REQ => "init_ctx_req",
            GTP_INIT_CTX_RESP => "init_ctx_resp",
            GTP_INIT_CTX_ERR => "init_ctx_err",
            GTP_INFO_FORW_REQ => "info_forw_req",
            GTP_INFO_FORW_RESP => "info_forw_resp",
            GTP_FAILED_ACK_REQ => "failed_ack_req",
            GTP_FAILED_ACK_RESP => "failed_ack_resp",
            GTP_ERR_INDICATION => "err_indication",
            _ => "unknown",
        }
    }
}

/// GTP Type Rule Option configuration
#[derive(Debug, Clone)]
pub struct GtpTypeConfig {
    pub enabled: bool,
    pub message_types: Vec<u8>,
}

impl GtpTypeConfig {
    pub fn new() -> Self {
        Self {
            enabled: true,
            message_types: Vec::new(),
        }
    }

    pub fn add_message_type(&mut self, msg_type: u8) {
        if !self.message_types.contains(&msg_type) {
            self.message_types.push(msg_type);
        }
    }

    pub fn remove_message_type(&mut self, msg_type: u8) {
        self.message_types.retain(|&t| t != msg_type);
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn get_message_types(&self) -> &[u8] {
        &self.message_types
    }
}

impl Default for GtpTypeConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gtp_type_option_new() {
        let opt = GtpTypeOption::new(GTP_ECHO_REQ);
        assert_eq!(opt.message_type, GTP_ECHO_REQ);
    }

    #[test]
    fn test_gtp_type_option_matches() {
        let opt = GtpTypeOption::new(GTP_ECHO_REQ);
        assert!(opt.matches(GTP_ECHO_REQ));
        assert!(!opt.matches(GTP_ECHO_RESP));
    }

    #[test]
    fn test_gtp_type_name() {
        assert_eq!(GtpTypeOption::type_name(GTP_ECHO_REQ), "echo_req");
        assert_eq!(GtpTypeOption::type_name(GTP_ECHO_RESP), "echo_resp");
        assert_eq!(GtpTypeOption::type_name(99), "unknown");
    }

    #[test]
    fn test_gtp_type_config() {
        let mut config = GtpTypeConfig::new();
        assert!(config.is_enabled());
        assert_eq!(config.get_message_types().len(), 0);

        config.add_message_type(GTP_ECHO_REQ);
        config.add_message_type(GTP_LOCATION_REQ);
        assert_eq!(config.get_message_types().len(), 2);

        config.remove_message_type(GTP_ECHO_REQ);
        assert_eq!(config.get_message_types().len(), 1);
    }
}