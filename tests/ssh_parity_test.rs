//! ssh parity test
//!
//! Tests SSH protocol inspector functionality.

use snort3::service_inspectors::ssh::ssh::*;

#[test]
fn test_ssh_data_new() {
    let data = SshData::new();
    assert_eq!(data.version, SSH_VERSION_UNKNOWN);
    assert_eq!(data.state_flags, SSH_FLG_CLEAR);
    assert!(!data.ssh_aborted);
}

#[test]
fn test_ssh_flow_data_new() {
    let flow_data = SshFlowData::new();
    assert_eq!(flow_data.session.version, SSH_VERSION_UNKNOWN);
}

#[test]
fn test_is_us_ascii() {
    assert!(is_us_ascii(b"hello world", 11));
    assert!(is_us_ascii(b"", 0));
    assert!(!is_us_ascii(&[0x80, 0x00], 2));
    assert!(!is_us_ascii(&[0xFF], 1));
}

#[test]
fn test_ssh_inspector_new() {
    let inspector = SshInspector::new();
    assert!(inspector.config.enabled);
    assert_eq!(inspector.stats.concurrent_sessions, 0);
    assert_eq!(inspector.stats.max_concurrent_sessions, 0);
}

#[test]
fn test_session_creation() {
    let mut inspector = SshInspector::new();
    let _session = inspector.create_session(123);
    assert_eq!(inspector.stats.concurrent_sessions, 1);
    assert_eq!(inspector.stats.max_concurrent_sessions, 1);
}

#[test]
fn test_session_retrieval() {
    let mut inspector = SshInspector::new();
    let _session = inspector.create_session(456);
    
    let retrieved = inspector.get_session(456);
    assert!(retrieved.is_some());
    
    let not_found = inspector.get_session(999);
    assert!(not_found.is_none());
}

#[test]
fn test_ssh_stats() {
    let mut inspector = SshInspector::new();
    
    // Create multiple sessions
    let _s1 = inspector.create_session(1);
    let _s2 = inspector.create_session(2);
    let _s3 = inspector.create_session(3);
    
    assert_eq!(inspector.stats.concurrent_sessions, 3);
    assert_eq!(inspector.stats.max_concurrent_sessions, 3);
}

#[test]
fn test_ssh_config() {
    let config = SshConfig::new();
    assert!(config.enabled);
    assert_eq!(config.max_sessions, 1000);
}

#[test]
fn test_state_flags() {
    let mut session = SshData::new();
    
    // Test setting client ID string seen
    session.state_flags |= SSH_FLG_CLIENT_IDSTRING_SEEN;
    assert!(session.state_flags & SSH_FLG_CLIENT_IDSTRING_SEEN != 0);
    
    // Test setting server ID string seen
    session.state_flags |= SSH_FLG_SERV_IDSTRING_SEEN;
    assert!(session.state_flags & SSH_FLG_SERV_IDSTRING_SEEN != 0);
}

#[test]
fn test_ssh_aborted_flag() {
    let mut session = SshData::new();
    assert!(!session.ssh_aborted);
    
    session.ssh_aborted = true;
    assert!(session.ssh_aborted);
}