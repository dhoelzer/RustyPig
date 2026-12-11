//! dns_rr_decoder_impl parity test
//!
//! Tests DNS resource record decoding functionality.

use snort3::service_inspectors::dns::dns_rr_decoder_impl::*;

#[test]
fn test_qtype_names() {
    assert_eq!(qtype_name(1), "A");
    assert_eq!(qtype_name(2), "NS");
    assert_eq!(qtype_name(5), "CNAME");
    assert_eq!(qtype_name(6), "SOA");
    assert_eq!(qtype_name(12), "PTR");
    assert_eq!(qtype_name(15), "MX");
    assert_eq!(qtype_name(16), "TXT");
    assert_eq!(qtype_name(28), "AAAA");
    assert_eq!(qtype_name(33), "SRV");
    assert_eq!(qtype_name(999), "UNKNOWN");
}

#[test]
fn test_decode_ip_a_record() {
    // A record: 192.168.1.1
    let rdata = [192, 168, 1, 1];
    let result = decode_rr(&rdata, 4, DNS_RR_TYPE_A).unwrap();
    assert_eq!(result, "192.168.1.1");
}

#[test]
fn test_decode_ip_aaaa_record() {
    // AAAA record: 2001:db8::1
    let mut rdata = [0u8; 16];
    rdata[0] = 0x20;
    rdata[1] = 0x01;
    rdata[2] = 0x0d;
    rdata[3] = 0xb8;
    rdata[15] = 0x01;
    
    let result = decode_rr(&rdata, 16, DNS_RR_TYPE_AAAA).unwrap();
    assert!(result.contains("2001:db8"));
}

#[test]
fn test_decode_txt_record() {
    // TXT record: "hello world"
    let rdata = [11, b'h', b'e', b'l', b'l', b'o', b' ', b'w', b'o', b'r', b'l', b'd'];
    let result = decode_rr(&rdata, 12, DNS_RR_TYPE_TXT).unwrap();
    assert!(result.contains("hello world"));
}

#[test]
fn test_decode_domain_name() {
    // Domain name: example.com
    // Format: [7]example[3]com[0]
    let rdata = [7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0];
    let result = decode_rr(&rdata, 13, DNS_RR_TYPE_CNAME).unwrap();
    assert_eq!(result, "example.com");
}

#[test]
fn test_decode_default_rr() {
    // Unknown type should return TYPE<number>
    let rdata = [0, 0, 0, 0];
    let result = decode_rr(&rdata, 4, 999).unwrap();
    assert_eq!(result, "TYPE999");
}

#[test]
fn test_decode_sshfp_record() {
    // SSHFP record: algo=1, type=1, digest_len=20
    let mut rdata = vec![1, 1, 20];
    rdata.extend_from_slice(&[0u8; 20]);
    
    let result = decode_rr(&rdata, 23, DNS_RR_TYPE_SSHFP).unwrap();
    assert!(result.starts_with("SSHFP 1 1"));
}

#[test]
fn test_invalid_rdlength() {
    // A record with wrong length should return empty or error
    let rdata = [192, 168];
    let result = decode_rr(&rdata, 2, DNS_RR_TYPE_A).unwrap();
    assert_eq!(result, "");
}

#[test]
fn test_all_supported_types() {
    // Test that all major RR types are handled
    let types = vec![
        DNS_RR_TYPE_A,
        DNS_RR_TYPE_AAAA,
        DNS_RR_TYPE_CNAME,
        DNS_RR_TYPE_NS,
        DNS_RR_TYPE_PTR,
        DNS_RR_TYPE_TXT,
        DNS_RR_TYPE_SOA,
        DNS_RR_TYPE_SRV,
        DNS_RR_TYPE_OPT,
        DNS_RR_TYPE_RRSIG,
        DNS_RR_TYPE_SPF,
        DNS_RR_TYPE_SSHFP,
    ];
    
    for rr_type in types {
        let rdata = [0u8; 16];
        let result = decode_rr(&rdata, 16, rr_type);
        assert!(result.is_ok(), "Failed to decode type {}", rr_type);
    }
}