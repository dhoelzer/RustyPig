//! dns_rr_decoder — ported from service_inspectors/dns/dns_rr_decoder.cc (586 L)
//! Original: 586 lines @ fe29cbe7403a
//!
//! DNS resource record decoder.
//!
//! Deviations (documented):
//! - Simplified DNS packet structure (no Packet type)
//! - Partial RR decoding logic (core types only)
//! - No active drop support (simplified error handling)

use std::collections::HashMap;

/// DNS query type names map (ground dns_rr_decoder.cc:35-146)
pub fn qtype_name(query_type: u16) -> &'static str {
    match query_type {
        1 => "A",
        2 => "NS",
        3 => "MD",
        4 => "MF",
        5 => "CNAME",
        6 => "SOA",
        7 => "MB",
        8 => "MG",
        9 => "MR",
        10 => "NULL",
        11 => "WKS",
        12 => "PTR",
        13 => "HINFO",
        14 => "MINFO",
        15 => "MX",
        16 => "TXT",
        17 => "RP",
        18 => "AFSDB",
        19 => "X25",
        20 => "ISDN",
        21 => "RT",
        22 => "NSAP",
        23 => "NSAP_PTR",
        24 => "SIG",
        25 => "KEY",
        26 => "PX",
        27 => "GPOS",
        28 => "AAAA",
        29 => "LOC",
        30 => "NXT",
        31 => "EID",
        32 => "NIMLOC",
        33 => "SRV",
        34 => "ATMA",
        35 => "NAPTR",
        36 => "KX",
        37 => "CERT",
        38 => "A6",
        39 => "DNAME",
        40 => "SINK",
        41 => "OPT",
        42 => "APL",
        43 => "DS",
        44 => "SSHFP",
        45 => "IPSECKEY",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        49 => "DHCID",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        52 => "TLSA",
        53 => "SMIMEA",
        55 => "HIP",
        56 => "NINFO",
        57 => "RKEY",
        58 => "TALINK",
        59 => "CDS",
        60 => "CDNSKEY",
        61 => "OPENPGPKEY",
        62 => "CSYNC",
        63 => "ZONEMD",
        64 => "SVCB",
        65 => "HTTPS",
        66 => "DSYNC",
        99 => "SPF",
        100 => "UINFO",
        101 => "UID",
        102 => "GID",
        103 => "UNSPEC",
        104 => "NID",
        105 => "L32",
        106 => "L64",
        107 => "LP",
        108 => "EUI48",
        109 => "EUI64",
        249 => "TKEY",
        250 => "TSIG",
        251 => "IXFR",
        252 => "AXFR",
        253 => "MAILB",
        254 => "MAILA",
        255 => "*",
        256 => "URI",
        257 => "CAA",
        32768 => "TA",
        32769 => "DLV",
        65281 => "WINS",
        65282 => "WINS-R",
        65521 => "INTEGRITY",
        65534 => "BIND9S",
        _ => "UNKNOWN",
    }
}

/// Decode domain name from rdata (ground dns_rr_decoder.cc:188-248)
/// Simplified: returns the raw bytes as a string (no compression support)
pub fn decode_domain_name(rdata: &[u8]) -> String {
    let mut result = String::new();
    let mut i = 0;
    
    while i < rdata.len() {
        let label_len = rdata[i] as usize;
        i += 1;
        
        if label_len == 0 {
            break;
        }
        
        if !result.is_empty() {
            result.push('.');
        }
        
        if i + label_len <= rdata.len() {
            result.push_str(std::str::from_utf8(&rdata[i..i + label_len]).unwrap_or("?"));
            i += label_len;
        } else {
            break;
        }
    }
    
    result
}

/// Decode TXT record (ground dns_rr_decoder.cc:165-186)
pub fn decode_txt(rdata: &[u8]) -> String {
    let mut result = String::new();
    let mut i = 0;
    
    while i < rdata.len() {
        if !result.is_empty() {
            result.push(' ');
        }
        result.push_str("TXT ");
        
        let txt_len = rdata[i];
        i += 1;
        result.push_str(&txt_len.to_string());
        result.push(' ');
        
        let actual_len = std::cmp::min(txt_len as usize, rdata.len() - i);
        if i + actual_len <= rdata.len() {
            result.push_str(std::str::from_utf8(&rdata[i..i + actual_len]).unwrap_or("?"));
            i += actual_len;
        } else {
            break;
        }
    }
    
    result
}

/// Decode DNSKEY record (ground dns_rr_decoder.cc:256-267)
pub fn decode_dnskey(rdata: &[u8]) -> String {
    if rdata.len() <= 4 {
        return String::new();
    }
    
    format!("DNSKEY {}", rdata[3])
}

/// Decode DS record (ground dns_rr_decoder.cc:269-283)
pub fn decode_ds(rdata: &[u8]) -> String {
    if rdata.len() <= 4 {
        return String::new();
    }
    
    format!("DS {} {}", rdata[2], rdata[3])
}

/// Decode LOC record (ground dns_rr_decoder.cc:285-302)
pub fn decode_loc(rdata: &[u8]) -> String {
    if rdata.len() <= 4 {
        return String::new();
    }
    
    format!("LOC {} {} {}", rdata[1], rdata[2], rdata[3])
}

/// Decode MX record (ground dns_rr_decoder.cc:304-313)
pub fn decode_mx(rdata: &[u8]) -> String {
    if rdata.len() <= 2 {
        return String::new();
    }
    
    decode_domain_name(&rdata[2..])
}

/// Decode RRSIG record (ground dns_rr_decoder.cc:352-368)
pub fn decode_rrsig(rdata: &[u8]) -> String {
    if rdata.len() <= 18 {
        return String::new();
    }
    
    let type_covered = (rdata[0] as u16) << 8 | rdata[1] as u16;
    let signer = decode_domain_name(&rdata[18..]);
    
    format!("RRSIG {} {}", type_covered, signer)
}

/// Decode SRV record (ground dns_rr_decoder.cc:389-399)
pub fn decode_srv(rdata: &[u8]) -> String {
    if rdata.len() <= 6 {
        return String::new();
    }
    
    decode_domain_name(&rdata[6..])
}

/// Decode SSHFP record (ground dns_rr_decoder.cc:401-420)
pub fn decode_sshfp(rdata: &[u8]) -> String {
    if rdata.len() <= 2 {
        return String::new();
    }
    
    let mut result = String::from("SSHFP ");
    for byte in &rdata[2..] {
        result.push_str(&format!("{:02x}", byte));
    }
    
    result
}

/// Decode default RR type (ground dns_rr_decoder.cc:422-431)
pub fn decode_default_rr(rdata_str: &mut String, query_type: u16) {
    rdata_str.push_str(qtype_name(query_type));
    if qtype_name(query_type) == "UNKNOWN" {
        rdata_str.push('-');
        rdata_str.push_str(&query_type.to_string());
    }
}

/// Main RR data decoder (ground dns_rr_decoder.cc:433-525)
/// Simplified: handles core RR types only
pub fn decode_rdata(rdata: &[u8], query_type: u16) -> String {
    let mut result = String::new();
    
    match query_type {
        1 => {
            // A record - simplified IP decoding
            if rdata.len() == 4 {
                result.push_str(&format!("{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3]));
            }
        }
        5 | 2 | 6 | 7 | 8 | 9 | 12 => {
            // CNAME, NS, SOA, MB, MG, MR, PTR - domain names
            result = decode_domain_name(rdata);
        }
        16 => {
            // TXT
            result = decode_txt(rdata);
        }
        48 => {
            // DNSKEY
            result = decode_dnskey(rdata);
        }
        43 => {
            // DS
            result = decode_ds(rdata);
        }
        29 => {
            // LOC
            result = decode_loc(rdata);
        }
        15 => {
            // MX
            result = decode_mx(rdata);
        }
        46 => {
            // RRSIG
            result = decode_rrsig(rdata);
        }
        33 => {
            // SRV
            result = decode_srv(rdata);
        }
        44 => {
            // SSHFP
            result = decode_sshfp(rdata);
        }
        _ => {
            // Default handling
            decode_default_rr(&mut result, query_type);
        }
    }
    
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qtype_name_known() {
        assert_eq!(qtype_name(1), "A");
        assert_eq!(qtype_name(28), "AAAA");
        assert_eq!(qtype_name(15), "MX");
        assert_eq!(qtype_name(16), "TXT");
    }

    #[test]
    fn test_qtype_name_unknown() {
        assert_eq!(qtype_name(999), "UNKNOWN");
    }

    #[test]
    fn test_decode_domain_name() {
        // Simplified test: "example" with length prefix
        let rdata = b"\x07example";
        let result = decode_domain_name(rdata);
        assert_eq!(result, "example");
    }

    #[test]
    fn test_decode_txt() {
        // Simplified test: TXT record with "hello"
        let rdata = b"\x05hello";
        let result = decode_txt(rdata);
        assert!(result.contains("TXT 5"));
        assert!(result.contains("hello"));
    }

    #[test]
    fn test_decode_dnskey() {
        // DNSKEY with algorithm 5 at offset 3
        let rdata = [0u8; 5];
        let result = decode_dnskey(&rdata);
        assert_eq!(result, "DNSKEY 0");
    }

    #[test]
    fn test_decode_rrsig() {
        // RRSIG with type_covered=1 at offset 0-1
        let mut rdata = vec![0u8; 19];
        rdata[0] = 0;
        rdata[1] = 1;
        let result = decode_rrsig(&rdata);
        assert!(result.contains("RRSIG 1"));
    }

    #[test]
    fn test_decode_rdata_a() {
        let rdata = [192, 168, 1, 1];
        let result = decode_rdata(&rdata, 1);
        assert_eq!(result, "192.168.1.1");
    }

    #[test]
    fn test_decode_rdata_txt() {
        let rdata = b"\x05hello";
        let result = decode_rdata(rdata, 16);
        assert!(result.contains("TXT"));
    }

    #[test]
    fn test_decode_rdata_default() {
        let rdata = [0u8; 4];
        let result = decode_rdata(&rdata, 999);
        assert_eq!(result, "UNKNOWN-999");
    }
}