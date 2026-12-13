// Probe: what decode depth does the landed codec ladder actually reach?
#![allow(dead_code)]

use snort3::protocols::packet_manager::PacketManager;

#[test]
fn probe_decode_depth() {
    let mut data: Vec<u8> = Vec::new();
    // Eth header: dst(6) src(6) ethertype(2)=0x0800
    data.extend_from_slice(&[0u8; 6]);
    data.extend_from_slice(&[0u8; 6]);
    data.extend_from_slice(&[0x08, 0x00]); // IPv4
    // IPv4 header (20 bytes) — checksum 0x7ccd (valid for src=127.0.0.1 dst=127.0.0.1)
    data.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x7c, 0xcd, 127, 0, 0, 1, 127,
        0, 0, 1,
    ]);
    // TCP header (20 bytes)
    data.extend_from_slice(&[
        0x00, 0x50, 0x00, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
    ]);

    let mut pm = PacketManager::default();
    let mut pkt = pm.alloc(data, 1); // DLT_EN10MB
    pm.decode(&mut pkt, false);
    println!(
        "PROBE num_layers={} len={} ip_proto_next={}",
        pkt.num_layers, pkt.len, pkt.ip_proto_next
    );
    // Dump the layer prot_ids
    if !pkt.layers.is_null() {
        for i in 0..pkt.num_layers as usize {
            unsafe {
                let lyr = &*pkt.layers.add(i);
                println!(
                    "PROBE layer[{}] prot_id={} start={} length={}",
                    i, lyr.prot_id, lyr.start as usize, lyr.length
                );
            }
        }
    }
    let stats = snort3::protocols::packet_manager::decode_stats_get();
    println!("PROBE stats[0..10]={:?}", &stats[0..10]);
}