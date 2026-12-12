//! Parity tests for get_vlan_layer / get_outer_vlan_layer.
//!
//! Ground: src/protocols/layer.h:130-131, layer.cc:149-164.
//! Ground is a free function returning `*const vlan::VlanTagHdr` (raw
//! u16/u16 layout). Rust returns the layer's raw `start` bytes as
//! `*const u8` because the Rust `Vlan` struct has a different field layout
//! (DEVIATION documented on the faces in src/protocols/layer.rs).

use snort3::protocols::layer::Layer;
use snort3::protocols::packet::Packet;
use snort3::protocols::vlan::Vlan;

/// Build a Packet whose `layers` points at `n` Layer records, each `start`
/// pointing at a distinct static byte blob.
fn make_packet(n: u8, vlan_idx: u8, vlan_idx_outer: u8) -> Packet {
    // Static blobs the Layer records point into (stable addresses).
    static BLOBS: [u8; 3] = [0xAA, 0xBB, 0xCC];

    let mut layers: Vec<Layer> = Vec::new();
    for i in 0..n {
        layers.push(Layer {
            start: unsafe { BLOBS.as_ptr().add((i as usize) % BLOBS.len()) },
            prot_id: 0,
            length: 0,
        });
    }
    let layers_ptr = layers.as_mut_ptr();
    std::mem::forget(layers); // keep the Vec alive for the packet's lifetime

    let mut p = Packet::new(vec![], 1);
    p.num_layers = n;
    p.layers = layers_ptr;
    p.vlan_idx = vlan_idx;
    p.vlan_idx_outer = vlan_idx_outer;
    p
}

#[test]
fn get_vlan_layer_returns_start_of_vindexed_layer() {
    // ground layer.cc:149-155: lyr = p->layers + p->vlan_idx; return lyr->start.
    let mut p = make_packet(3, 1, 0);
    p.proto_bits |= snort3::framework::decode_data::PROTO_BIT__VLAN;

    let got = p.get_vlan_layer().expect("vlan layer present");
    // The layer at index 1 points at BLOBS[1] = 0xBB.
    assert_eq!(unsafe { *got }, 0xBB);
}

#[test]
fn get_outer_vlan_layer_null_when_idx_outer_zero() {
    // ground layer.cc:157-158: if (!p->vlan_idx_outer) return nullptr;
    let p = make_packet(3, 0, 0);
    assert!(p.get_outer_vlan_layer().is_none());
}

#[test]
fn get_outer_vlan_layer_returns_start_of_vindexed_layer() {
    // ground layer.cc:157-164.
    let mut p = make_packet(3, 0, 2);
    p.proto_bits |= snort3::framework::decode_data::PROTO_BIT__VLAN;

    let got = p.get_outer_vlan_layer().expect("outer vlan layer present");
    // The layer at index 2 points at BLOBS[2] = 0xCC.
    assert_eq!(unsafe { *got }, 0xCC);
}

#[test]
fn get_vlan_layer_null_layers_returns_none() {
    // Defensive: no layers populated -> None (ground would assert UB; Rust guards).
    let mut p = Packet::new(vec![], 1);
    p.proto_bits |= snort3::framework::decode_data::PROTO_BIT__VLAN;
    p.num_layers = 1;
    p.vlan_idx = 0;
    // layers stays null
    assert!(p.get_vlan_layer().is_none());
}

#[test]
fn vlan_vid_decodes_low_12_bits() {
    // Companion leg: the Rust Vlan::vid() face the ground VlanTagHdr->vid()
    // maps onto. 0x1FF | 0xF00 must decode to 0xFFF.
    let v = Vlan { priority: 0, drop_eligible: 0, vlan_id: 0xFFF, ether_type: 0 };
    assert_eq!(v.vid(), 0xFFF);
    let v2 = Vlan { priority: 0, drop_eligible: 0, vlan_id: 0x1FF, ether_type: 0 };
    assert_eq!(v2.vid(), 0x1FF);
}