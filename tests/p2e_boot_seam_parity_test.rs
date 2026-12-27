//! P2e boot-seam parity twin: the ported boot body
//! (`fp_create_fast_packet_detection`) is reachable from the config path
//! (no longer orphaned), and `FP_PRM_SEATS` is installed from whatever the
//! boot leaves (ground fp_create.cc:886-:893 prmIpRTNX/prmTcpRTNX + sopg).
//!
//! WHAT THIS PROVES (unit P2e, boot seam A, SCOPED FALLBACK):
//! (a) CONFIG-PATH REACHABILITY: the `SnortConfigWorld::fp_create` leg now
//!     carries `(sc, log)` (snort_configp.rs:918, call site :1538; ground
//!     snort_config.cc:366 `fpCreateFastPacketDetection(this)`), and the
//!     SpineWorld override drives the REAL ported boot body
//!     (`fp_create_fast_packet_detection`, fp_create.rs:4271) — the orphan is
//!     gone. Proven here by driving the same boot leg the override drives and
//!     observing it complete + populate the boot-table carrier.
//! (b) SEAT INSTALL: after boot, `fp_boot_prm_seats()` reads the boot-table
//!     carrier and `fp_install_prm_seats()` publishes it into `FP_PRM_SEATS`;
//!     `fp_prm_seats_present()` then reports the populated seats. On the
//!     non-zero-rule path with a compiled port-table carrier installed, the
//!     four prm maps + sopg are built (fp_create.rs:3214-:3217) and published.
//! (c) STEP 3 IS A WALL (documented, not asserted as firing): even with the
//!     seats installed, `de_detect` cannot proceed because
//!     (i) `de_inspect` constructs gates with `ip: &default_ip()`
//!     (detection_engine.rs:1310) and `IpApiLite::default()` has
//!     `iat == IAT_NONE` -> `get_src()`/`get_dst()` both `None` ->
//!     `fp_ip_api_valid` returns false (fp_detect.rs:717); and
//!     (ii) `install_compiled_port_tables` has ZERO production callers, so the
//!     prm maps are empty in production until a port-table-build unit lands.
//!     This twin pins the wall honestly rather than claiming the ladder fires.
//!
//! GROUND ANCHORS (read-only, cited):
//!   snort_config.cc:366        fpCreateFastPacketDetection(this)
//!   fp_create.cc:1556          fpCreateFastPacketDetection body
//!   fp_create.cc:886-:893      prmNewMap + fpCreateInitRuleMap (prm seats)
//!   fp_create.cc:1567-:1571    zero-rule sopg-only early return
//!   fp_create.cc:1590          fp_create_rule_maps call (gated on Some(pt))
//!   detection_engine.cc:607-:608  the ip_api_valid gate
#![allow(dead_code)]

use snort3::detection::fp_create::{
    fp_boot_prm_seats, fp_create_fast_packet_detection, install_compiled_port_tables,
    install_rule_count_seat, FpWorld,
};
use snort3::detection::fp_detect::{fp_install_prm_seats, fp_prm_seats_present};
use snort3::detection::parse_rule::RuleCoreState;
use snort3::log::messages::LogEngine;
use snort3::main::snort_configp::SnortConfig;

/// The boot body must be callable (the orphan is gone) and must complete on
/// the zero-rule path (rc 0, sopg-only early return; ground fp_create.cc:1567-:1571).
/// After the call, the boot-table carrier carries the sopg seat.
#[test]
fn p2e_a_config_path_boot_reaches_real_body() {
    let mut core = RuleCoreState::default();
    let mut log = LogEngine::default();
    let sc = SnortConfig::default();

    // The rule-count seat bridge (the spine override's first leg; ground
    // fp_create.cc:1567 get_rule_count).
    install_rule_count_seat(&core);

    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        let rc = fp_create_fast_packet_detection(&mut world, &sc);
        assert_eq!(rc, 0, "the boot body must complete (ground fp_create.cc:1570 return 0)");
    }

    // On the zero-rule path the boot leaves the sopg seat + null prm quad.
    let (ip, icmp, tcp, udp, sopg) = fp_boot_prm_seats();
    assert!(ip.is_none() && icmp.is_none() && tcp.is_none() && udp.is_none(),
        "the zero-rule path leaves the prm quad null (ground fp_create.cc:1567-:1571)");
    assert!(sopg.is_some(), "the zero-rule path builds the sopg-only seat (ground fp_create.cc:1569)");
}

/// STEP 2: installing the boot tables into FP_PRM_SEATS must publish them so
/// `fp_prm_seats_present()` reports the seats. This is the production install
/// the spine override performs (fp_detect.rs:2246 fp_install_prm_seats).
#[test]
fn p2e_b_seat_install_publishes_prm_seats() {
    let mut core = RuleCoreState::default();
    let mut log = LogEngine::default();
    let sc = SnortConfig::default();

    install_rule_count_seat(&core);
    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        let _rc = fp_create_fast_packet_detection(&mut world, &sc);
    }

    // Publish whatever boot left (the spine override's STEP 2 leg).
    let (ip, icmp, tcp, udp, sopg) = fp_boot_prm_seats();
    fp_install_prm_seats(ip, icmp, tcp, udp, sopg);

    let (p_ip, p_icmp, p_tcp, p_udp, p_sopg) = fp_prm_seats_present();
    // Zero-rule path: sopg present, prm quad null.
    assert!(p_sopg, "the sopg seat must be published into FP_PRM_SEATS");
    assert!(!p_ip && !p_icmp && !p_tcp && !p_udp,
        "the zero-rule path publishes a null prm quad");
}

/// The non-zero-rule path with a compiled port-table carrier installed builds
/// the four prm maps (fp_create.rs:3214-:3217) and publishes them. This is the
/// production shape the spine override drives once a port-table-build unit
/// installs the carrier; here we install a default carrier to prove the build
/// leg runs and the seats populate.
#[test]
fn p2e_c_nonzero_rule_path_builds_prm_maps() {
    let mut core = RuleCoreState::default();
    core.counts.rule_count = 1; // the non-zero-rule path (ground fp_create.cc:1567)
    let mut log = LogEngine::default();
    let sc = SnortConfig::default();

    install_rule_count_seat(&core);
    // Install a compiled port-table carrier so the boot's `if let Some(pt)`
    // legs (:4339/:4347) run fp_create_rule_maps (ground fp_create.cc:1590).
    install_compiled_port_tables(snort3::detection::fp_create::CompiledPortTables::default());

    {
        let mut world = FpWorld {
            core: &mut core,
            log: &mut log,
        };
        let _rc = fp_create_fast_packet_detection(&mut world, &sc);
    }

    let (ip, icmp, tcp, udp, sopg) = fp_boot_prm_seats();
    fp_install_prm_seats(ip, icmp, tcp, udp, sopg);

    let (p_ip, p_icmp, p_tcp, p_udp, p_sopg) = fp_prm_seats_present();
    assert!(p_ip && p_icmp && p_tcp && p_udp,
        "the non-zero-rule path with a carrier must build + publish the prm quad (fp_create.rs:3214-:3217)");
    assert!(p_sopg, "the sopg seat is published on the non-zero path too");
}

/// STEP 3 WALL (documented, not asserted as firing): the gate input
/// `IpApiLite::default()` yields all-None src/dst, so `fp_ip_api_valid`
/// (fp_detect.rs:717, `a.get_src().is_some() && a.get_dst().is_some()`)
/// returns false regardless of the seat state. This pins WHY the ladder stays
/// inert until a port-table-build + real-packet-IpApiLite unit lands.
#[test]
fn p2e_d_step3_wall_gate_input_is_all_none() {
    // The gate input de_inspect passes (detection_engine.rs:1310 default_ip()).
    let ip = snort3::detection::rtn_checks::IpApiLite::default();
    assert!(ip.get_src().is_none() && ip.get_dst().is_none(),
        "IpApiLite::default() has iat == IAT_NONE -> src/dst both None (rtn_checks.rs:60/:67)");
    // The fp_ip_api_valid predicate (fp_detect.rs:717) is `get_src().is_some()
    // && get_dst().is_some()`; with both None it is false (the fn is private,
    // so the twin pins its exact public-input predicate).
    let gate_would_pass = ip.get_src().is_some() && ip.get_dst().is_some();
    assert!(!gate_would_pass,
        "the ip_api_valid gate is closed on the default input (fp_detect.rs:717)");
}