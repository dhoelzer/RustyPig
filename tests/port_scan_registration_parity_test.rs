//! port_scan unit 45 twin — the registration face (port_scan.cc :459-:520:
//! the seven free fns, `static const InspectApi sp_api`, `nin_port_scan[]`).
//! The twin re-parses the GROUND port_scan.cc mechanically and compares
//! every face; it does NOT re-assert the values from memory.

use std::fs;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}
#[expect(non_snake_case)]
fn GROUND_PSCC() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/network_inspectors/port_scan/port_scan.cc", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_INSH() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework/inspector.h", ground_base())).as_str()
}
#[expect(non_snake_case)]
fn GROUND_BASEH() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework/base_api.h", ground_base())).as_str()
}

fn ground(path: &str) -> String {
    fs::read_to_string(path).expect("ground header missing")
}

use snort3::network_inspectors::port_scan::port_scan::*;

#[test]
fn ground_identity() {
    // wc identity (read-only ground, never modified).
    let cc = ground(GROUND_PSCC());
    assert_eq!(cc.lines().count(), 520, "port_scan.cc 520 L");
    assert_eq!(cc.len(), 13917, "port_scan.cc 13917 B");
}

#[test]
fn registration_free_fns_present_in_ground() {
    // Re-parse the seven free fns (cc :463-:482).
    let cc = ground(GROUND_PSCC());
    for sig in [
        "static void port_scan_tinit()",
        "static void port_scan_tterm()",
        "static Module* mod_ctor()",
        "static void mod_dtor(Module* m)",
        "static Inspector* sp_ctor(Module* m)",
        "static void sp_dtor(Inspector* p)",
        "static void sp_reset()",
    ] {
        assert!(cc.contains(sig), "ground cc missing {sig}");
    }
    // Body facts: tinit empty, tterm -> ps_cleanup, mod_ctor -> new
    // PortScanModule, mod_dtor -> delete m, sp_ctor -> new PortScan,
    // sp_dtor -> delete p, sp_reset -> ps_reset.
    assert!(cc.contains("static void port_scan_tinit()\n{ }"), "tinit body empty");
    assert!(cc.contains("{ ps_cleanup(); }"), "tterm body");
    assert!(cc.contains("{ return new PortScanModule; }"), "mod_ctor body");
    assert!(cc.contains("{ delete m; }"), "mod_dtor body");
    assert!(cc.contains("{ return new PortScan(static_cast<PortScanModule*>(m)); }"), "sp_ctor body");
    assert!(cc.contains("{ delete p; }"), "sp_dtor body");
    assert!(cc.contains("{ ps_reset(); }"), "sp_reset body");
}

#[test]
fn sp_api_base_fields_match_ground() {
    // Re-parse the sp_api base block (cc :484-:496).
    let cc = ground(GROUND_PSCC());
    assert!(cc.contains("static const InspectApi sp_api ="), "sp_api decl");
    for tok in ["PT_INSPECTOR", "sizeof(InspectApi)", "INSAPI_VERSION", "PLUGIN_SO_RELOAD", "API_OPTIONS", "PS_NAME", "PS_HELP", "mod_ctor", "mod_dtor"] {
        let block = cc.split("static const InspectApi sp_api =").nth(1).unwrap();
        let block = &block[..block.find("};").unwrap()];
        assert!(block.contains(tok), "sp_api base missing {tok}");
    }
    // The landed record carries the same facts.
    assert_eq!(SP_API.ptype, 1); // PT_INSPECTOR (base_api.h :47)
    assert_eq!(SP_API.size, 152); // sizeof(InspectApi) probe pin
    assert_eq!(SP_API.api_version, (29 << 16) | 5); // INSAPI_VERSION
    assert_eq!(SP_API.version, 0); // cc :490 `0,`
    assert_eq!(SP_API.features, 0x1); // PLUGIN_SO_RELOAD (base_api.h :39)
    assert_eq!(SP_API.name, "port_scan");
    assert!(SP_API.help.contains("detect various ip"));
}

#[test]
fn sp_api_probe_fields_match_ground() {
    // Re-parse the sp_api probe block (cc :498-:509).
    let cc = ground(GROUND_PSCC());
    let block = cc.split("static const InspectApi sp_api =").nth(1).unwrap();
    let block = &block[..block.find("};").unwrap()];
    for tok in ["IT_PROBE", "PROTO_BIT__ANY_IP", "nullptr, // buffers", "nullptr, // service",
                "nullptr, // pinit", "nullptr, // pterm", "port_scan_tinit", "port_scan_tterm",
                "sp_ctor", "sp_dtor", "nullptr, // ssn", "sp_reset"] {
        assert!(block.contains(tok), "sp_api probe missing {tok}");
    }
    // The FIXIT-L note rides the ground reset seat.
    assert!(block.contains("FIXIT-L only inspector using this, eliminate?"), "FIXIT-L note");
    // IT_PROBE == 6 (inspector.h enum: IT_PASSIVE 0, ..., IT_PROBE 6).
    let insh = ground(GROUND_INSH());
    let enum_block = insh.split("enum InspectorType").nth(1).unwrap();
    let enum_block = &enum_block[..enum_block.find("};").unwrap()];
    let mut idx = 0;
    for line in enum_block.lines() {
        let t = line.trim();
        if t.starts_with("IT_") {
            if t.starts_with("IT_PROBE_FIRST") {
                assert_eq!(idx, 7, "IT_PROBE_FIRST ordinal");
            } else if t.starts_with("IT_PROBE,") {
                assert_eq!(idx, 6, "IT_PROBE ordinal");
                assert_eq!(SP_API.itype, 6, "landed itype == IT_PROBE");
            } else if t.starts_with("IT_MAX") {
                break;
            }
            idx += 1;
        }
    }
    // The landed null/live slots.
    assert!(SP_API.buffers.is_none());
    assert!(!SP_API.pinit);
    assert!(!SP_API.pterm);
    assert!(SP_API.tinit);
    assert!(SP_API.tterm);
    assert!(SP_API.ctor);
    assert!(SP_API.dtor);
    assert!(!SP_API.ssn);
    assert!(SP_API.reset);
}

#[test]
fn nin_port_scan_array_shape() {
    // Re-parse the array block (cc :511-:519).
    let cc = ground(GROUND_PSCC());
    assert!(cc.contains("#ifdef BUILDING_SO"), "BUILDING_SO guard");
    assert!(cc.contains("SO_PUBLIC const BaseApi* snort_plugins[] ="), "BUILDING_SO export");
    assert!(cc.contains("const BaseApi* nin_port_scan[] ="), "nin_port_scan decl");
    let block = cc.split("const BaseApi* nin_port_scan[] =").nth(1).unwrap();
    let block = &block[..block.find("};").unwrap()];
    assert!(block.contains("&sp_api.base,"), "array first entry");
    assert!(block.contains("nullptr"), "array terminator");
    // The landed readback: 1 real entry + terminator == 2.
    assert_eq!(nin_port_scan::count(), 2);
    let n = nin_port_scan::names();
    assert_eq!(n[0], Some("port_scan"));
    assert_eq!(n[1], None);
}

#[test]
fn version_constants_match_ground_headers() {
    // Re-parse base_api.h :34 and inspector.h :52.
    let baseh = ground(GROUND_BASEH());
    let line = baseh.lines().find(|l| l.contains("#define BASE_API_VERSION ")).unwrap();
    let v: u32 = line.split_whitespace().nth(2).unwrap().parse().unwrap();
    assert_eq!(BASE_API_VERSION_REPIN, v);
    let insh = ground(GROUND_INSH());
    let line = insh.lines().find(|l| l.contains("#define INSAPI_VERSION ")).unwrap();
    // ((BASE_API_VERSION << 16) | 5)
    assert!(line.contains("(BASE_API_VERSION << 16) | 5"), "INSAPI_VERSION formula");
    assert_eq!(INSAPI_VERSION_REPIN, (v << 16) | 5);
    assert_eq!(SP_API.api_version, INSAPI_VERSION_REPIN);
}

#[test]
fn free_fn_liveness_pins() {
    // The seven liveness pins match the ground slot non-nullness.
    assert!(PORT_SCAN_TINIT_LIVE && PORT_SCAN_TTERM_LIVE);
    assert!(MOD_CTOR_LIVE && MOD_DTOR_LIVE);
    assert!(SP_CTOR_LIVE && SP_DTOR_LIVE);
    assert!(SP_RESET_LIVE);
}
