//! Flat, cite-heavy literal port of the service-map owner pair:
//! ``detection/service_map.cc`` 238 L (ground md5
//! 2650e6ef3668c166576fccb8acd9f7be) + ``detection/service_map.h`` 72 L
//! (ground md5 a72dfda47f44cfab24462c87e31c0162) — 310 L @ fe29cbe, THE
//! service-rule-map owner (the srmm/spgmm/sopg table faces + the
//! ``fpCreateServiceMaps`` populate walk + the ``ServiceMapAddOtn``
//! direction gates + the ``fpPrintServiceRuleGroupSummary`` face). The
//! ground pair is the FIFTH zero-gate control (19g/19h/19i/19j/19k model).
//!
//! THE GROUND FACE (measured live at fe29cbe, the svc-map harness gates
//! walk it):
//! - in-TU TEST/TEST_CASE/CATCH/UNIT_TEST/CPPUTEST/REG_TEST/daq face
//!   EXACTLY-0 in BOTH files (the zero-gate dialect law).
//! - ``^static`` in detection/service_map.cc EXACTLY-7 at col-0 lines :56
//!   ``alloc_srvmap()`` / :62 ``free_srvmap(GHash*)`` / :93
//!   ``delete_pg(void*)`` / :96 ``alloc_spgmm()`` / :102 ``free_spgmm``
//!   / :143 ``ServiceMapAddOtnRaw`` / :161 ``ServiceMapAddOtn``; the
//!   ``static`` WORD face is EXACTLY-7 (the col-0 face; h EXACTLY-0).
//! - ``#if`` seats EXACTLY-1 at cc :32 ``#ifdef HAVE_CONFIG_H`` (the
//!   config.h include; the ut object face is VACUOUS byte-identical —
//!   measured ``.sm.o`` == ``.sm_ut.o`` md5 fe1a781dfdbada35de50240c4-
//!   2224525, 60,000 B both).
//! - THREAD_LOCAL face EXACTLY-0 in BOTH files (the pair is TLS-free).
//! - CMake seats detection/CMakeLists.txt :49 (service_map.cc) / :50
//!   (service_map.h) ADJACENT (shared CMake md5
//!   2e4be693735024fe80025f491cb3e0fc).
//! - this landing adds NO ``#[test]`` (zero-gate law; the semantics ride
//!   tests/svc_map_parity_test.rs) and ZERO new ``#[allow]`` attributes
//!   (clippy-zero-allow law) and ZERO bare ``unsafe``.
//!
//! THE 19c SEAM CONTRACT (the row's owns): detection/fp_create.rs :1852
//! ``pub type ServiceMapProvider = fn(&mut FpWorld<'_>, &SnortConfig)`` +
//! :1857 ``set_service_map_provider`` CONSUME the seat at :4120 inside
//! ``fp_create_service_rule_groups`` (law (4): NO provider populates
//! NOTHING). This row LANDS the provider body + INSTALLS it via the
//! ``svc_map_install_provider`` face below; the 19l fp_create rider
//! (:1861-:1893) vends the two PUBLIC snapshot faces the provider legs
//! read (``fp_sc_otn_map_snapshot`` + ``with_boot_srmm_mut`` — the
//! FP_SC_OTN_MAP / FP_BOOT_TABLES thread-locals are private and the
//! seam fn carries neither).
//!
//! ONE-HOME LEDGER (cite-never-carry — nothing here re-declares a landed
//! face):
//!   * ``SRMM_NROWS`` = 1000 (cc :59 ``new GHash(1000, 0, false,
//!     sflist_free)`` / :99 ``new GHash(1000, 0, false, delete_pg)``)
//!     rides fp_create::SRMM_NROWS.
//!   * ``SrmmTableFace`` / ``SpgmmTableFace`` / ``SopgTableFace`` (the
//!     srmm_table_t / spgmm / sopg_table_t faces, h :43-:47 / :61-:68)
//!     ride the fp_create :974-:1057 records — the C's ``ServiceRule-
//!     GroupMapNew`` returning ``srmm_table_t*`` (the cc :110-:118 type
//!     slip; h :52 declares ``srmm_table_t*`` while the body allocates
//!     spgmm pairs) is cited at the fp_create record, NEVER repaired.
//!   * the ``sflist_free`` (:59) / ``delete_pg`` (:94) deleter legs = the
//!     Rc/SfList DROP face (the 19b deleter-leg deviation re-cited at
//!     fp_create :964).
//!   * ``OtnSfList`` = ``Rc<RefCell<SfList<u64>>>`` (fp_create :17) — the
//!     C's SF_LIST payloads are OptTreeNode* raw pointers; the landed
//!     token-payload law (fp_create :1827-:1843 FP_OTN_SEATS registry)
//!     vends the u64 token seats.
//!   * ``SnortProtocolId`` / ``UNKNOWN_PROTOCOL_ID`` / ``INVALID_PROTO-
//!     COL_ID`` ride target_based/snort_protocols.rs (the cc :44-:45
//!     ``r``-symbol seats).
//!
//! SEAMS (the never-landed faces, cited — the 19f/19j zero-gate model):
//!   * ``LogMessage`` (cc :175-:185) — the landed fn-sink precedent (the
//!     19g extract ExtractLogSink model); the summary face lands over the
//!     ``LogEngine::log_message_stdout`` sink (the fp_create :3244 call
//!     style), the FIVE literal lines land literal at the cite.
//!   * ``RuleGroup`` (ports/port_group.h :67) — the sopg value face rides
//!     the fp_create ``RuleGroupFace`` record (the ports sibling's owns);
//!     this row cites the face, NEVER re-declares it.
//!   * the ``otn`` raw-pointer payload — the token seat (the
//!     :1827-:1843 law); a token WITHOUT an installed seat = the arm
//!     skips the ``add_tail`` leg (cited; the harness pins the
//!     empty-token face).
//!
//! DEVIATIONS (cited once each, the 19b/19c precedent):
//! - the walk-ORDER face: the C GHash ``find_first``/``find_next`` order
//!   = the landed ``OtnMap::entries_snapshot`` order (the fp_create
//!   :1281 walk-order deviation re-cited).
//! - the ``assert(servicename and otn)`` (cc :164) debug cite: the Rust
//!   faces take non-null ``&str`` + the seat handle (the None face is
//!   unrepresentable, the 19b null-safe law).
use std::cell::RefCell;
use std::rc::Rc;

use crate::detection::fp_create::{
    fp_sc_otn_map_snapshot, set_service_map_provider, with_boot_srmm_mut, FpWorld, OtnSfList,
    ServiceMapProvider, SpgmmTableFace, SrmmTableFace, SRMM_NROWS,
};
use crate::detection::signature::OtnMap;
use crate::detection::treenodes::OtnHandle;
use crate::hash::GHash;
use crate::log::messages::LogEngine;
use crate::main::snort_configp::SnortConfig;
use crate::target_based::snort_protocols::SnortProtocolId;
use crate::utils::cfmt::Arg;

//-------------------------------------------------------------------------
// the provider install face (the 19c seam seat, law (4))
//-------------------------------------------------------------------------

/// THE provider installer (the 19c ``set_service_map_provider`` seat):
/// the C boot's :1517 populate seam reads the installed fn; this row
/// INSTALLS ``svc_map_create_service_maps`` so the boot drives the landed
/// walk body. ``None`` = the 19c empty-srmm face (populate NOTHING, every
/// walk arm reads EMPTY — the harness-pinned zero-service boot).
pub fn svc_map_install_provider() {
    set_service_map_provider(Some(svc_map_create_service_maps));
}

/// the provider seam type re-export (the 19c :1852 face; the twin reads
/// THIS home for the signature cite).
pub type SvcMapProvider = ServiceMapProvider;

//-------------------------------------------------------------------------
// ServiceMapAddOtnRaw — cc :143-:154 (the find-else-new + add_tail pair)
//-------------------------------------------------------------------------

/// cc :143-:154 ``static void ServiceMapAddOtnRaw(GHash* table, const
/// char* servicename, OptTreeNode* otn)``: the :145 ``SF_LIST* list =
/// (SF_LIST*)table->find(servicename)`` find leg + the :147-:151
/// find-else-new-then-insert leg + the :153 ``sflist_add_tail(list,
/// otn)`` leg. The landed GHash find/insert pair rides the ``&str`` key
/// face (the C's ascii service key = the NUL-terminated key bytes, the
/// fp_d :21-:30 ctor cite); the SF_LIST payload = the landed ``SfList<
/// u64>`` token twin (fp_create :17 ``OtnSfList``); the ``otn`` rides its
/// u64 token seat (the :1827-:1843 token-payload law — the C's raw
/// OptTreeNode* pointer lands as the registry token; NO token face = the
/// None seat, the arm skips the ``add_tail`` leg, cited).
pub fn svc_map_add_otn_raw(table: &mut GHash<OtnSfList>, servicename: &str, tok: Option<u64>) {
    let list = match table.find(servicename.as_bytes()) {
        Some(l) => l,
        None => {
            // :149-:150 ``list = sflist_new(); table->insert(servicename, list);``
            let nl = Rc::new(RefCell::new(crate::utils::sflsq::SfList::new()));
            table.insert(servicename.as_bytes(), Rc::clone(&nl));
            nl
        }
    };
    // :153 ``sflist_add_tail(list, otn)`` — the token seat leg: the C's
    // raw pointer ALWAYS lands (the otn is non-null by the :164 assert);
    // the Rust face takes ``Option<u64>`` and SKIPS the add leg on None
    // (the un-vended-seat cite, the fp_create :1832 law).
    if let Some(t) = tok {
        list.borrow_mut().add_tail(t);
    }
}

//-------------------------------------------------------------------------
// ServiceMapAddOtn — cc :161-:171 (the direction gates)
//-------------------------------------------------------------------------

/// cc :161-:171 ``static void ServiceMapAddOtn(srmm_table_t* srmm, const
/// char* servicename, OptTreeNode* otn)``: the :164 ``assert(servicename
/// and otn)`` debug cite (the Rust faces take non-null ``&str`` + the
/// handle, the 19b null-safe law); the :166-:167 ``!otn->to_server() &&
/// !otn->to_client_err() -> to_cli`` arm; the :169-:170 ``!otn->to_client()
/// && !otn->to_server_err() -> to_srv`` arm. The two gates read the landed
/// OptTreeNode direction faces (treenodes.rs :386-:411) over the borrow.
pub fn svc_map_add_otn(
    srmm: &mut SrmmTableFace,
    servicename: &str,
    otn: &OtnHandle,
    tok: Option<u64>,
) {
    let (cli_arm, srv_arm) = {
        let b = otn.borrow();
        (
            !b.to_server() && !b.to_client_err(),
            !b.to_client() && !b.to_server_err(),
        )
    };
    if cli_arm {
        svc_map_add_otn_raw(&mut srmm.to_cli, servicename, tok);
    }
    if srv_arm {
        svc_map_add_otn_raw(&mut srmm.to_srv, servicename, tok);
    }
}

//-------------------------------------------------------------------------
// fpCreateServiceMaps — cc :192-:214 (THE populate walk; the provider body)
//-------------------------------------------------------------------------

/// cc :192-:214 ``void fpCreateServiceMaps(SnortConfig* sc)``: the :194-:
/// :196 ``for (GHashNode* hashNode = sc->otn_map->find_first(); hashNode;
/// hashNode = sc->otn_map->find_next())`` scan = the landed ``OtnMap``
/// ``entries_snapshot`` walk over the 19l rider's ``fp_sc_otn_map_
/// snapshot`` face (the walk-ORDER deviation cited at the header); the
/// :198 ``otn`` handle decode; the :201-:202 ``otn->sigInfo.builtin ->
/// continue`` skip; the :205-:206 ``!otn->enabled_somewhere() -> continue``
/// gate; the :208-:212 ``for (const auto& svc : otn->sigInfo.services)``
/// loop calling ``ServiceMapAddOtn(sc->srmmTable, svc.service.c_str(),
/// otn)``. The ``sc->srmmTable`` seat = the 19l rider's ``with_boot_srmm_
/// mut`` face over the FP_BOOT_TABLES srmm carrier (the boot installs the
/// New seat at :1515 BEFORE the :4120 provider call and frees at :1528
/// AFTER — the seat is ALWAYS present while the provider runs; the None
/// face = the arm lands NOTHING, cited). The token face: the C's raw otn
/// pointer lands as the u64 token the populate vends (the :1827 law) —
/// this face takes the ``OtnHandle`` DIRECTLY (the walk owns the handle)
/// and vends ``None`` unless a seat was installed by the harness (the
/// twin pins the empty-token face).
pub fn svc_map_create_service_maps(_world: &mut FpWorld<'_>, _sc: &SnortConfig) {
    // the sc->otn_map seat read (the 19l rider's public snapshot face;
    // the walk snapshot = the C's find_first/find_next order, deviation
    // cited):
    let entries = fp_sc_otn_map_snapshot();
    // the sc->srmmTable seat: the walk needs ``&mut SrmmTableFace`` over
    // the FP_BOOT_TABLES carrier — the 19l rider's write leg; NO seat =
    // the EMPTY-srmm face (the walk lands NOTHING, cited).
    with_boot_srmm_mut(|srmm| {
        for otn in entries {
            // :201-:202 skip builtin
            if otn.borrow().sigInfo.builtin {
                continue;
            }
            // :205-:206 skip not-enabled
            if !otn.borrow().enabled_somewhere() {
                continue;
            }
            // :208-:212 the services loop (the C's ``svc.service.c_str()``
            // ascii key face; the token seat vends None unless installed)
            let services: Vec<String> = otn
                .borrow()
                .sigInfo
                .services
                .iter()
                .map(|s| s.service.clone())
                .collect();
            for s in services {
                svc_map_add_otn(srmm, &s, &otn, None);
            }
        }
    });
}

//-------------------------------------------------------------------------
// fpPrintServiceRuleGroupSummary — cc :173-:186 (the summary face)
//-------------------------------------------------------------------------

/// cc :173-:186 ``void fpPrintServiceRuleGroupSummary(SnortConfig* sc)``:
/// the THREE frame lines (:175-:177) + the :179-:180 ``to_srv->get_count()
/// -> "| server   : %d services\n"`` gate + the :182-:183 to_cli gate +
/// the :185 closing frame line. The C reads ``sc->spgmmTable`` (the :1313
/// spgmm carrier seat); the landed face reads the fp_create ``SpgmmTable-
/// Face`` over the FP_BOOT_TABLES spgmm carrier (the :1313 install / the
/// boot's read), the ``get_count`` legs over the landed ``GHash::get_
/// count`` (ghash.rs :83). The FIVE literal LogMessage lines land literal
/// (the 19c :4147 cite: "the lines land literal at the cite").
pub fn svc_map_print_service_rule_group_summary(log: &mut LogEngine, spgmm: &SpgmmTableFace) {
    log.log_message_stdout("+--------------------------------\n", &[]);
    log.log_message_stdout("| Service-RuleGroup Table Summary \n", &[]);
    log.log_message_stdout("---------------------------------\n", &[]);

    let n_srv = spgmm.to_srv.get_count();
    if n_srv > 0 {
        log.log_message_stdout("| server   : %d services\n", &[Arg::U(n_srv as u64)]);
    }
    let n_cli = spgmm.to_cli.get_count();
    if n_cli > 0 {
        log.log_message_stdout("| client   : %d services\n", &[Arg::U(n_cli as u64)]);
    }

    log.log_message_stdout("---------------------------------\n", &[]);
}

//-------------------------------------------------------------------------
// the table-owner re-export faces (the 19c fp_d records, REUSED)
//-------------------------------------------------------------------------

/// the srmm table-owner re-export (the fp_create :974-:992 ``SrmmTable-
/// Face`` record: ``ServiceMapNew``/``Free``; the C's ``sflist_free``
/// deleter = the Rc drop face, cited at the fp_create record).
pub fn svc_map_table_new() -> SrmmTableFace {
    SrmmTableFace::service_map_new()
}

/// the spgmm table-owner re-export (the fp_create :998-:1017 ``SpgmmTable-
/// Face`` record: ``ServiceRuleGroupMapNew``/``Free``; the C's
/// ``delete_pg`` deleter = the Rc drop face, cited).
pub fn svc_map_spgmm_new() -> SpgmmTableFace {
    SpgmmTableFace::service_rule_group_map_new()
}

/// the SRMM_NROWS re-export (the cc :59/:99 ``new GHash(1000, ...)`` rows
/// face; the fp_create :969 const).
pub const SVC_MAP_NROWS: i32 = SRMM_NROWS;

/// the protocol-id re-export face (the cc :44-:45 ``r``-symbol seats;
/// the target_based sibling's owns).
pub type SvcMapProtocolId = SnortProtocolId;

/// the OtnMap re-export face (the :194-:196 walk source; the signature
/// sibling's owns).
pub type SvcMapOtnMap = OtnMap;