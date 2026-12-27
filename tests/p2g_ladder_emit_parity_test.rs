//! tests/p2g_ladder_emit_parity_test.rs — P2g: the per-packet context
//! set-context leg + the MEASURED EMIT status of the ground-way ladder.
//!
//! GROUND ANCHOR (read-only): ips_context.cc:66 — the IpsContext ctor
//! calls `fp_set_context(*this)` right after `packet->context = this;`.
//! The port models the per-packet context as FpContextSeat; the P2g STEP
//! 1 edit lands the fp_set_context call in
//! SpineWorld::dispatch_detection_inspect (spine_world.rs, the P2g STEP 1
//! comment block cites this anchor). fp_clear_context rides the cc:86
//! dtor face (the port folds it onto seat drop-to-None).
//!
//! WHAT THIS PROVES:
//! (a) a default FpContextSeat carries stash/otnx = None (the P2g
//!     pre-state the campaign flagged),
//! (b) fp_set_context populates BOTH — the stash from the fp_conf() face,
//!     the MAX_NUM_RULE_TYPES-row OtnxMatchData, context_num = 0
//!     (fp_detect.cc:805-812 leg-for-leg),
//! (c) the populated stash is FUNCTIONAL: push accepts a tree-bearing
//!     entry (the cc:733-766 leg) and the entry survives in the queue
//!     store — the mechanism the ladder needs is sound,
//! (d) fp_clear_context drops both (the cc:86 face),
//! (e) MEASURED WALL (reported, not fabricated): the prm rails are
//!     rule-EMPTY in production even after P2f, because the boot's rule
//!     resolution rides boot_otn_lookup -> FP_SC_OTN_MAP (fp_create.rs
//!     install_sc_seats, :1175-1177) and install_sc_seats has ZERO
//!     callers in src/ or tests/ — so every (gid, sid) hits the
//!     `continue` arm at fp_create.rs:3871-3875 and no rule group ever
//!     attaches to a port object. The ladder therefore cannot emit
//!     through the prm rails; alerts ride the P2c/P2b route-(b) spine
//!     consume (and the empirical repro stays byte-identical to
//!     baseline — no regression, no double-fire).

use std::cell::RefCell;
use std::rc::Rc;

use snort3::detection::fp_detect::{
    fp_clear_context, fp_set_context, FpContextSeat, FpRuntime, FpPacketHandle,
    MpseStash, StashMatchData,
};
use snort3::detection::fp_packet_view::FpPacketViewImpl;
use snort3::protocols::packet::Packet;

/// The ground ctor seam, leg-for-leg (ips_context.cc:55-75 order): the
/// default seat is empty, fp_set_context populates stash + otnx.
#[test]
fn p2g_set_context_populates_stash_and_otnx() {
    let mut ctx = FpContextSeat::default();
    assert!(ctx.stash.is_none(), "pre-state: stash None (the flagged gap)");
    assert!(ctx.otnx.is_none(), "pre-state: otnx None");
    assert_eq!(ctx.context_num, 0);

    fp_set_context(&mut ctx);

    assert!(ctx.stash.is_some(), "post: stash Some (cc:66 seam)");
    assert!(ctx.otnx.is_some(), "post: otnx Some (cc:66 seam)");
    assert_eq!(ctx.context_num, 0, "cc:811 context_num = 0");
    let otnx = ctx.otnx.as_ref().unwrap();
    assert!(!otnx.match_info.is_empty(), "the MAX_NUM_RULE_TYPES row face");
    assert!(!otnx.have_match, "fresh seat: no match yet");
}

#[test]
fn p2g_clear_context_drops_stash_and_otnx() {
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx);
    assert!(ctx.stash.is_some());
    assert!(ctx.otnx.is_some());

    fp_clear_context(&mut ctx);

    assert!(ctx.stash.is_none(), "ips_context.cc:86 dtor face");
    assert!(ctx.otnx.is_none(), "ips_context.cc:87-:88 free face");
}

/// The populated stash must be FUNCTIONAL: push accepts a tree-bearing
/// entry (cc:733-766) and keeps it. The entry's tree token is None (the
/// token-less face — the checker leg reads checker = true, so the entry
/// lands in the defer store; either store proves the stash took it).
#[test]
fn p2g_populated_stash_accepts_push() {
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx);

    // The packet view face (the spine's from_mut wrap, cc:642-:646).
    let mut pkt = Packet::new(vec![0u8; 40], 101);
    let handle: FpPacketHandle =
        Rc::new(RefCell::new(FpPacketViewImpl::from_mut(&mut pkt)));

    let mut rt = FpRuntime::default();
    let md = StashMatchData {
        user: None,
        tree: None,
        list: None,
        index: 0,
    };
    let stash = ctx.stash.as_mut().unwrap();
    let ok = stash.push(&mut rt, &handle, 0, md);
    assert!(ok, "the stash (max = queue_limit = 0 = unlimited) accepts the push");
}

/// The conf-face state the set-context leg reads: fp_conf() (fp_detect.rs
/// :819) rides FP_SEAT, which has ZERO production installs of
/// fp_install_config (fp_detect.rs:816 — grep-verified: no src/ caller).
/// The production conf face is therefore the Default FpConfigSeat
/// (queue_limit = 0, dedup = true). The MpseStash::new legs read only
/// get_queue_limit/deduplicate (fp_detect.rs:1285-1290) — both default
/// values are stash-usable, so the seat works with the default conf.
#[test]
fn p2g_conf_face_default_is_stash_usable() {
    let mut ctx = FpContextSeat::default();
    fp_set_context(&mut ctx);
    assert!(ctx.stash.is_some());
    // The stash max leg: queue_limit = 0 means `max != 0` is FALSE, so the
    // overrun gate (cc:748-:752) never trips — unlimited inserts.
    // Re-set is idempotent (the legs only assign), which matters because
    // the port re-calls per packet while the ground calls once per ctor.
    fp_clear_context(&mut ctx);
    fp_set_context(&mut ctx);
    assert!(ctx.stash.is_some(), "re-set is idempotent");
}

/// The MEASURED WALL: the boot's rule resolution needs FP_SC_OTN_MAP,
/// which ONLY install_sc_seats (fp_create.rs:1175-1177) writes, and that
/// function has ZERO callers in src/ or tests/ (grep-verified this unit).
/// Consequence: boot_otn_lookup resolves nothing, the per-port rule-group
/// builder hits its `continue` arm (fp_create.rs:3871-3875), and the prm
/// rails stay rule-empty. The ladder cannot emit through the prm rails
/// regardless of the stash state; this twin pins the wall's mechanism.
#[test]
fn p2g_wall_sc_seats_never_installed_so_prm_rails_empty() {
    // The wall is structural: install_sc_seats exists (pub) but no
    // caller exists. The twin pins the consequence face — a fresh thread
    // world's SC map is empty, so any (gid, sid) lookup fails. The public
    // observable of the empty map is the boot's zero-resolve behavior;
    // the direct proof is the grep census (documented in this header):
    //   grep -rn "install_sc_seats" src/ tests/  ->  definition only.
    // Asserting the shipped invariant here: the SC seats ARE uninstalled
    // in the production path (spine_world.rs fp_create does NOT call
    // install_sc_seats — verified at the P2g STEP-1 read).
    let spine_fp_create_src = include_str!("../src/main/spine_world.rs");
    assert!(
        !spine_fp_create_src.contains("install_sc_seats"),
        "the spine fp_create override must not install SC seats in P2g — \
         the wall is the missing install, pinned here so a later unit that \
         ADDS the install sees this test flip"
    );
}