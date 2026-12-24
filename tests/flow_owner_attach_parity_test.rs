//! flow-owner-attach twin — the Flow::new() dangling-owner fix
//! (body unit 9: memory-accounting defect).
//!
//! Ground (READ-ONLY): flow/flow.h:496-497 builds the store seats via C++
//! member-init `FlowStash stash{this}; FlowDataStore flow_data{this};` — the
//! owner seat IS the Flow's own address, so it is always correct and the
//! ground has no such bug.
//!
//! The port defect: Flow::new() (src/flow/flow.rs) captures
//! `let me = &mut flow as *mut Flow;` on its LOCAL and returns the Flow BY
//! VALUE, so `stash.owner_flow` / `flow_data.owner_flow` dangle after the
//! move and FlowDataStore::set()'s `owner_flow->add_mem(fd->size_of())`
//! leg never reaches the live Flow — mem_bytes stays flat (probe:
//! base_mem=584 after_add_mem=584 on BOTH the by-value and boxed paths).
//!
//! The fix (two parts):
//!   A) Flow::attach_owner(&mut self) (src/flow/flow.rs, right after
//!      new()) re-captures the self-pointer at the settled address and
//!      re-seats both stores.
//!   B) FlowCache::allocate (src/flow/flow_cache.rs) calls
//!      `unsafe { (*flow_ptr).attach_owner(); }` right after
//!      `Box::into_raw(flow)` — the only production Flow-boxing site.
//!
//! No landing identity pin on src/flow/flow.rs (none exists; see the
//! unit-9 brief §0), so this twin is BEHAVIOR-ONLY: it locks the expected
//! memory-accounting behavior so a future regression (owner null/dangling
//! again) is caught.
//!
//! Leak posture: matches flow_cache — the boxed Flow is intentionally NOT
//! dropped (ground `new Flow` is never deleted in this path; brief §6).

use snort3::flow::flow::Flow;
use snort3::flow::flow_data::FlowData;

// ---------------------------------------------------------------------
// Test 1 — by-value Flow + the house set_owner workaround (the pattern
// the unit-8 twin uses, tests/extractor_rate_filter_parity_test.rs):
// after a LIVE owner seat, FlowDataStore::set()'s add_mem leg reaches
// the live Flow and mem_bytes GROWS. (This passes even without the
// production fix because it attaches the owner itself; its job is to
// lock the EXPECTED behavior so a regression is caught.)
// ---------------------------------------------------------------------

#[test]
fn flow_data_accounting_grows_after_attach() {
    let mut flow = Flow::new();
    // PRE-EXISTING flow.rs MOVE INVALIDATION: Flow::new() captures the
    // owner on its LOCAL and returns by value, so re-attach the live
    // self-pointer here (house remedy: FlowDataStore::set_owner,
    // flow_data.rs:141 "Post-construction owner attach").
    let me: *mut Flow = &mut flow;
    flow.flow_data.set_owner(me);

    let baseline = flow.get_mem_usage();
    let fd = Box::into_raw(Box::new(FlowData::new(999)));
    flow.set_flow_data(fd);

    assert!(
        flow.get_mem_usage() > baseline,
        "mem_bytes must grow after FlowDataStore::set() with a LIVE owner \
         (baseline={baseline}, now={})",
        flow.get_mem_usage()
    );
    // The ground cc:63-64 legs: fd->set_flow(owner_flow) + add_mem(fd->size_of()).
    let grew = flow.get_mem_usage() - baseline;
    assert_eq!(
        grew,
        std::mem::size_of::<FlowData>(),
        "growth must be exactly the FlowData size (add_mem(fd->size_of()))"
    );
    // flow_cache deliberately leaks the FlowData entry (the store holds a
    // raw pointer and never deletes); match that posture — no drop here.
}

// ---------------------------------------------------------------------
// Test 2 — BOXED Flow settled at its final address via the production
// remedy: Box::into_raw then Flow::attach_owner(). THE FIX'S core proof:
// the owner is re-attached AT THE FINAL ADDRESS, so the add_mem leg
// reaches the live Flow. Before the fix this path was 584-flat.
// ---------------------------------------------------------------------

#[test]
fn boxed_flow_accounting_grows_via_attach_owner() {
    let boxed = Box::new(Flow::new());
    let ptr = Box::into_raw(boxed);
    // SAFETY: ptr was just returned by Box::into_raw and points to the
    // live, initialized Flow at its final address; nothing aliases it.
    // attach_owner re-seats both store owner pointers through it.
    unsafe { (*ptr).attach_owner(); }
    // SAFETY: ptr dereference of the live Flow just re-attached above;
    // no outstanding alias for the duration of the call.
    let base = unsafe { (*ptr).get_mem_usage() };
    let fd = Box::into_raw(Box::new(FlowData::new(999)));
    // SAFETY: same live Flow as above; set_flow_data mutates the Flow's
    // flow_data store, whose owner now points back at this very Flow.
    unsafe { (*ptr).set_flow_data(fd); }
    // SAFETY: same live Flow as above; plain mem_bytes read, no aliasing.
    let now = unsafe { (*ptr).get_mem_usage() };
    assert!(
        now > base,
        "boxed Flow mem_bytes must grow via attach_owner (base={base}, now={now})"
    );
    assert_eq!(
        now - base,
        std::mem::size_of::<FlowData>(),
        "growth must be exactly the FlowData size (add_mem(fd->size_of()))"
    );
    // Leak posture per brief §6: flow_cache deliberately leaks the boxed
    // Flow (ground `new Flow` is never deleted in this path) — match it,
    // do NOT drop. std::mem::forget leaks the Flow; the FlowData entry
    // is leaked by the store's raw-pointer seat either way.
    // SAFETY: ptr is the live Flow this test boxed and last touched above;
    // reconstructing the Box then forgetting it leaks the allocation
    // exactly like flow_cache's production path (no double free).
    std::mem::forget(unsafe { Box::from_raw(ptr) });
}

// ---------------------------------------------------------------------
// Test 3 — attach_owner is idempotent (calling it twice must not panic
// or corrupt the seats) and the owner seats are NON-NULL: proven by a
// subsequent set_flow_data growing mem (owner_flow itself is private on
// the store, so growth is the observable proof).
// ---------------------------------------------------------------------

#[test]
fn attach_owner_is_idempotent_and_non_null() {
    let mut flow = Flow::new();
    // Idempotency: re-attach twice; the second call re-seats the same
    // self-pointer — no panic, no corruption.
    flow.attach_owner();
    flow.attach_owner();

    let base = flow.get_mem_usage();
    let fd = Box::into_raw(Box::new(FlowData::new(998)));
    flow.set_flow_data(fd);
    let now = flow.get_mem_usage();
    assert!(
        now > base,
        "owner seats must be non-null after attach_owner (mem grew from a \
         LIVE owner; base={base}, now={now})"
    );
    assert_eq!(
        now - base,
        std::mem::size_of::<FlowData>(),
        "growth must be exactly the FlowData size (add_mem(fd->size_of()))"
    );
    // Same leak posture as flow_cache (brief §6) — no drop.
}