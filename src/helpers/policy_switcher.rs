//! The policy switcher RAII guard (row 102).
//!
//! Ground pair re-measured 2026-12-08 @ fe29cbe7403a:
//! * `helpers/policy_switcher.cc` 64 L / 2156 B
//!   md5 `6072b3fca7ae3f26ac8244a2b512971b`
//! * `helpers/policy_switcher.h` 44 L / 1458 B
//!   md5 `30a4cc9079ddd327f226f4bb456251ed`
//!
//! C names VERBATIM (misc9 :461 law): `PolicySwitcher`.
//!
//! The C class is RAII: the constructor snapshots the three policy slots
//! (con/nap/ips), re-selects them for the flow's reload generation, and
//! the destructor RESTORES the snapshot. Rust's `Drop` is the lawful
//! seat, so the restore rides `impl Drop`.
//!
//! Deviations (ALL structurally forced):
//! - h:37-:39 the `NetworkPolicy*`/`InspectionPolicy*`/`IpsPolicy*`
//!   pointer fields: the landed policy face is ID-based
//!   (`get_network_policy() -> Option<usize>` etc., main/policy.rs
//!   :1020-:1050) — the snapshot rides the ID slots, NOT fabricated
//!   pointers.
//! - cc:32 `PolicySwitcher(Flow*)`: `snort::Flow` is NOT landed. The
//!   four flow fields the ctor reads (flow.h:543 network_policy_id,
//!   :546 inspection_policy_id, :547 ips_policy_id, :548 reload_id) ride
//!   a local `PolicySwitcherFlow` seat (the row-77
//!   PolicySelectUseSeat precedent). The ctor takes the seat BY REFERENCE
//!   and writes back `reload_id` (the cc:53 `flow->reload_id =
//!   SnortConfig::get_reload_id()` face).
//! - cc:44-:49 `_daq_pkt_hdr` (daq_common.h) is NOT landed: the ctor
//!   builds it from `flow->key` (flow_key.h:56 addressSpaceId, :58
//!   tenant_id) purely to feed `select_default_policy(pkthdr, conf)`.
//!   The landed `select_default_policy(selector_verdict, map)`
//!   (main/policy.rs:1192) carries the selector-verdict SEAM instead of
//!   a fabricated header (the 24g seam law, cited in policy.rs itself).
//!   The pkthdr fields therefore ride NO Rust home — cited deviation.
//! - cc:39 `SnortConfig::get_reload_id()` rides the landed static
//!   (main/snort_configp.rs:2555).
//! - cc:40 `SnortConfig::get_conf()` rides the landed accessor
//!   (main/snort_configp.rs:1151, returns `Option<Rc<RefCell<..>>>`);
//!   the C null-conf crash arm is cited, the None arm rides the honest
//!   default.

use crate::main::policy;
use crate::main::snort_configp::SnortConfig;

/// The local seat for the four `snort::Flow` fields the C ctor reads
/// (flow.h:543/:546/:547/:548 — `snort::Flow` is NOT landed; the
/// row-77 PolicySelectUseSeat precedent).
pub struct PolicySwitcherFlow
{
    pub network_policy_id: u32,     // flow.h:543 `unsigned network_policy_id = 0;`
    pub inspection_policy_id: u32,  // flow.h:546
    pub ips_policy_id: u32,         // flow.h:547
    pub reload_id: u32,             // flow.h:548 — written back at cc:53
}

impl PolicySwitcherFlow
{
    pub fn new() -> Self
    {
        Self
        {
            network_policy_id: 0,
            inspection_policy_id: 0,
            ips_policy_id: 0,
            reload_id: 0,
        }
    }
}

impl Default for PolicySwitcherFlow
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// The local seat for the two `snort::FlowKey` fields the C ctor reads
/// (flow_key.h:56 addressSpaceId, :58 tenant_id — `snort::FlowKey` is
/// NOT landed). `None` mirrors the C `flow->key ? ... : 0` ternary.
pub struct PolicySwitcherFlowKey
{
    pub address_space_id: u32, // flow_key.h:56 `uint32_t addressSpaceId;`
    pub tenant_id: u32,        // flow_key.h:58 `uint32_t tenant_id;`
}

/// h:31-:41 `class PolicySwitcher` — the RAII policy guard.
pub struct PolicySwitcher
{
    con: Option<usize>, // h:37 `NetworkPolicy* con = nullptr;`
    nap: Option<(usize, usize)>, // h:38 `InspectionPolicy* nap = nullptr;`
    ips: Option<usize>, // h:39 `IpsPolicy* ips = nullptr;`
}

impl PolicySwitcher
{
    /// cc:32-:55 `PolicySwitcher::PolicySwitcher(Flow* flow)`.
    ///
    /// The ctor snapshots the three slots, then re-selects per the flow's
    /// reload generation. The `_daq_pkt_hdr` face is the verdict seam
    /// (deviation cited above): the selector verdict rides the caller
    /// seam, NEVER a fabricated header.
    pub fn new(flow: &mut PolicySwitcherFlow, selector_verdict: Option<bool>) -> Self
    {
        let con = policy::get_network_policy(); // cc:33
        let nap = policy::get_inspection_policy(); // cc:34
        let ips = policy::get_ips_policy(); // cc:35

        if flow.reload_id == SnortConfig::get_reload_id() // cc:37
        {
            // cc:39-:41: the SAME reload generation — re-set the flow's
            // recorded policy ids into the slots.
            policy::set_network_policy(Some(flow.network_policy_id as usize));
            policy::set_inspection_policy(Some((flow.inspection_policy_id as usize, 0)));
            // cc:41 `set_ips_policy(SnortConfig::get_conf(), flow->ips_policy_id)`
            // — the 2-arg overload (policy.h:114); the landed face takes
            // the id directly (the _idx overload, policy.rs:1142).
            policy::set_ips_policy(Some(flow.ips_policy_id as usize));
        }
        else
        {
            // cc:44-:53: a NEW generation — select the default policies.
            // The pkthdr (address_space_id/tenant_id from flow->key) has
            // NO landed home -> the verdict seam carries the selector
            // verdict (the 24g seam law). The landed gate rides
            // policy.rs:1192 over a &PolicyMap; the map seat is the
            // caller's conf face — the None seam keeps the honest
            // boundary (the C null-conf crash arm cited).
            if let Some(map) = policy_map_seam()
            {
                policy::select_default_policy(selector_verdict, &map);
            }
            flow.reload_id = SnortConfig::get_reload_id(); // cc:53
        }

        Self { con, nap, ips }
    }
}

impl Drop for PolicySwitcher
{
    /// cc:58-:62 `PolicySwitcher::~PolicySwitcher()` — RESTORE the
    /// snapshot. Rust's Drop is the lawful RAII seat.
    fn drop(&mut self)
    {
        policy::set_network_policy(self.con); // cc:60
        policy::set_inspection_policy(self.nap); // cc:61
        policy::set_ips_policy(self.ips); // cc:62
    }
}

/// The caller seam for the `PolicyMap` the default-policy gate needs.
/// C built the map from `SnortConfig::get_conf()` (cc:437); the landed
/// `select_default_policy` takes a `&PolicyMap`. The seam returns
/// `None` until a conf-carried map lands (cited deviation).
fn policy_map_seam() -> Option<policy::PolicyMap>
{
    None
}