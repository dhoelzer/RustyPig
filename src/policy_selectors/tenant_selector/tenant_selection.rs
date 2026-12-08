//! policy_selectors/tenant_selector/tenant_selection.cc (40 L) + .h (40 L)
//! @ fe29cbe7403a — the tenant-selection evaluation seat. Row 77 OPENS the
//! `policy_selectors/` chapter (the 23rd).
//!
//! Ground pair (md5 re-measured 2026-12-08 @ fe29cbe):
//!   `tenant_selection.cc` 40 L / 1379 B md5 `5c98acdfb85a1deeabdf686103336fbd`
//!   `tenant_selection.h`  40 L / 1390 B md5 `5b9fcaab764fcc7b9505ba064e06dc38`
//!
//! C names VERBATIM (misc9 :461 law): `TenantSelection`, `clear`, `tenants`,
//! `use`. The C struct (h:29-:37):
//!   struct TenantSelection {
//!       std::vector<uint32_t> tenants;   // h:31
//!       snort::PolicySelectUse use;      // h:32
//!       TenantSelection();               // h:34 -> cc:28-:29 { clear(); }
//!       void clear();                    // h:36 -> cc:31-:39
//!   };
//!
//! STRUCTURALLY FORCED seat: `snort::PolicySelectUse` (framework/
//! policy_selector.h:53-:62: `std::string name; unsigned network_index;
//! unsigned inspection_index; unsigned ips_index;`) lives in the
//! framework/policy_selector home that NEVER landed (the policy.rs:681 "the
//! framework/policy_selector home NEVER landed ... cited Option<()> seam"
//! precedent). The four fields ride a local `PolicySelectUseSeat` here —
//! `name` collapses to the house owned `String` (the payload-string posture)
//! and the three `unsigned` indices ride `u32`. The C `stringify()` method
//! (h:55-:56) is a pure display leg with NO Rust caller, so it stays
//! LEFT-OPEN (the honest not-invent face).
//!
//! The C ctor `TenantSelection() { clear(); }` (cc:28-:29) rides the Rust
//! `new()` face; the C `clear()` (cc:31-:39: `tenants.clear();` then the
//! four `use.*` resets) rides `clear()`. The C `clear()` leaves the three
//! `unsigned` indices at 0 explicitly; the Rust face mirrors that with
//! explicit `= 0` resets (NOT a struct re-default) so the leg-for-leg
//! correspondence is exact.

/// framework/policy_selector.h:53-:62 `snort::PolicySelectUse` — the four
/// fields ride a local seat (the policy_selector home NEVER landed, the
/// policy.rs:681 precedent). `name` is the C `std::string` (h:58); the three
/// `unsigned` indices (h:59-:61) ride `u32`.
#[derive(Clone, Debug, Default)]
pub struct PolicySelectUseSeat
{
    /// `std::string name;` (policy_selector.h:58).
    pub name: String,
    /// `unsigned network_index;` (policy_selector.h:59).
    pub network_index: u32,
    /// `unsigned inspection_index;` (policy_selector.h:60).
    pub inspection_index: u32,
    /// `unsigned ips_index;` (policy_selector.h:61).
    pub ips_index: u32,
}

/// tenant_selection.h:29-:37 `struct TenantSelection` — the tenant-selection
/// evaluation seat. `tenants` (h:31) is the C `std::vector<uint32_t>`;
/// `use` (h:32) is the C `snort::PolicySelectUse`.
#[derive(Clone, Debug, Default)]
pub struct TenantSelection
{
    /// `std::vector<uint32_t> tenants;` (tenant_selection.h:31).
    pub tenants: Vec<u32>,
    /// `snort::PolicySelectUse use;` (tenant_selection.h:32).
    pub use_: PolicySelectUseSeat,
}

impl TenantSelection
{
    /// cc:28-:29 `TenantSelection::TenantSelection() { clear(); }` — the C
    /// ctor rides the Rust `new()` face and routes through `clear()` so the
    /// init leg is the same one the C runs.
    pub fn new() -> TenantSelection
    {
        let mut s = TenantSelection::default();
        s.clear();
        s
    }

    /// cc:31-:39 `void TenantSelection::clear()` — `tenants.clear();` then
    /// the four `use.*` resets. The C sets the three `unsigned` indices to 0
    /// explicitly; the Rust face mirrors that with explicit `= 0` resets.
    pub fn clear(&mut self)
    {
        self.tenants.clear();
        self.use_.name.clear();
        self.use_.network_index = 0;
        self.use_.inspection_index = 0;
        self.use_.ips_index = 0;
    }
}