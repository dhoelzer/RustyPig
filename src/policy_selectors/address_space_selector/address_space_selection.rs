//! policy_selectors/address_space_selector/address_space_selection.cc (40 L)
//! and .h (40 L) @ fe29cbe7403a -- the address-space-selection evaluation seat.
//! Row 78 is the SECOND `policy_selectors/` row (row 77 opened the chapter).
//!
//! Ground pair (md5 re-measured 2026-12-08 @ fe29cbe):
//!
//! * `address_space_selection.cc` 40 L / 1415 B md5 `eae363f5b31b2e1d41f7997f4acaec85`
//! * `address_space_selection.h`  40 L / 1434 B md5 `2a0499a286d42e9f245a4b84211d5bff`
//!
//! C names VERBATIM (misc9 :461 law): `AddressSpaceSelection`, `clear`,
//! `addr_spaces`, `use`. The C struct (h:29-:37):
//!   struct AddressSpaceSelection {
//!       std::vector<uint32_t> addr_spaces;   // h:31
//!       snort::PolicySelectUse use;          // h:32
//!       AddressSpaceSelection();             // h:34 -> cc:28-:29 { clear(); }
//!       void clear();                        // h:36 -> cc:31-:39
//!   };
//!
//! ONE-HOME REUSE (the row-77 precedent): the `use` field (h:32) is
//! `snort::PolicySelectUse`, whose home (framework/policy_selector.h) NEVER
//! landed (the policy.rs:681 cited wall). Row 77 already landed the
//! replacement seat `PolicySelectUseSeat` in the `tenant_selector` home
//! (`src/policy_selectors/tenant_selector/tenant_selection.rs`). Per the
//! ONE-HOME law (cite-never-carry; NOTHING re-declares a landed face), row 78
//! IMPORTS that seat from its landed home instead of re-declaring a second
//! copy.
//!
//! The C ctor `AddressSpaceSelection() { clear(); }` (cc:28-:29) rides the
//! Rust `new()` face; the C `clear()` (cc:31-:39: `addr_spaces.clear();` then
//! the four `use.*` resets) rides `clear()`. The C `clear()` leaves the three
//! `unsigned` indices at 0 explicitly; the Rust face mirrors that with
//! explicit `= 0` resets (NOT a struct re-default) so the leg-for-leg
//! correspondence is exact.

use crate::policy_selectors::tenant_selector::tenant_selection::PolicySelectUseSeat;

/// address_space_selection.h:29-:37 `struct AddressSpaceSelection` — the
/// address-space-selection evaluation seat. `addr_spaces` (h:31) is the C
/// `std::vector<uint32_t>`; `use` (h:32) is the C `snort::PolicySelectUse`,
/// which rides the row-77 ONE-HOME `PolicySelectUseSeat` (imported from the
/// `tenant_selector` home, never re-declared).
#[derive(Clone, Debug, Default)]
pub struct AddressSpaceSelection
{
    /// `std::vector<uint32_t> addr_spaces;` (address_space_selection.h:31).
    pub addr_spaces: Vec<u32>,
    /// `snort::PolicySelectUse use;` (address_space_selection.h:32) — the
    /// row-77 ONE-HOME `PolicySelectUseSeat`.
    pub use_: PolicySelectUseSeat,
}

impl AddressSpaceSelection
{
    /// cc:28-:29 `AddressSpaceSelection::AddressSpaceSelection() { clear(); }`
    /// — the C ctor rides the Rust `new()` face and routes through `clear()`
    /// so the init leg is the same one the C runs.
    pub fn new() -> AddressSpaceSelection
    {
        let mut s = AddressSpaceSelection::default();
        s.clear();
        s
    }

    /// cc:31-:39 `void AddressSpaceSelection::clear()` — `addr_spaces.clear();`
    /// then the four `use.*` resets. The C sets the three `unsigned` indices
    /// to 0 explicitly; the Rust face mirrors that with explicit `= 0` resets.
    pub fn clear(&mut self)
    {
        self.addr_spaces.clear();
        self.use_.name.clear();
        self.use_.network_index = 0;
        self.use_.inspection_index = 0;
        self.use_.ips_index = 0;
    }
}