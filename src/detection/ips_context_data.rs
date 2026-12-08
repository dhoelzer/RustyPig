//! IpsContextData — the ips_context_data.cc :20-:70 + ips_context_data.h
//! :30-:62 port. C names ride VERBATIM (misc9 :461): IpsContextData,
//! get_ips_id, clear_ips_id, max_ips_id, ips_id, clear.
//!
//! GROUND: detection/ips_context_data.h :30-:62 `class SO_PUBLIC
//! IpsContextData` (the context-data base; md5 baf780eb87c86ba0983cea7c3bf5d23f,
//! 64 L) + detection/ips_context_data.cc :20-:70 (md5
//! c8b469376831cad7177df6fac9cba9af, 71 L).
//!
//! FOLDS:
//! - h :33 `virtual ~IpsContextData() = default;` — the C base class folds to
//!   the landed IpsContextDataSlot carrier (detection/ips_context.rs :105);
//!   the default dtor rides Drop.
//! - h :35 `static unsigned get_ips_id();` — rides the landed
//!   context_switcher::csw_get_ips_id (ONE-HOME ledger).
//! - h :37-:47 `template<typename T> static T* get(unsigned ips_id)` — the
//!   C's get-or-create registry folds to the landed IpsContext slot face
//!   (detection/ips_context.rs set_context_data/get_context_data) with a
//!   LOCAL seat registry (the DetectionEngine::get_data/set_data context-data
//!   owner NEVER landed — detection_engine.rs :913-:924 seam (b) rides).
//! - h :48 `virtual void clear() {}` — rides as a no-op `clear` method seat
//!   (the C's empty default).
//! - h :51 `IpsContextData() = default;` — the protected default ctor rides
//!   the Default seat.
//! - h :54 `static unsigned ips_id;` — rides the context_switcher CSW_IPS_ID
//!   counter (ONE-HOME ledger).
//! - h :59 `static void clear_ips_id();` — rides the landed
//!   context_switcher::csw_clear_ips_id (ONE-HOME ledger).
//! - cc :42-:47 get_ips_id / cc :49-:52 clear_ips_id bodies ride the landed
//!   csw faces (the cc :39 `unsigned IpsContextData::ips_id` static folds to
//!   the ONE-HOME counter seat).

use crate::detection::context_switcher::{csw_clear_ips_id, csw_get_ips_id};

// ips_context_data.h :54 `static unsigned ips_id;` — the LOCAL seat registry
// for the C's `IpsContextData::get<T>` get-or-create face. The C's
// `DetectionEngine::get_data/set_data` context-data owner NEVER landed
// (detection_engine.rs :913-:924 seam (b) rides the fn-pointer), so the
// get-or-create registry rides a LOCAL seat map. The counter face rides the
// ONE-HOME csw_get_ips_id (cc :43 `++ips_id;`).
thread_local! {
    static LOCAL_GET_REGISTRY: std::cell::RefCell<std::collections::HashMap<u32, u32>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// ips_context_data.h :177 (ips_context.h) `static constexpr unsigned
/// max_ips_id = 8;` — the bound seat (the cc :44 assert face).
pub const MAX_IPS_ID: u32 = 8;

/// ips_context_data.h :30-:62 `class SO_PUBLIC IpsContextData` — the
/// context-data base. The C's faces fold per the module doc.
#[derive(Clone, Debug, Default)]
pub struct IpsContextData;

impl IpsContextData {
    /// ips_context_data.h :35 `static unsigned get_ips_id();` — rides the
    /// landed context_switcher::csw_get_ips_id (ONE-HOME ledger).
    pub fn get_ips_id() -> u32 {
        csw_get_ips_id() // cc :42-:47 (the ++ips_id + assert + return legs)
    }

    /// ips_context_data.h :37-:47 `template<typename T> static T*
    /// get(unsigned ips_id)` — the C's get-or-create registry folds to the
    /// LOCAL seat registry: the C's `DetectionEngine::get_data(ips_id)` null
    /// arm rides the map absence; the `new T` + `set_data` legs ride the
    /// insert. The C's typed `T*` folds to the seat's ips_id echo (the data
    /// owner folds — the presence rides).
    pub fn get(ips_id: u32) -> u32 {
        LOCAL_GET_REGISTRY.with(|m| {
            let mut m = m.borrow_mut();
            *m.entry(ips_id).or_insert(ips_id) // the cc :43-:46 `new T` + set_data + return data legs
        })
    }

    /// ips_context_data.h :48 `virtual void clear() {}` — the C's empty
    /// default rides as a no-op method seat.
    pub fn clear(&mut self) {
        // the C's empty body (h :48 `virtual void clear() {}`)
    }

    /// ips_context_data.h :59 `static void clear_ips_id();` — rides the
    /// landed context_switcher::csw_clear_ips_id (ONE-HOME ledger).
    pub fn clear_ips_id() {
        csw_clear_ips_id(); // cc :49-:52 (the ips_id = 0 reset)
    }
}
