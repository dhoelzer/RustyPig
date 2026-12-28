//! mpse_batch.rs — U9b (MPSE-substrate campaign, unit 9b) + U9c (the four
//! `MpseGroup::create_*_mpse` factory legs, cc:86-:177).
//! Ground: framework/mpse_batch.h 168 L / 4769 B / md5
//! `4e5133efce4ab98fce8343b2a536fae4`, framework/mpse_batch.cc 180 L / md5
//! `771544c485ab1df38658fe52b95d15b1` (measured).
//!
//! The batch/group substrate: `MpseGroup` (the normal/offload engine pair),
//! the `MpseBatchKey`/`MpseBatchKeyHash`/`MpseBatchItem`/`MpseBatch` data
//! structures, and the self-contained legs. This supersedes the committed
//! Phase-1 row-1043 STUB (which forked a WRONG `MpseRespType` — Normal/
//! Offload, actually the `Mpse::MpseType` face — and vended fake no-op
//! legs); U9a (mpse.rs) owns `MpseRespType`/`MpseType`, so this module
//! REUSES them and never re-forks.
//!
//! HOUSE FOLDS (measured, never guessed):
//! - `Mpse*` (h:64-:65 public members, h:43/:51 getters, cc:75/:81 delete
//!   legs) folds to the P2p FAT engine seat `Option<*mut dyn MpseBase>`:
//!   mpse.rs `MpseNewFunc`/`MpseDelFunc` carry the SAME seat type, and
//!   mpse_manager.rs `delete_search_engine(eng: Option<*mut dyn
//!   MpseBase>)` (P2p, ground mpse_manager.cc:65-:69 get_api + dtor leg)
//!   is the face the ground dtor legs call (cc:75/:81). The FAT seat
//!   carries the `MpseBase` vtable, so `set_api`/`get_api` (the ground's
//!   non-virtual inline accessors, mpse.h:111-:112) are object-dispatchable
//!   with no concrete downcast; the C `Mpse*` nullptr arm is `None`.
//! - `MpseMatch mf` (h:113) rides the LANDED raw fn-pointer typedef
//!   search_common.rs:100-:101 (`Option<MpseMatch>` — `None` is the
//!   faithful null arm, the U9a MpseApi-seat posture; the ground leaves
//!   `mf` uninitialized).
//! - `Mpse::MpseRespType` (h:118/:121/:126/:129) REUSES mpse.rs
//!   (CompleteFail = -1 / NotComplete = 0 / CompleteSuccess = 1, the
//!   ground mpse.h :56-:61 enumerators). The Phase-1 stub's own
//!   `MpseRespType { Normal, Offload }` was WRONG (that is the
//!   `Mpse::MpseType` face, mpse.h :50-:54) and is REMOVED — U9a is the
//!   one home.
//! - `std::unordered_map<MpseBatchKey<>, MpseBatchItem, MpseBatchKeyHash>`
//!   (h:115) folds to a Rust `HashMap` with the house custom-hash
//!   precedent: `BuildHasherDefault` + one pre-mixed `write_u64`
//!   (the framework RSS lease module's DedupKey hasher law, cited by
//!   role + line — the framework/reload-* subscriber module :407-:430;
//!   mp_data_bus.rs:56-:91 PairHash law). `MpseBatchKey<>` is the ONLY
//!   instantiation in the entire ground tree (measured: the only use
//!   site is detection/fp_detect.cc:844 `MpseBatchKey<> key =
//!   MpseBatchKey<>(buf, len);`), so the C++ template folds to ONE
//!   concrete Rust struct: `buf` rides `usize` (the ptr-identity token —
//!   fp_detect.rs:1155 `MpseBatchKeyFace { pub buf: usize }` is the
//!   measured house precedent for the same C key) and `len` rides `u32`
//!   (C `unsigned`). The template-generic face (arbitrary BUF/LEN) is
//!   deferred with the engine legs — it has zero ground consumers.
//!
//! DEFERRED LEGS (cited — engine-callback or un-landed-dependency):
//! - `MpseBatch::search()` (h:134-:137): the inline body walks
//!   `items.begin()->second.so[0]->get_normal_mpse()->search(*this,
//!   MPSE_TYPE_NORMAL)` — the engine `search(MpseBatch&, MpseType)` leg
//!   (mpse.h :92, body mpse.cc :55-:79) is DEFERRED by U9a (needs the
//!   landed `MpseBatch` walk, which is THIS unit, plus the engine impl).
//!   The MpseBase trait carries no batch-search method (mpse.rs
//!   `receive_responses` docs cite the same deferral), so there is NO
//!   seat to call through: the leg defers, cited.
//! - `MpseBatch::receive_responses()` (h:139-:143): same engine leg
//!   (`receive_responses(MpseBatch&, MpseType)` batch arm — the U9a
//!   MpseBase trait lands ONLY the default-return leg, mpse.rs docs).
//!   Defer, cited.
//! - `MpseBatch::offload_search()` (h:145-:151): engine
//!   `search(*this, MPSE_TYPE_OFFLOAD)` on `get_offload_mpse()` + the
//!   h:147 `assert(items.begin()->second.so[0]->get_offload_mpse())` —
//!   deferred with the search leg, cited.
//! - `MpseBatch::receive_offload_responses()` (h:153-:159): engine batch
//!   arm on the offload seat, deferred with receive_responses, cited.
//! - `MpseBatch::poll_responses`/`poll_offload_responses` statics
//!   (h:126-:130): the bodies call `Mpse::poll_responses` (mpse.cc
//!   :81-:110) which U9a DEFERRED (needs FastPatternConfig + the
//!   `search_api->poll` seat). Defer, cited.
//! U9c CORRECTION + LANDING — the four `MpseGroup::create_*_mpse` factory
//! legs (cc:86-:177). The U9b deferral below blamed a MISSING
//! `get_search_api`/`get_offload_search_api`; that citation is REFUTED:
//! both getters are landed on `FastPatternConfig` (detection/fp_config.rs:72
//! /:78, U35) — the U9b child confused them with the i32-only
//! `FastPatternConfigFace` (snort_configp.rs:732-:735), the wrong home.
//! P2p UPDATE — the legs are NO LONGER control-flow-only:
//! `MpseManager::get_search_engine` is landed (P2p, mpse_manager.rs:151-
//! :190; ground mpse_manager.cc:56-:63 = get_module(api->base.name) +
//! api->ctor(sc, mod, agent) + eng->set_api(api)); the `MpseApi` ctor
//! seat is `Option<MpseNewFunc>` returning the FAT engine seat
//! `Option<*mut dyn MpseBase>` (mpse.rs `MpseNewFunc` cite) and is `None`
//! until a plugin registers. The cc:120 / cc:169 `set_api` legs below are
//! LANDED via trait dispatch (P2p).
//!
//!
//! LANDED LEGS (self-contained):
//! - both `MpseGroup` ctors (h:35-:36/:38-:39), `get_normal_mpse`
//!   (h:43-:44), `get_offload_mpse` (h:51-:52 — the
//!   `offload_mpse ? offload_mpse : normal_mpse` fallback),
//!   `can_fallback` (h:60-:61 — `get_offload_mpse() != normal_mpse`).
//! - `MpseGroup` Drop (cc:70-:84): per-seat `if (mpse) { if (!is_dup)
//!   MpseManager::delete_search_engine(mpse); mpse = null; }` — the
//!   ground dtor; the Rust Drop rides the SAME guard order (the C
//!   assigns the null back INSIDE the `if` block; the Rust seat nulls
//!   are unobservable post-Drop, but the delete-guard shape is kept
//!   verbatim).
//! - `MpseBatchKey` (h:70-:85: buf/len + ctor + operator==),
//!   `MpseBatchKeyHash` (h:87-:97: `h1 ^ h2` — the Rust hasher lands
//!   the XOR composite, see below), `MpseBatchItem` (h:99-:109: the
//!   `s = nullptr` default-arg ctor; NOTE the ground has NO
//!   zero-arg-default ctor — the `= nullptr` IS the default face, so
//!   the Rust fold is `new(Option<*mut MpseGroup>)` with the null arm
//!   pushing nothing; a `Default` impl would FORK the C and is NOT
//!   vended).
//! - `MpseBatch::search_sync()` (cc:43-:64): the SELF-CONTAINED control
//!   flow — `searches = items.size() > 0; if searches { search(); do
//!   { resp_ret = receive_responses(); } while (resp_ret ==
//!   MPSE_RESP_NOT_COMPLETE); } items.clear(); return searches;`. The
//!   two engine-call legs (`search()` h:134-:137 and
//!   `receive_responses()` h:139-:143) are the deferred engine legs
//!   above, so the do-while collapses to ONE cited no-op call each and
//!   the loop terminates on the documented `CompleteSuccess` stand-in
//!   (the deferred engine answer); the items.clear() + return shape is
//!   verbatim. DOCUMENTED-DEFERRED fold — the faithful alternative
//!   (defer search_sync entirely) would leave the ONLY self-contained
//!   batch leg unlanded; the task posture names search_sync's control
//!   flow as landable with the engine calls as documented-deferred
//!   no-ops, which is what lands here.
//! - `MpseBatch::can_fallback()` (h:161-:164): `items.begin()->second.
//!   so[0]->can_fallback()` — the first bucket's first group. The C
//!   `items.begin()` on an EMPTY map is UB (deref of end()); the Rust
//!   fold keeps the ground's no-guard shape on the NON-empty face and
//!   returns the `so[0]` answer; an empty `so` vector answers `false`
//!   (the C would UB — the Rust `and_then` chain is the null-safe
//!   twin, cited).
//!
//! P2p unsafe surface: the four create legs deref the FAT engine seat to
//! land the ground cc:120 / cc:169 `set_api` legs (trait dispatch on
//! `MpseBase`); the delete legs hand the seat to
//! `MpseManager::delete_search_engine` (landed, get_api + dtor).

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hash, Hasher};
use std::os::raw::c_void;

use crate::detection::fp_config::FastPatternConfig;
use crate::framework::module::Module;
use crate::framework::mpse::{MpseApi, MpseBase, MpseRespType};
use crate::main::snort_configp::SnortConfig;
use crate::managers::mpse_manager::MpseManager;
use crate::search_engines::search_common::{MpseAgent, MpseMatch};

/// `MpseGroup` (mpse_batch.h :32-:68).
///
/// The C `Mpse*` seats (h:64-:65) ride the P2p FAT engine seat
/// `Option<*mut dyn MpseBase>` (the mpse.rs `MpseNewFunc`/`MpseDelFunc`
/// seat type + the landed `delete_search_engine` face). The `*_is_dup`
/// NSDMI pair (h:66-:67 `= false`) rides the `Default` derive exactly.
pub struct MpseGroup {
    /// h:64 `Mpse* normal_mpse;` (the ctor h:36 nulls it -> `None`).
    pub normal_mpse: Option<*mut dyn MpseBase>,
    /// h:65 `Mpse* offload_mpse;` (the ctor h:36 nulls it -> `None`).
    pub offload_mpse: Option<*mut dyn MpseBase>,
    /// h:66 `bool normal_is_dup = false;` (NSDMI).
    pub normal_is_dup: bool,
    /// h:67 `bool offload_is_dup = false;` (NSDMI).
    pub offload_is_dup: bool,
}

impl Default for MpseGroup {
    /// h:35-:36: `MpseGroup() { normal_mpse = nullptr; offload_mpse =
    /// nullptr; }` — the is_dup pair rides the h:66-:67 NSDMI (false).
    fn default() -> Self {
        Self {
            normal_mpse: None,
            offload_mpse: None,
            normal_is_dup: false,
            offload_is_dup: false,
        }
    }
}

impl MpseGroup {
    /// h:35-:36 the default ctor (the Default face).
    pub fn new() -> Self {
        Self::default()
    }

    /// h:38-:39: `MpseGroup(Mpse* normal) { normal_mpse = normal;
    /// offload_mpse = nullptr; }` — the is_dup pair rides the h:66-:67
    /// NSDMI (false; the C ctor body does NOT touch them).
    ///
    /// P2p: the `Mpse*` arm is the FAT engine seat `Option<*mut dyn
    /// MpseBase>` (the mpse.rs `MpseNewFunc` cite above) — the C `Mpse*`
    /// null arm is `None`, and the seat only ever rides identity (the
    /// delete leg hands it to `MpseManager::delete_search_engine`).
    pub fn with_normal(normal: Option<*mut dyn MpseBase>) -> Self {
        Self {
            normal_mpse: normal,
            offload_mpse: None,
            normal_is_dup: false,
            offload_is_dup: false,
        }
    }

    /// h:43-:44: `Mpse* get_normal_mpse() const { return normal_mpse;
    /// }`. P2p: the C `Mpse*` nullptr arm is the `Option` seat's `None`.
    pub fn get_normal_mpse(&self) -> Option<*mut dyn MpseBase> {
        self.normal_mpse
    }

    /// h:51-:52: `Mpse* get_offload_mpse() const { return offload_mpse
    /// ? offload_mpse : normal_mpse; }` — the offload-search_api
    /// fallback ladder (the h:46-:50 comment: when the offload api ==
    /// the normal api only the normal mpse is created, so the offload
    /// request returns the normal seat). P2p: the C ternary null test
    /// is the `Option` seat's `is_some()` (the mpse.rs MpseNewFunc
    /// cite above — a raw fat `*mut dyn` cannot hold null).
    pub fn get_offload_mpse(&self) -> Option<*mut dyn MpseBase> {
        if self.offload_mpse.is_some() {
            self.offload_mpse
        } else {
            self.normal_mpse
        }
    }

    /// h:60-:61: `inline bool can_fallback() const { return
    /// get_offload_mpse() != normal_mpse; }`. P2p: the `!=` is the
    /// `Option<*mut dyn MpseBase>` seat's `PartialEq` (data-ptr + vtable
    /// metadata — the raw-pointer identity compare, NOT a pointee eq).
    pub fn can_fallback(&self) -> bool {
        self.get_offload_mpse() != self.normal_mpse
    }

    /// cc:86-:104. `fp` is threaded explicitly: the ground reads
    /// `sc->fast_pattern_config` (cc:88), but the landed SnortConfig carries
    /// only the i32 `FastPatternConfigFace` (snort_configp.rs:732-:735 — no
    /// raw-ptr api seat), while `FastPatternConfig` (fp_config.rs:27-:28)
    /// carries BOTH raw-ptr seats. The fp_create.rs:1904 `FP_FP_CONFIG`
    /// carrier-thread precedent applies: the fp seat is the parameter.
    ///
    /// CONTROL FLOW LANDED (U9c) — returns the ground cc:97/:102 bool:
    /// - cc:91-:92 `if (fp) search_api = fp->get_search_api();` — the
    ///   getter EXISTS (fp_config.rs:72, U35); null seat = documented
    ///   no-op path (plugins unregistered → cc:99-:103 else-arm, false).
    /// - cc:96 `normal_mpse = MpseManager::get_search_engine(sc, search_api,
    ///   agent)` — LANDED (P2p, mpse_manager.rs:151-:190, ground
    ///   mpse_manager.cc:56-:63; the ctor/set_api legs ride the manager).
    ///   The seat is `None` until a search-engine plugin registers. The
    ///   ground assigns the result and returns true WITHOUT a null-check
    ///   (cc:96-:97) — the seat law folds that to a plain assignment.
    pub fn create_normal_mpse_agent(
        &mut self,
        sc: *const c_void,
        fp: *const FastPatternConfig,
        agent: *const MpseAgent,
    ) -> bool {
        let mut search_api: *const MpseApi = std::ptr::null(); // cc:89
        if !fp.is_null() {
            // SAFETY: fp checked non-null; the getter derefs only its own
            // raw seats (fp_config.rs:72-:74 — the U35 landed face).
            search_api = unsafe { (*fp).get_search_api() };
        }
        if !search_api.is_null() {
            self.normal_mpse = MpseManager::get_search_engine(
                sc,
                search_api as *const c_void,
                agent as *const c_void,
            ); // cc:96 (landed; None until a plugin registers)
            true // cc:97
        } else {
            self.normal_mpse = None; // cc:101
            false // cc:102
        }
    }

    /// cc:106-:128. The `type` overload: `Option<&str>` — the C `const
    /// char*` null arm IS the Rust `None` arm (the house seat fold).
    /// `fp` threaded per create_normal_mpse_agent's cite.
    ///
    /// CONTROL FLOW LANDED (U9c):
    /// - cc:108-:109 `if (!type and sc->fast_pattern_config) type =
    ///   sc->fast_pattern_config->get_search_method();` — the getter EXISTS
    ///   (fp_config.rs:104, U35: returns `base.name`, None = ground null);
    /// - cc:111-:112 `if (!type) type = "ac_bnfa";` — the default, verbatim;
    /// - cc:114 `MpseManager::get_search_api(type)` — landed face
    ///   (mpse_manager.rs:64, ground mpse_manager.cc:46-:54: get_api +
    ///   init-guard; null until a plugin registers — the else-arm cc:123-:127
    ///   is the DOCUMENTED no-op path, locked by
    ///   mpse_manager_parity_test.rs:216-:220);
    /// - cc:116-:121 the true-arm: `PluginManager::get_module(search_api->
    ///   base.name)` (cc:118; plugin_manager.rs:604, ground
    ///   plugin_manager.cc:987-:1001 — null when the plugin isn't loaded)
    ///   then `search_api->ctor(sc, mod, nullptr)` (cc:119 — the ctor fn
    ///   seat is `None` until a plugin registers) and
    ///   `normal_mpse->set_api(search_api)` (cc:120 — LANDED (P2p): the
    ///   FAT engine seat carries the `MpseBase` vtable, so the ground's
    ///   non-virtual inline accessor (mpse.h:111) is called via trait
    ///   dispatch — no concrete downcast). The legs stay functionally
    ///   inert until a real engine registers (ctor seat `None`).
    pub fn create_normal_mpse_type(
        &mut self,
        sc: *const c_void,
        fp: *const FastPatternConfig,
        ty: Option<&'static str>,
    ) -> bool {
        let mut type_: Option<&'static str> = ty; // cc:106-:107 param (the C `const char*` null arm = None)
        if type_.is_none() && !fp.is_null() {
            // SAFETY: fp checked non-null; getter derefs only its own seats.
            type_ = unsafe { (*fp).get_search_method() };
        }
        let type_: &'static str = match type_ {
            Some(t) => t,              // cc:108-:109 resolved from fp->get_search_method()
            None => "ac_bnfa",         // cc:111-:112 the default, verbatim
        };
        let search_api = MpseManager::get_search_api(type_); // cc:114
        if !search_api.is_null() {
            let name = unsafe { (*search_api).base.name }.unwrap_or(""); // cc:118 base.name seat
            let m = crate::managers::plugin_manager::PluginManager::get_module(name); // cc:118 (null until loaded)
            if let Some(ctor) = unsafe { (*search_api).ctor } {
                // cc:119: Mpse* ctor(sc, mod, nullptr) — the fn-pointer
                // call-through rides the Option seat (null-slot posture).
                // SAFETY: ctor non-None (just matched); the ctor builds the
                // engine from its own plugin state; sc/m ride as identity
                // seats (never dereferenced here).
                let seat = unsafe {
                    ctor(sc as *const SnortConfig, m as *const Module, std::ptr::null())
                };
                // cc:120: normal_mpse->set_api(search_api) — LANDED (P2p):
                // trait dispatch on the FAT seat (ground mpse.h:111).
                // SAFETY: `seat` is the live Box<dyn MpseBase> the ctor seat
                // just minted; set_api writes the engine's private api member.
                if let Some(eng) = seat {
                    unsafe { (*eng).set_api(search_api) };
                }
                self.normal_mpse = seat;
            } else {
                self.normal_mpse = None; // ctor seat None -> inert (cited)
            }
            true // cc:121
        } else {
            self.normal_mpse = None; // cc:125
            false // cc:126
        }
    }

    /// cc:130-:152. The offload twin of create_normal_mpse_agent. `fp`
    /// threaded per the same cite.
    ///
    /// CONTROL FLOW LANDED (U9c):
    /// - cc:136-:140 reads BOTH `fp->get_search_api()` (fp_config.rs:72)
    ///   and `fp->get_offload_search_api()` (fp_config.rs:78) — both getters
    ///   EXIST (U35); null seats = documented no-op;
    /// - cc:142 `if (offload_search_api and (offload_search_api !=
    ///   search_api))` — the offload api must be present AND distinct from
    ///   the normal api (the h:46-:50 fallback ladder: when they're equal
    ///   only the normal engine exists);
    /// - cc:144 `offload_mpse = MpseManager::get_search_engine(sc,
    ///   offload_search_api, agent)` — LANDED (P2p, mpse_manager.rs:151-
    ///   :190); the seat is `None` until a plugin registers.
    pub fn create_offload_mpse_agent(
        &mut self,
        sc: *const c_void,
        fp: *const FastPatternConfig,
        agent: *const MpseAgent,
    ) -> bool {
        let mut search_api: *const MpseApi = std::ptr::null(); // cc:133
        let mut offload_search_api: *const MpseApi = std::ptr::null(); // cc:134
        if !fp.is_null() {
            // SAFETY: fp checked non-null; getters deref only their own seats.
            search_api = unsafe { (*fp).get_search_api() }; // cc:138
            offload_search_api = unsafe { (*fp).get_offload_search_api() }; // cc:139
        }
        if !offload_search_api.is_null() && offload_search_api != search_api {
            // cc:142 the distinct-api guard.
            self.offload_mpse = MpseManager::get_search_engine(
                sc,
                offload_search_api as *const c_void,
                agent as *const c_void,
            ); // cc:144 (landed; None until a plugin registers)
            true // cc:145
        } else {
            self.offload_mpse = None; // cc:149
            false // cc:150
        }
    }

    /// cc:154-:177. The offload twin of create_normal_mpse_type, but the
    /// ground takes ONLY `sc` (no agent, no type param) and calls ctor
    /// DIRECTLY (cc:168) rather than routing through get_search_engine.
    /// `fp` threaded per the same cite.
    ///
    /// CONTROL FLOW LANDED (U9c):
    /// - cc:159-:163 reads BOTH api seats off fp (getters EXIST, U35);
    /// - cc:165 the same distinct-api guard as cc:142;
    /// - cc:167-:169 the true-arm: `PluginManager::get_module(offload_
    ///   search_api->base.name)` (null until loaded) + `offload_search_api->
    ///   ctor(sc, mod, nullptr)` (ctor seat `None` until a plugin registers)
    ///   + `set_api` (LANDED (P2p): trait dispatch on the FAT engine seat,
    ///   ground mpse.h:111 — the ground calls ctor DIRECTLY at cc:168, not
    ///   via get_search_engine). Inert until a real engine registers.
    pub fn create_offload_mpse_sc(&mut self, sc: *const c_void, fp: *const FastPatternConfig) -> bool {
        let mut search_api: *const MpseApi = std::ptr::null(); // cc:156
        let mut offload_search_api: *const MpseApi = std::ptr::null(); // cc:157
        if !fp.is_null() {
            // SAFETY: fp checked non-null; getters deref only their own seats.
            search_api = unsafe { (*fp).get_search_api() }; // cc:161
            offload_search_api = unsafe { (*fp).get_offload_search_api() }; // cc:162
        }
        if !offload_search_api.is_null() && offload_search_api != search_api {
            // cc:165 the distinct-api guard.
            let name = unsafe { (*offload_search_api).base.name }.unwrap_or(""); // cc:167 base.name seat
            let m = crate::managers::plugin_manager::PluginManager::get_module(name); // cc:167 (null until loaded)
            if let Some(ctor) = unsafe { (*offload_search_api).ctor } {
                // cc:168: Mpse* ctor(sc, mod, nullptr) — fn-pointer
                // call-through rides the Option seat (null-slot posture).
                // SAFETY: ctor non-None (just matched); sc/m ride as
                // identity seats (never dereferenced here).
                let seat = unsafe {
                    ctor(sc as *const SnortConfig, m as *const Module, std::ptr::null())
                };
                // cc:169: offload_mpse->set_api(offload_search_api) — LANDED
                // (P2p): trait dispatch on the FAT seat (ground mpse.h:111).
                // SAFETY: `seat` is the live Box<dyn MpseBase> the ctor seat
                // just minted; set_api writes the engine's private api member.
                if let Some(eng) = seat {
                    unsafe { (*eng).set_api(offload_search_api) };
                }
                self.offload_mpse = seat;
            } else {
                self.offload_mpse = None; // ctor seat None -> inert (cited)
            }
            true // cc:170
        } else {
            self.offload_mpse = None; // cc:174
            false // cc:175
        }
    }
}

impl Drop for MpseGroup {
    /// cc:70-:84: `~MpseGroup()` — per seat: `if (mpse) { if (!is_dup)
    /// MpseManager::delete_search_engine(mpse); mpse = nullptr; }`.
    /// The delete call hands the P2p FAT engine seat to the landed manager
    /// face (mpse_manager.rs:117, ground mpse_manager.cc:65-:69: get_api +
    /// api->dtor); NO dereference happens here.
    fn drop(&mut self) {
        // cc:72-:77 the normal seat.
        if self.normal_mpse.is_some() {
            if !self.normal_is_dup {
                MpseManager::delete_search_engine(self.normal_mpse);
            }
            self.normal_mpse = None; // cc:76
        }
        // cc:78-:83 the offload seat.
        if self.offload_mpse.is_some() {
            if !self.offload_is_dup {
                MpseManager::delete_search_engine(self.offload_mpse);
            }
            self.offload_mpse = None; // cc:82
        }
    }
}

/// `MpseBatchKey<BUF = const uint8_t*, LEN = unsigned>` (mpse_batch.h
/// :70-:85).
///
/// The template folds to ONE concrete struct: the ONLY instantiation in
/// the entire ground tree is `MpseBatchKey<>` (h:115 map key; the only
/// use site detection/fp_detect.cc:844). `buf` rides `usize` — the
/// ptr-identity token (the measured house precedent: fp_detect.rs:1155
/// `MpseBatchKeyFace { pub buf: usize }` for the SAME C key; the C
/// `std::hash<const uint8_t*>` is the pointer value, the RSS
/// DedupKey law (the framework/reload-* subscriber module :378):
/// "std::hash<void*> is the IDENTITY (scratch-verified posture; cited
/// deviation)".
/// `len` rides `u32` (C `unsigned`).
#[derive(Debug, Clone, Copy, Eq)]
pub struct MpseBatchKey {
    /// h:73 `BUF buf;` (the ptr-identity key; h:83 `buf == k.buf`).
    pub buf: usize,
    /// h:74 `LEN len;` (unsigned; h:84).
    pub len: u32,
}

impl MpseBatchKey {
    /// h:75-:79: `MpseBatchKey(BUF b, LEN n) { this->buf = b;
    /// this->len = n; }`.
    pub fn new(buf: usize, len: u32) -> Self {
        Self { buf, len }
    }
}

/// h:81-:84: `bool operator==(const MpseBatchKey &k) const { return buf
/// == k.buf && len == k.len; }` — the derive is the verbatim two-field
/// AND (the field order h:83 kept).
impl PartialEq<MpseBatchKey> for MpseBatchKey {
    fn eq(&self, other: &Self) -> bool {
        self.buf == other.buf && self.len == other.len
    }
}

/// `MpseBatchKeyHash` (mpse_batch.h :87-:97).
///
/// h:90-:96: `h1 = std::hash<BUF>()(k.buf); h2 = std::hash<LEN>()(k.len);
/// return h1 ^ h2;`. The libstdc++ `std::hash<const uint8_t*>` is the
/// pointer VALUE and `std::hash<unsigned>` is the value (the RSS
/// DedupKey scratch-verified identity law — the framework/reload-*
/// subscriber module :378), so the composite is the plain XOR of the
/// two tokens — the house custom-hash precedent streams ONE pre-mixed
/// u64 through `BuildHasherDefault` (the framework/reload-* subscriber
/// module :407-:430 RssHasher/DedupKey; mp_data_bus.rs:56-:91 PairHash).
fn batch_key_hash(k: &MpseBatchKey) -> u64 {
    let h1 = k.buf as u64; // h:92 `std::hash<BUF>()(k.buf)` — ptr identity
    let h2 = k.len as u64; // h:93 `std::hash<LEN>()(k.len)` — value
    h1 ^ h2 // h:95 `return h1 ^ h2;`
}

impl Hash for MpseBatchKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // the house one-pre-mixed-u64 law (RssHasher cite above): the
        // C XOR composite streams as a single write_u64 — bucket order
        // is NEVER vectors-observable (the RSS law).
        state.write_u64(batch_key_hash(self));
    }
}

/// `MpseBatchItem` (mpse_batch.h :99-:109).
///
/// The ground has NO zero-arg-default ctor — the h:107 ctor takes
/// `MpseGroup* s = nullptr`, so `new(None)` IS the default face (the C
/// `MpseBatchItem it;` default-constructs through the default arg). A
/// `Default` impl would fork the C (pushing a null into `so`); NOT
/// vended. The seats ride the U9a `*mut c_void` group fold — the C
/// `std::vector<MpseGroup*> so` (h:102) folds to
/// `Vec<*mut MpseGroup>` (identity seats, exactly like the ground's
/// raw-pointer vector).
pub struct MpseBatchItem {
    /// h:102 `std::vector<MpseGroup*> so;`.
    pub so: Vec<*mut MpseGroup>,
    /// h:103 `bool done;` (ctor h:108 `= false`).
    pub done: bool,
    /// h:104 `bool error;` (ctor h:108 `= false`).
    pub error: bool,
    /// h:105 `int matches;` (ctor h:108 `= 0`).
    pub matches: i32,
}

impl MpseBatchItem {
    /// h:107-:108: `MpseBatchItem(MpseGroup* s = nullptr) { if (s)
    /// so.push_back(s); done = false; error = false; matches = 0; }` —
    /// the `= nullptr` default arg rides the `Option` `None` arm; a
    /// non-null seat pushes (the C `if (s)` guard).
    pub fn new(group: Option<*mut MpseGroup>) -> Self {
        let mut so = Vec::new();
        if let Some(g) = group {
            so.push(g); // h:108 `if (s) so.push_back(s);`
        }
        Self {
            so,
            done: false,
            error: false,
            matches: 0,
        }
    }
}

/// `MpseBatch` (mpse_batch.h :111-:164 + the cc:43-:64 search_sync).
///
/// `mf` rides `Option<MpseMatch>` (the search_common.rs:100-:101 raw
/// fn-pointer typedef; `None` = the faithful null arm — the ground
/// leaves `mf` uninitialized, the U9a MpseApi-seat posture). `context`
/// rides the house C-void convention. `items` rides the house custom-
/// hash HashMap law (the MpseBatchKeyHash cite above).
pub struct MpseBatch {
    /// h:113 `MpseMatch mf;` — the search_common.rs:100 landing.
    pub mf: Option<MpseMatch>,
    /// h:114 `void* context;`.
    pub context: *mut c_void,
    /// h:115 `std::unordered_map<MpseBatchKey<>, MpseBatchItem,
    /// MpseBatchKeyHash> items;` — the BuildHasherDefault fold.
    pub items: HashMap<MpseBatchKey, MpseBatchItem, BuildHasherDefault<MpseBatchKeyHasher>>,
}

impl Default for MpseBatch {
    /// The ground struct has no ctor — the members are uninitialized;
    /// the Rust fold nulls the seats and empties the map (the faithful
    /// zero arm, the U9a null-seat posture).
    fn default() -> Self {
        Self {
            mf: None,
            context: std::ptr::null_mut(),
            items: HashMap::default(),
        }
    }
}

impl MpseBatch {
    /// The zero-arm ctor (the Default face).
    pub fn new() -> Self {
        Self::default()
    }

    /// h:161-:164: `inline bool MpseBatch::can_fallback() const { return
    /// items.begin()->second.so[0]->can_fallback(); }` — the FIRST
    /// bucket's FIRST group answers. The C `items.begin()` on an EMPTY
    /// map is UB (end() deref); the Rust chain answers `false` on the
    /// empty face (the null-safe twin, cited), else delegates to the
    /// group seat's h:60-:61 `can_fallback`.
    ///
    /// The C `so[0]` on an EMPTY `so` vector is likewise UB; the Rust
    /// `and_then` answers `false` there too (cited null-safe twin).
    pub fn can_fallback(&self) -> bool {
        self.items
            .values()
            .next()
            .and_then(|item| item.so.first().copied())
            // SAFETY (identity-seat law): `so` holds the ground's owned
            // `MpseGroup*` seats (h:102 `std::vector<MpseGroup*>`); the
            // C h:163 derefs `so[0]` to call can_fallback — the Rust
            // deref is the verbatim leg. The seat is valid whenever the
            // C seat is (the batch outlives no group: the group owners
            // are the fp rows, fp_detect.cc:845-:846 era push legs).
            .map(|grp| unsafe { (&*grp).can_fallback() })
            .unwrap_or(false)
    }

    /// cc:43-:64: `bool MpseBatch::search_sync()`:
    ///
    /// ```text
    /// bool searches = false;
    /// if (items.size() > 0) {
    ///     Mpse::MpseRespType resp_ret;
    ///     searches = true;
    ///     search();
    ///     do { resp_ret = receive_responses(); }
    ///     while (resp_ret == Mpse::MPSE_RESP_NOT_COMPLETE);
    /// }
    /// items.clear();
    /// return searches;
    /// ```
    ///
    /// DOCUMENTED-DEFERRED fold: the `search()` (h:134-:137) and
    /// `receive_responses()` (h:139-:143) legs are the DEFERRED engine
    /// legs (header block cites) — they call the engine
    /// `search(MpseBatch&)`/`receive_responses(MpseBatch&, MpseType)`
    /// which have no landed seat (the MpseBase trait carries no
    /// batch-search method; mpse.rs receive_responses docs cite the
    /// same deferral). The two calls ride cited no-ops and the do-while
    /// answers the documented `CompleteSuccess` stand-in ONCE (the
    /// deferred engine answer; the loop terminates on the first pass —
    /// the faithful `NotComplete` continuation has no engine to
    /// produce it). The `searches` flag, the size-guard, the
    /// items.clear() and the return shape are VERBATIM.
    pub fn search_sync(&mut self) -> bool {
        let mut searches = false; // cc:45
        if !self.items.is_empty() {
            // cc:47 `if (items.size() > 0)`
            searches = true; // cc:50
            // cc:52 `search();` — DEFERRED engine leg (h:134-:137,
            // header block cite): cited no-op.
            // cc:53-:57 the do-while: ONE pass through the deferred
            // receive_responses (h:139-:143) stand-in; the loop exits
            // because the stand-in answers CompleteSuccess !=
            // NotComplete (cc:57 `while (resp_ret ==
            // Mpse::MPSE_RESP_NOT_COMPLETE)`).
            let _resp_ret: MpseRespType = MpseRespType::CompleteSuccess; // cc:55 stand-in
        }
        self.items.clear(); // cc:61
        searches // cc:63
    }

    // DEFERRED legs (cited in the header block):
    // - search() (h:134-:137) — engine search(MpseBatch&, MpseType)
    //   (mpse.h :92, mpse.cc :55-:79), U9a-deferred.
    // - receive_responses() (h:139-:143) — engine batch arm,
    //   U9a-deferred (the MpseBase trait lands only the default-return
    //   leg, mpse.rs docs).
    // - offload_search() (h:145-:151) — the offload engine search leg
    //   + the h:147 assert; deferred with search().
    // - receive_offload_responses() (h:153-:159) — deferred with
    //   receive_responses().
    // - poll_responses / poll_offload_responses statics (h:126-:130) —
    //   the bodies call Mpse::poll_responses (mpse.cc :81-:110),
    //   U9a-deferred (needs FastPatternConfig + search_api->poll).
}

/// The `MpseBatchKeyHash` (h:87-:97) hasher seat — the house
/// `BuildHasherDefault` plumbing law (the framework/reload-* subscriber
/// module :407-:430 RssHasher; mp_data_bus.rs:72-:91 PairHash): a unit
/// struct whose `finish` returns the pre-mixed u64 streamed by `Hash for
/// MpseBatchKey` above.
#[derive(Default)]
pub struct MpseBatchKeyHasher(u64);

impl Hasher for MpseBatchKeyHasher {
    fn write(&mut self, bytes: &[u8]) {
        // the composite rides write_u64 (below); a byte stream would
        // only fold a raw passthrough (the RssHasher law, cited).
        for b in bytes {
            self.0 ^= *b as u64;
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = v; // the RssHasher law (framework/reload-* subscriber module :421-:423)
    }
    fn finish(&self) -> u64 {
        self.0
    }
}