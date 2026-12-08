//! Row 74 — port of snort3 `helpers/scratch_allocator.cc` (37 L / 1359 B,
//! md5 `fb110dd931d85654601151ad91af646c`) + `helpers/scratch_allocator.h`
//! (91 L / 2999 B, md5 `a95d0e834fc273dc598dd1ea3ee46940`) — ONE module for
//! the `.cc`+`.h` pair; C names VERBATIM (the misc9 :461 naming-landmine
//! law): `ScratchAllocator`, `SimpleScratchAllocator`, `ScratchSetup`,
//! `ScratchCleanup`, `ScratchUpdate`.
//!
//! The scratch-memory registration seat (the h:23-:27 comment kept):
//! per-packet-thread scratch slots in `SnortConfig.state[slot][id]` where
//! `id = SnortConfig::request_scratch()`. The ground base class is
//! ABSTRACT (the three pure virtuals h:49-:51); their legs ride the TWO
//! landed faces: `setup_scratch`/`cleanup_scratch` via
//! `ScratchAllocatorFace` (main/snort_configp.rs:362, driven by the
//! post_setup copy_if :1526-:1536 and the dtor loop :1818-:1828) and the
//! update leg via `ScratchUpdateFace` (main/analyzer_command.rs:502, the
//! cc:335-:384 ladder).
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 74):
//! - C member-init order (h:68-:69): the `ScratchAllocator` base ctor
//!   runs FIRST; Rust cannot mint a self-`Arc` inside a ctor, so the
//!   concrete handle's registration (C `request_scratch(this)`, cc:31)
//!   rides the two-stage seat in `SimpleScratchAllocator::new` right
//!   after allocation. The C `this` is the CONCRETE object (post_setup
//!   virtual-dispatches INTO the subclass overrides), so the registered
//!   handle is the Simple's own Arc.
//! - The h:68 default argument `ScratchUpdate fu = nullptr` rides
//!   `Option<ScratchUpdate>`; the h:79 null guard rides `if let Some`.
//! - C++ inheritance (h:65 `: public ScratchAllocator`) rides
//!   COMPOSITION (`base: ScratchAllocator`, the house law); the inherited
//!   `get_id` (h:53) rides a delegating face.

use std::sync::{Arc, Mutex};

use crate::main::analyzer_command::ScratchUpdateFace;
use crate::main::snort_configp::{ScratchAllocatorFace, SnortConfig};

/// h:61 `typedef bool (*ScratchSetup)(SnortConfig*);` — the house
/// hook-type convention rides the periodic.rs:35 `extern "C" fn` seat.
pub type ScratchSetup = extern "C" fn(&mut SnortConfig) -> bool;

/// h:62 `typedef void (*ScratchCleanup)(SnortConfig*);`
pub type ScratchCleanup = extern "C" fn(&mut SnortConfig);

/// h:63 `typedef void (*ScratchUpdate)(SnortConfig*);`
pub type ScratchUpdate = extern "C" fn(&mut SnortConfig);

/// C `class SO_PUBLIC ScratchAllocator` (h:44-:59) — ABSTRACT (the pure
/// virtuals h:49-:51 ride the landed faces above; the `SO_PUBLIC`
/// visibility macro never crosses the wall), so this face carries NO
/// public constructor: the C protected ctor (h:56, cc:30-:31) runs only
/// through the subclass member-init (h:68-:69, landed at
/// `SimpleScratchAllocator::new`).
pub struct ScratchAllocator {
    id: i32, // h:58 `int id;` (protected -> module-private; get_id below)
}

impl ScratchAllocator {
    /// h:53 `int get_id() { return id; }`
    pub fn get_id(&self) -> i32 {
        self.id
    }
}

impl Drop for ScratchAllocator {
    /// cc:33-:34 `ScratchAllocator::~ScratchAllocator()
    /// { SnortConfig::release_scratch(id); }` — the C VIRTUAL dtor; the
    /// composition seat (`SimpleScratchAllocator.base`) drops with the
    /// owner, mirroring the C++ member destruction order (the C dtor
    /// chain ~Simple -> ~Base lands as the field Drop).
    fn drop(&mut self) {
        SnortConfig::release_scratch(self.id); // cc:34
    }
}

/// C `class SO_PUBLIC SimpleScratchAllocator : public ScratchAllocator`
/// (h:65-:87). The C inheritance (h:65) rides COMPOSITION
/// (`base: ScratchAllocator`, the house law); the three override legs
/// (h:71-:81) ride the landed faces `ScratchAllocatorFace` (setup /
/// cleanup) + `ScratchUpdateFace` (update).
pub struct SimpleScratchAllocator {
    base: ScratchAllocator,         // h:65 the base seat (composition)
    fsetup: ScratchSetup,           // h:84 `ScratchSetup fsetup;`
    fcleanup: ScratchCleanup,       // h:85 `ScratchCleanup fcleanup;`
    fupdate: Option<ScratchUpdate>, // h:68 default arg fu = nullptr + h:86
}

impl SimpleScratchAllocator {
    /// h:68-:69 ctor `SimpleScratchAllocator(ScratchSetup fs,
    /// ScratchCleanup fc, ScratchUpdate fu = nullptr) : fsetup(fs),
    /// fcleanup(fc), fupdate(fu) { }`.
    ///
    /// The C member-init order runs the `ScratchAllocator` base ctor
    /// FIRST (cc:30-:31 `id = SnortConfig::request_scratch(this)`);
    /// STRUCTURALLY FORCED: Rust cannot mint a self-`Arc` inside a ctor,
    /// so the CONCRETE handle (the C `this` — post_setup
    /// virtual-dispatches INTO these overrides, snort_configp.rs:1526-
    /// :1536) registers right after allocation. The `id` seed never
    /// escapes this face: registration completes before the handle is
    /// returned.
    pub fn new(
        fs: ScratchSetup,
        fc: ScratchCleanup,
        fu: Option<ScratchUpdate>,
    ) -> Arc<Mutex<SimpleScratchAllocator>> {
        let arc: Arc<Mutex<SimpleScratchAllocator>> = Arc::new(Mutex::new(
            SimpleScratchAllocator {
                base: ScratchAllocator { id: 0 }, // seed; registered below
                fsetup: fs,
                fcleanup: fc,
                fupdate: fu,
            },
        ));
        // cc:30-:31 the base ctor body, on the CONCRETE handle:
        let id = SnortConfig::request_scratch(arc.clone()); // cc:31 (this)
        if let Ok(mut s) = arc.lock() {
            s.base.id = id;
        }
        arc
    }

    /// h:53 `int get_id() { return id; }` — the inherited base face; the
    /// composition seat delegates to `base`.
    pub fn get_id(&self) -> i32 {
        self.base.get_id()
    }
}

impl ScratchAllocatorFace for SimpleScratchAllocator {
    /// h:71-:72 override `bool setup(SnortConfig* sc) { return fsetup(sc); }`
    fn setup_scratch(&mut self, c: &mut SnortConfig) -> bool {
        (self.fsetup)(c) // h:72
    }

    /// h:74-:75 override `void cleanup(SnortConfig* sc) { fcleanup(sc); }`
    fn cleanup_scratch(&mut self, c: &mut SnortConfig) {
        (self.fcleanup)(c) // h:75
    }
}

impl ScratchUpdateFace for SimpleScratchAllocator {
    /// h:77-:81 override `void update(SnortConfig* sc) { if (fupdate)
    /// fupdate(sc); }` — the C null guard (h:79) rides the `Option`
    /// seat (the h:68 default argument `fu = nullptr`).
    fn update_scratch(&mut self, c: &mut SnortConfig) {
        if let Some(fu) = self.fupdate {
            fu(c); // h:80
        }
    }
}