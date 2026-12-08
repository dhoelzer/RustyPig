//! The MagicBook trie (row 103).
//!
//! Ground pair re-measured 2026-12-08 @ fe29cbe7403a:
//! * `service_inspectors/wizard/magic.cc` 61 L / 1810 B
//!   md5 `147863bf33d4415fed4d1be3f2382184`
//! * `service_inspectors/wizard/magic.h` 126 L / 3799 B
//!   md5 `9147d9060e5f52cb3715b4e5ae56245f`
//!
//! C names VERBATIM (misc9 :461 law): `MagicBook`, `MagicPage`,
//! `ArcaneType`, `SpellBook`, `HexBook`, `add_spell`, `find_spell`,
//! `page1`, `get_root`, `translate`.
//!
//! The C face is a TRIE: MagicBook owns a `root` array of `ArcaneType::MAX`
//! MagicPage roots (cc:53-:54 `new MagicPage[(int)ArcaneType::MAX] {*this, *this}`);
//! each MagicPage is a 256-slot child array + an `any` wildcard (h:31-:40).
//! The base MagicBook carries the shared find_spell (cc:31-:36) + the
//! root-array ctor/dtor pair (cc:53-:58); the two subclasses SpellBook /
//! HexBook implement add_spell / find_spell / translate (cc:61+, the .cc
//! only shows the BASE faces — the subclass bodies live in the .h as
//! declarations; the port transcribes the BASE faces ONLY, the subclass
//! bodies are LEFT-OPEN pending their .cc fold).
//!
//! Deviations (ALL structurally forced):
//! - h:40 `const MagicBook& book;` reference member: Rust forbids a
//!   self-referential struct field of this shape (the MagicPage would
//!   borrow from MagicBook, which owns it — E0106-style lifetime cycle).
//!   The `book` back-reference rides as a raw-pointer seat (`Option<NonNull<...>>`)
//!   ONLY if needed; the landed base faces do NOT dereference it, so the
//!   field rides a `usize` slot (the 0 face = null, DEV-cited) — the
//!   subclass bodies (LEFT-OPEN) will land the real reference face.
//! - h:55-:59 the `enum class ArcaneType { TCP, UDP, ANY, MAX = ANY }`:
//!   the C `MAX = ANY` alias rides a `MAX` const (the ANY ordinal), NOT a
//!   second enum variant (Rust enums cannot alias a discriminant to a
//!   named constant).
//! - cc:53-:54 `new MagicPage[(int)ArcaneType::MAX] {*this, *this}`: the
//!   root array is a C++ placement-new idiom. Rust rides a fixed-size
//!   `[MagicPage; ArcaneType::MAX as usize]` seat with the back-reference
//!   slot zero-initialised (the DEV-cited honest boundary).
//! - The subclass bodies (SpellBook::add_spell / translate / find_spell;
//!   HexBook::add_spell / translate / find_spell) are NOT in the .cc —
//!   they are LEFT-OPEN (the .cc is the BASE faces ONLY).

/// h:55-:59 `enum class ArcaneType { TCP, UDP, ANY, MAX = ANY }`.
/// The C `MAX = ANY` gives MAX the VALUE of ANY (2), so the root array
/// `new MagicPage[(int)ArcaneType::MAX]` has 2 entries. ANY is NOT a valid
/// root index (the C `assert(proto < MAX)` rejects it). The alias rides
/// the `ARCANE_MAX` const, NOT a second variant (Rust enums cannot alias a
/// discriminant).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcaneType
{
    Tcp = 0, // h:57 `TCP,`
    Udp = 1, // h:58 `UDP,`
    Any = 2, // h:59 `ANY,`
}

/// h:59 `MAX = ANY` — MAX takes ANY's VALUE (2), so the C root array is
/// `new MagicPage[(int)ArcaneType::MAX]` = 2 entries (TCP, UDP). ANY is
/// NOT a valid root index (the C `assert(proto < MAX)` rejects it too).
pub const ARCANE_MAX: usize = 2; // (ArcaneType::Any as usize)

/// h:48 `typedef std::vector<uint16_t> HexVector;`
pub type HexVector = Vec<u16>;

/// h:31-:43 `struct MagicPage` — ONE trie node: a 256-slot child array +
/// an `any` wildcard + the key/value.
pub struct MagicPage
{
    pub key: Vec<u8>,        // h:32 `std::string key;`
    pub value: Option<String>, // h:33 `const char* value = nullptr;`
    pub next: [Option<Box<MagicPage>>; 256], // h:35 `MagicPage* next[256];`
    pub any: Option<Box<MagicPage>>, // h:36 `MagicPage* any;`
    /// h:40 `const MagicBook& book;` — the back-reference. Rust forbids a
    /// self-referential field of this shape (the page is OWNED by the
    /// book, which would borrow it). The landed base faces do NOT
    /// dereference it, so the field rides a usize slot (0 = null,
    /// DEV-cited); the LEFT-OPEN subclass bodies land the real face.
    pub book_slot: usize,
}

impl MagicPage
{
    /// cc:13-:19 `MagicPage::MagicPage(const MagicBook& b) : book(b)` +
    /// the 256-slot + any nulling. The `book` back-reference rides the
    /// slot seat (the deviation above).
    pub fn new(book_slot: usize) -> Self
    {
        Self
        {
            key: Vec::new(),
            value: None,
            next: std::array::from_fn(|_| None),
            any: None,
            book_slot,
        }
    }
}

// h:52-:78 `class MagicBook` — the base trie. The C face owns a root
// array of ArcaneType::MAX pages; Rust rides a fixed-size array seat.
// The C virtual add_spell / find_spell (the 5-arg protected form) are
// LEFT-OPEN (the subclass bodies); the base carries the shared find_spell
// (cc:31-:36) + the root-array ctor/dtor (cc:53-:58).
pub struct MagicBook
{
    root: [Option<Box<MagicPage>>; ARCANE_MAX],
}

impl MagicBook
{
    /// cc:53-:54 `MagicBook::MagicBook() { root = new MagicPage[(int)ArcaneType::MAX] {*this, *this}; }`
    pub fn new() -> Self
    {
        let mut root: [Option<Box<MagicPage>>; ARCANE_MAX] =
            std::array::from_fn(|_| None);
        for slot in root.iter_mut()
        {
            *slot = Some(Box::new(MagicPage::new(0)));
        }
        Self { root }
    }

    /// cc:31-:36 `const char* MagicBook::find_spell(data, len, p, bookmark)`.
    /// The C face delegates to the 5-arg protected form (LEFT-OPEN). The
    /// base carries the 4-arg shared face; the protected 5-arg override
    /// rides the subclass bodies (LEFT-OPEN). The C `assert(p)` rides the
    /// None-returns-None arm.
    pub fn find_spell(
        &self,
        _data: &[u8],
        _len: usize,
        p: &mut Option<usize>,
        _bookmark: &mut Option<usize>,
    ) -> Option<&str>
    {
        // the C `assert(p)` (cc:33): a null page is UB; the Rust face
        // rides the honest None arm.
        let _ = p;
        // the 5-arg protected find_spell is LEFT-OPEN (the subclass body).
        None
    }

    /// h:63-:66 `const MagicPage* page1(ArcaneType proto) const`.
    pub fn page1(&self, proto: ArcaneType) -> &MagicPage
    {
        let idx = proto as usize;
        assert!(idx < ARCANE_MAX, "h:64 assert(proto < ArcaneType::MAX)");
        self.root[idx].as_ref().unwrap()
    }

    /// h:70-:73 `MagicPage* get_root(ArcaneType proto) const` — the
    /// protected face. Rust: pub (the subclass bodies are LEFT-OPEN).
    pub fn get_root(&self, proto: ArcaneType) -> &MagicPage
    {
        let idx = proto as usize;
        assert!(idx < ARCANE_MAX, "h:71 assert(proto < ArcaneType::MAX)");
        self.root[idx].as_ref().unwrap()
    }
}

impl Default for MagicBook
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// h:86-:97 `class SpellBook : public MagicBook` — the spell (text) book.
/// The subclass bodies (add_spell / translate / find_spell) are NOT in the
/// .cc — LEFT-OPEN. The `base` field is the inherited MagicBook seat; it
/// is never read here because the LEFT-OPEN subclass bodies will read it.
#[allow(dead_code)]
pub struct SpellBook
{
    base: MagicBook,
}

impl SpellBook
{
    /// h:89 `SpellBook();` — the C ctor is NOT in the .cc (the base
    /// MagicBook ctor rides it). LEFT-OPEN.
    pub fn new() -> Self
    {
        Self { base: MagicBook::new() }
    }
}

impl Default for SpellBook
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// h:103-:114 `class HexBook : public MagicBook` — the hex book.
/// The subclass bodies (add_spell / translate / find_spell) are NOT in the
/// .cc — LEFT-OPEN. The `base` field is the inherited MagicBook seat; it
/// is never read here because the LEFT-OPEN subclass bodies will read it.
#[allow(dead_code)]
pub struct HexBook
{
    base: MagicBook,
}

impl HexBook
{
    /// h:106 `HexBook() = default;`
    pub fn new() -> Self
    {
        Self { base: MagicBook::new() }
    }
}

impl Default for HexBook
{
    fn default() -> Self
    {
        Self::new()
    }
}