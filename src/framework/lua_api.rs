//! `framework/lua_api.h` (47 L, md5 `84f1801ebd6f2436138b540c8d44b0bd` @ `fe29cbe7403a`)
//! rides the Lua-plugin API face: the C `class LuaApi` makes Lua scripts
//! standard plugins — a `name` + `chunk` pair with a `get_base()` virtual.
//!
//! The C class is polymorphic (`virtual ~LuaApi() = default;` +
//! `virtual const snort::BaseApi* get_base() const = 0;`). The Rust face
//! rides a struct with the `name`/`chunk` fields and a `base_api` slot
//! (the C `get_base()` returns a `const snort::BaseApi*`; the BaseApi type
//! is not landed in Rust — the slot rides as `Option<usize>` — the same
//! API-record fold posture as the connector row).
//!
//! The C protected ctor `LuaApi(const std::string& s, const std::string& c)`
//! rides the Rust `new` (the fields are the C `name`/`chunk` members).

/// The Lua-plugin API face (h:30-45).
///
/// The C class makes Lua scripts standard plugins. The Rust face rides a
/// struct with the `name`/`chunk` fields and a `base_api` slot (the C
/// `get_base()` virtual — the BaseApi type is not landed in Rust, so the
/// slot rides as `Option<usize>` — the API-record fold posture).
pub struct LuaApi {
    /// The C `std::string name` member (h:40).
    pub name: String,
    /// The C `std::string chunk` member (h:41).
    pub chunk: String,
    /// The C `get_base()` virtual return (h:37): `const snort::BaseApi*`.
    /// The BaseApi type is not landed in Rust; the slot rides as
    /// `Option<usize>` (the pointer-as-integer posture — `None` = null).
    pub base_api: Option<usize>,
}

impl LuaApi {
    /// The C protected ctor (h:43-44): `LuaApi(const std::string& s, const std::string& c) : name(s), chunk(c) { }`.
    /// The Rust face rides `new` (the fields are the C `name`/`chunk` members).
    pub fn new(name: &str, chunk: &str) -> Self {
        Self {
            name: name.to_string(),
            chunk: chunk.to_string(),
            base_api: None,
        }
    }

    /// The C `get_base()` virtual (h:37): `const snort::BaseApi* get_base() const`.
    /// The Rust face rides the `base_api` slot (the API-record fold posture).
    pub fn get_base(&self) -> Option<usize> {
        self.base_api
    }
}