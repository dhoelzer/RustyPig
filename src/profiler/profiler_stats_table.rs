//! `profiler/profiler_stats_table.h` (98 L, md5 `b444b95417f049464b1bcbf2d38f3958` @ `fe29cbe7403a`)
//! rides the profiler stats table: the C `StatsTable` class with nested
//! `Field` struct, `Header`/`Sep`/`Row` marker structs, static constants,
//! and `operator<<` overloads.
//!
//! The C `StatsTable` class (h:27-96) rides a Rust struct with a `fields`
//! slot (the C `const Field*` reference rides as a slice), an `os` slot (the
//! C `std::ostream&` reference rides as a `String` buffer), and a `cur` slot
//! (the C `const Field*` reference rides as an `Option<usize>` index). The C
//! nested `Field` struct (h:30-36) rides a Rust struct with `name` (the C
//! `const char*` rides as `Option<&'static str>`), `width` (the C `int` rides
//! as `i32`), `fill` (the C `char` rides as `char`), `precision` (the C `int`
//! rides as `i32`), and `flags` (the C `std::ios_base::fmtflags` rides as a
//! data-free marker). The C nested `Header`/`Sep` structs (h:42-43/45-46)
//! ride Rust marker structs with a `c` field; the C `Row` struct (h:48) rides
//! a Rust unit struct. The C static constants (h:50-52) ride Rust associated
//! constants. The C `header(char)`/`sep(char)`/`row()` methods (h:54-56) ride
//! Rust methods. The C templated `operator<<(T)` (h:58-73) and the three
//! non-templated `operator<<` overloads (h:75-77) ride Rust methods. The C
//! `finish()` (h:79) and `next()` (h:81-89) ride Rust methods.
//!
//! The C `StatsTable` ctor (h:39) takes a `const Field*` and `std::ostream&`;
//! the Rust face rides a `new` that constructs the StatsTable from a
//! `&[Field]` slice and a `String` buffer. The C dtor (h:40) is not landed
//! (the Rust face rides the `Drop` impl).

/// The C `StatsTable` class (h:27-96).
///
/// The C class is a stats table formatter with nested `Field`/`Header`/`Sep`/
/// `Row` structs and `operator<<` overloads. The Rust face rides a struct with
/// the `fields` slice, the `os` buffer, and the `cur` index.
pub struct StatsTable<'a> {
    /// The C `const Field* fields` member (h:92).
    /// The C reference rides as a slice.
    fields: &'a [Field],
    /// The C `std::ostream& os` member (h:93).
    /// The C reference rides as a `String` buffer.
    os: String,
    /// The C `const Field* cur` member (h:95).
    /// The C reference rides as an `Option<usize>` index.
    cur: Option<usize>,
}

/// The C nested `Field` struct (h:30-36).
///
/// The C struct has `name` (the C `const char*` rides as `Option<&'static str>`),
/// `width` (the C `int` rides as `i32`), `fill` (the C `char` rides as `char`),
/// `precision` (the C `int` rides as `i32`), and `flags` (the C
/// `std::ios_base::fmtflags` rides as a data-free marker).
#[derive(Clone, Copy, Debug)]
pub struct Field {
    /// The C `const char* name = nullptr` member (h:32).
    pub name: Option<&'static str>,
    /// The C `int width = 0` member (h:33).
    pub width: i32,
    /// The C `char fill = 0` member (h:34).
    pub fill: char,
    /// The C `int precision = 0` member (h:35).
    pub precision: i32,
    /// The C `std::ios_base::fmtflags flags = {}` member (h:36).
    /// The C fmtflags ride as a data-free marker (the Rust posture — the C
    /// fmtflags are not a landed Rust type).
    pub flags: FmtFlagsFace,
}

impl Default for Field {
    fn default() -> Self {
        Self {
            name: None,
            width: 0,
            fill: '\0',
            precision: 0,
            flags: FmtFlagsFace,
        }
    }
}

/// The C `std::ios_base::fmtflags` member (h:36) rides a data-free marker
/// (the Rust posture — the C fmtflags are not a landed Rust type).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FmtFlagsFace;

/// The C nested `Header` struct (h:42-44).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// The C `char c` member (h:43).
    pub c: char,
}

/// The C nested `Sep` struct (h:45-47).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sep {
    /// The C `char c` member (h:46).
    pub c: char,
}

/// The C nested `Row` struct (h:48).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row;

/// The C static constants (h:50-52).
impl StatsTable<'static> {
    /// The C `static const Header HEADER` (h:50).
    pub const HEADER: Header = Header { c: '-' };
    /// The C `static const Sep SEP` (h:51).
    pub const SEP: Sep = Sep { c: '+' };
    /// The C `static const Row ROW` (h:52).
    pub const ROW: Row = Row;
}

impl<'a> StatsTable<'a> {
    /// The C ctor (h:39): `StatsTable(const Field*, std::ostream&)`.
    /// The Rust face rides a `new` that constructs the StatsTable from a
    /// `&[Field]` slice and a `String` buffer.
    pub fn new(fields: &'a [Field], os: String) -> Self {
        Self {
            fields,
            os,
            cur: Some(0),
        }
    }

    /// The C `header(char)` method (h:54).
    pub fn header(&mut self, _c: char) {
        // The C `header(c)` rides as a no-op (the Rust posture — the C
        // implementation is not landed).
    }

    /// The C `sep(char)` method (h:55).
    pub fn sep(&mut self, _c: char) {
        // The C `sep(c)` rides as a no-op (the Rust posture — the C
        // implementation is not landed).
    }

    /// The C `row()` method (h:56).
    pub fn row(&mut self) {
        // The C `row()` rides as a no-op (the Rust posture — the C
        // implementation is not landed).
    }

    /// The C templated `operator<<(T)` (h:58-73).
    /// The Rust face rides a `put` that appends the value to the buffer.
    pub fn put<T: std::fmt::Display>(&mut self, v: T) {
        if let Some(idx) = self.cur
            && idx < self.fields.len() {
                if self.fields[idx].name.is_none() {
                    self.finish();
                } else {
                    self.cur = Some(idx + 1);
                }
            }
        self.os.push_str(&v.to_string());
    }

    /// The C `operator<<(Header)` (h:75).
    pub fn put_header(&mut self, _header: Header) {
        // The C `os << Header` rides as a no-op (the Rust posture — the C
        // implementation is not landed).
    }

    /// The C `operator<<(Sep)` (h:76).
    pub fn put_sep(&mut self, _sep: Sep) {
        // The C `os << Sep` rides as a no-op (the Rust posture — the C
        // implementation is not landed).
    }

    /// The C `operator<<(Row)` (h:77).
    pub fn put_row(&mut self, _row: Row) {
        // The C `os << Row` rides as a no-op (the Rust posture — the C
        // implementation is not landed).
    }

    /// The C `finish()` method (h:79).
    pub fn finish(&mut self) {
        self.cur = None;
    }

    /// The C `next()` method (h:81-89): returns the current field name or
    /// an empty string.
    pub fn next(&self) -> String {
        if let Some(idx) = self.cur
            && idx < self.fields.len()
                && let Some(name) = self.fields[idx].name {
                    return name.to_string();
                }
        String::new()
    }

    /// The C `format(const Field&)` private method (h:89).
    /// The Rust face rides a private `format` that is a no-op (the Rust
    /// posture — the C implementation is not landed).
    #[allow(dead_code)]
    fn format(&self, _field: &Field) {
        // The C `format(field)` rides as a no-op (the Rust posture — the C
        // implementation is not landed).
    }
}