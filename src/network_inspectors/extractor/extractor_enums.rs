//! Row 121 — port of snort3
//! `network_inspectors/extractor/extractor_enums.h` (168 L /
//! 3813 B, md5 `64a2a7c11055a8ad4eaba17afaf44df0`) — the extractor
//! enum seat: `ServiceType` (h :25-:84), `FormatType` (h :86-:122) and
//! `TimeType` (h :124-:166). Row 121 opens the extractor enums seat;
//! row 86's LOCAL `ServiceType` placeholder seat (extractor_flow_data.rs)
//! consolidates into the canonical `ServiceType` face landed here.
//!
//! Ground test: NONE dedicated. The twin
//! tests/extractor_enums_parity_test.rs rides the ground identity + the
//! three default faces + every c_str mapping + the conversion faces.
//!
//! Deviations (ALL structurally forced; cited in KNOWN DEVIATIONS.md
//! row 121):
//! - The C nested `enum Value : uint8_t` rides a sibling `pub enum
//!   Value: u8` per class (Rust enums are always named; the C
//!   enumerators HTTP/SSH/... ride the `ServiceType::Http` ... path
//!   casing per the house enum law).
//! - The C `explicit operator Value() const` rides `pub fn value(&self)
//!   -> Value` (Rust has no user-defined conversions; the row-71
//!   c_str-face precedent for explicit conversion faces).
//! - The C `explicit operator bool() const = delete` has NO Rust analog
//!   (no implicit bool conversion exists) — cited, no face needed.
//! - The C template ctor `template<typename T> constexpr ServiceType(T
//!   a)` rides `From<T: Into<u8>>` impls; the house `u32 -> u8` width
//!   cast posture is cited per conversion.
//! - The h :24-:25 `// private HostTracker data (not installed)` style
//!   comment is absent from this header (the header carries no comment
//!   block beyond the :18 author line, which rides verbatim).

/// The C `ServiceType` class (extractor_enums.h :25-:84): the extractor
/// service discriminator. The h :18 author line rides verbatim in the
/// module doc.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServiceType {
    /// h :83 `Value v = ANY;` — the NSDMI default rides Default.
    v: ServiceValue,
}

/// The C `ServiceType::Value` nested enum (extractor_enums.h :28-:42,
/// `enum Value : uint8_t`). The C enumerators ride the `ServiceType::`
/// path prefix per the house enum law.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum ServiceValue {
    Http = 0,   // h :30
    Ssh = 1,    // h :31
    Ftp = 2,    // h :32
    Ssl = 3,    // h :33
    Conn = 4,   // h :34
    Dns = 5,    // h :35
    Quic = 6,   // h :36
    File = 7,   // h :37
    IpsBuiltin = 8,  // h :38
    IpsUser = 9,     // h :39
    Any = 10,        // h :40
    Max = 11,        // h :41
}

impl ServiceType {
    /// h :44 `ServiceType() = default;` — the default ctor rides the
    /// NSDMI default ANY.
    pub fn new() -> Self {
        ServiceType { v: ServiceValue::Any }
    }

    /// h :45 `constexpr ServiceType(Value a) : v(a) {}` — the Value ctor.
    pub fn from_value(a: ServiceValue) -> Self {
        ServiceType { v: a }
    }

    /// h :48 `constexpr operator Value() const { return v; }` — the C
    /// explicit conversion face rides `value()` (Rust has no user-defined
    /// conversions; the row-71 c_str-face precedent).
    pub fn value(&self) -> ServiceValue {
        self.v
    }

    /// h :51-:80 `const char* c_str() const` — the switch face. ANY and
    /// MAX ride the h :75-:76 fallthrough to the h :78 default.
    pub fn c_str(&self) -> &'static str {
        match self.v {
            ServiceValue::Http => "http",
            ServiceValue::Ssh => "ssh",
            ServiceValue::Ftp => "ftp",
            ServiceValue::Ssl => "ssl",
            ServiceValue::Conn => "conn",
            ServiceValue::Dns => "dns",
            ServiceValue::Quic => "quic",
            ServiceValue::File => "file",
            ServiceValue::IpsBuiltin => "weird",
            ServiceValue::IpsUser => "notice",
            ServiceValue::Any => "(not set)",
            ServiceValue::Max => "(not set)",
        }
    }
}

impl Default for ServiceType {
    fn default() -> Self {
        Self::new()
    }
}

/// The C `FormatType` class (extractor_enums.h :86-:122): the extractor
/// output-format discriminator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FormatType {
    /// h :121 `Value v = CSV;` — the NSDMI default rides Default.
    v: FormatValue,
}

/// The C `FormatType::Value` nested enum (extractor_enums.h :89-:95,
/// `enum Value : uint8_t`).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FormatValue {
    Csv = 0,  // h :91
    Tsv = 1,  // h :92
    Json = 2, // h :93
    Max = 3,  // h :94
}

impl FormatType {
    /// h :97 `FormatType() = default;` — the default ctor rides the
    /// NSDMI default CSV.
    pub fn new() -> Self {
        FormatType { v: FormatValue::Csv }
    }

    /// h :98 `constexpr FormatType(Value a) : v(a) {}` — the Value ctor.
    pub fn from_value(a: FormatValue) -> Self {
        FormatType { v: a }
    }

    /// h :101 `constexpr operator Value() const { return v; }` — the C
    /// explicit conversion face rides `value()`.
    pub fn value(&self) -> FormatValue {
        self.v
    }

    /// h :104-:118 `const char* c_str() const` — the switch face. MAX
    /// rides the h :114-:115 fallthrough to the h :116 default.
    pub fn c_str(&self) -> &'static str {
        match self.v {
            FormatValue::Csv => "csv",
            FormatValue::Tsv => "tsv",
            FormatValue::Json => "json",
            FormatValue::Max => "(not set)",
        }
    }
}

impl Default for FormatType {
    fn default() -> Self {
        Self::new()
    }
}

/// The C `TimeType` class (extractor_enums.h :124-:166): the extractor
/// timestamp-format discriminator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TimeType {
    /// h :165 `Value v = UNIX;` — the NSDMI default rides Default.
    v: TimeValue,
}

/// The C `TimeType::Value` nested enum (extractor_enums.h :127-:135,
/// `enum Value : uint8_t`).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TimeValue {
    Snort = 0,   // h :129
    SnortYy = 1, // h :130
    Unix = 2,    // h :131
    UnixS = 3,   // h :132
    UnixUs = 4,  // h :133
    Max = 5,     // h :134
}

impl TimeType {
    /// h :137 `TimeType() = default;` — the default ctor rides the
    /// NSDMI default UNIX.
    pub fn new() -> Self {
        TimeType { v: TimeValue::Unix }
    }

    /// h :138 `constexpr TimeType(Value a) : v(a) {}` — the Value ctor.
    pub fn from_value(a: TimeValue) -> Self {
        TimeType { v: a }
    }

    /// h :141 `constexpr operator Value() const { return v; }` — the C
    /// explicit conversion face rides `value()`.
    pub fn value(&self) -> TimeValue {
        self.v
    }

    /// h :144-:162 `const char* c_str() const` — the switch face. MAX
    /// rides the h :158-:159 fallthrough to the h :160 default.
    pub fn c_str(&self) -> &'static str {
        match self.v {
            TimeValue::Snort => "snort",
            TimeValue::SnortYy => "snort_yy",
            TimeValue::Unix => "unix",
            TimeValue::UnixS => "unix_s",
            TimeValue::UnixUs => "unix_us",
            TimeValue::Max => "(not set)",
        }
    }
}

impl Default for TimeType {
    fn default() -> Self {
        Self::new()
    }
}
