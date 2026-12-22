// ssl_curse — ported from service_inspectors/wizard/ssl_curse.h (53 L / 1861 B,
// md5 c531c42853d417ef0274a475af2794a8) + ssl_curse.cc (299 L / 10074 B,
// md5 7165c58e81f5a65c2640f4619d324c0b).
//
// SSL curse helps determine if the traffic being processed is SSL
// (ground ssl_curse.h:24).
//
// DEVIATIONS (row 509+ provisional — orchestrator assigns final numbers):
//   - curse_book.h:77 declares ssl_v2_curse as a static CurseBook member; the
//     CurseBook face is pinned by row 947's curse_book.rs (off-limits to edit
//     here), so the algorithm lands as the module-level free function
//     `ssl_v2_curse` with the same (data, len, tracker) shape.
//   - Ground signature takes CurseTracker* (curse_book.h:35-44 — a bundle of
//     six per-protocol trackers incl. the unported opcua/socks/mms ones);
//     the port narrows the parameter to &mut SslTracker — the only tracker
//     field the algorithm touches (ssl_curse.cc:41). Cite-only seam for the
//     unported trackers.

/// Port of `enum SSL_State` (ground: ssl_curse.h:26-41) — explicit
/// discriminants mirror the ground numbering exactly; the ground Catch2
/// spec casts integers to SSL_State (ssl_curse.cc:216, :275).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum SslState {
    Byte0LenMsb = 0,      // SSL_STATE__BYTE_0_LEN_MSB (h:28)
    Byte1LenLsb = 1,      // SSL_STATE__BYTE_1_LEN_LSB (h:29)
    Byte2ClientHello = 2, // SSL_STATE__BYTE_2_CLIENT_HELLO (h:30)
    Byte3MaxMinorVer = 3, // SSL_STATE__BYTE_3_MAX_MINOR_VER (h:31)
    Byte4V3Major = 4,     // SSL_STATE__BYTE_4_V3_MAJOR (h:32)
    Byte5SpecsLenMsb = 5, // SSL_STATE__BYTE_5_SPECS_LEN_MSB (h:33)
    Byte6SpecsLenLsb = 6, // SSL_STATE__BYTE_6_SPECS_LEN_LSB (h:34)
    Byte7SsnidLenMsb = 7, // SSL_STATE__BYTE_7_SSNID_LEN_MSB (h:35)
    Byte8SsnidLenLsb = 8, // SSL_STATE__BYTE_8_SSNID_LEN_LSB (h:36)
    Byte9ChlngLenMsb = 9, // SSL_STATE__BYTE_9_CHLNG_LEN_MSB (h:37)
    Byte10ChlngLenLsb = 10, // SSL_STATE__BYTE_10_CHLNG_LEN_LSB (h:38)
    SslFound = 11,        // SSL_STATE__SSL_FOUND (h:39)
    SslNotFound = 12,     // SSL_STATE__SSL_NOT_FOUND (h:40)
}

/// Port of `class SslTracker` (ground: ssl_curse.h:43-51) — field names,
/// order and defaults verbatim. C `unsigned` == u32 on the ground platform.
#[derive(Clone, Copy, Debug)]
pub struct SslTracker {
    pub state: SslState,   // h:46 `SSL_State state = SSL_STATE__BYTE_0_LEN_MSB`
    pub total_len: u32,    // h:47 `unsigned total_len = 0`
    pub ssnid_len: u32,    // h:48 `unsigned ssnid_len = 0`
    pub specs_len: u32,    // h:49 `unsigned specs_len = 0`
    pub chlng_len: u32,    // h:50 `unsigned chlng_len = 0`
}

impl Default for SslTracker {
    fn default() -> Self {
        Self {
            state: SslState::Byte0LenMsb,
            total_len: 0,
            ssnid_len: 0,
            specs_len: 0,
            chlng_len: 0,
        }
    }
}

impl SslTracker {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Port of `namespace SSL_Const` (ground: ssl_curse.cc:30-37) — values verbatim.
pub mod ssl_const {
    pub const HDR_LEN: u8 = 9;                   // cc:32
    pub const SSLV2_MSB_SET: u8 = 0x80;          // cc:33
    pub const CLIENT_HELLO: u8 = 0x01;           // cc:34
    pub const SSLV3_MAJOR_VER: u8 = 0x03;        // cc:35
    pub const SSLV3_MAX_MINOR_VER: u8 = 0x03;    // cc:36
}

/// Port of `CurseBook::ssl_v2_curse` (ground: ssl_curse.cc:39-175; declared
/// curse_book.h:77 — see deviation note above). Byte-at-a-time SSLv2 client
/// hello detection.
///
/// Overflow note: every subtraction in the ground (cc:75, :127, :146) is
/// guarded by a preceding `<` rejection (cc:68, :120, :139), so the
/// non-underflow precondition carries over verbatim; plain Rust `-` is used.
pub fn ssl_v2_curse(data: &[u8], tracker: &mut SslTracker) -> bool {
    // cc:41 `SslTracker& ssl = tracker->ssl;`
    let ssl = tracker;

    // cc:43-46
    if ssl.state == SslState::SslNotFound {
        return false;
    } else if ssl.state == SslState::SslFound {
        return true;
    }

    // cc:48-172 — for ( unsigned i = 0; i < len; ++i )
    for &val in data.iter() {
        // cc:52-171 — switch ( ssl.state )
        match ssl.state {
            // cc:54-64
            SslState::Byte0LenMsb => {
                if (val & ssl_const::SSLV2_MSB_SET) == 0 {
                    ssl.state = SslState::SslNotFound;
                    return false;
                }
                // cc:62 — (val & ~0x80) << 8 (C int promotion; <= 0x7F00)
                ssl.total_len = ((val & !ssl_const::SSLV2_MSB_SET) as u32) << 8;
                ssl.state = SslState::Byte1LenLsb;
            }

            // cc:66-77
            SslState::Byte1LenLsb => {
                ssl.total_len |= val as u32;
                if ssl.total_len < ssl_const::HDR_LEN as u32 {
                    ssl.state = SslState::SslNotFound;
                    return false;
                }
                // cc:75 — guarded by cc:68 above
                ssl.total_len -= ssl_const::HDR_LEN as u32;
                ssl.state = SslState::Byte2ClientHello;
            }

            // cc:79-88
            SslState::Byte2ClientHello => {
                if val != ssl_const::CLIENT_HELLO {
                    ssl.state = SslState::SslNotFound;
                    return false;
                }
                ssl.state = SslState::Byte3MaxMinorVer;
            }

            // cc:90-99
            SslState::Byte3MaxMinorVer => {
                if val > ssl_const::SSLV3_MAX_MINOR_VER {
                    ssl.state = SslState::SslNotFound;
                    return false;
                }
                ssl.state = SslState::Byte4V3Major;
            }

            // cc:101-110
            SslState::Byte4V3Major => {
                if val > ssl_const::SSLV3_MAJOR_VER {
                    ssl.state = SslState::SslNotFound;
                    return false;
                }
                ssl.state = SslState::Byte5SpecsLenMsb;
            }

            // cc:112-115
            SslState::Byte5SpecsLenMsb => {
                ssl.specs_len = (val as u32) << 8;
                ssl.state = SslState::Byte6SpecsLenLsb;
            }

            // cc:117-129
            SslState::Byte6SpecsLenLsb => {
                ssl.specs_len |= val as u32;
                if ssl.total_len < ssl.specs_len {
                    ssl.state = SslState::SslNotFound;
                    return false;
                }
                // cc:127 — guarded by cc:120 above
                ssl.total_len -= ssl.specs_len;
                ssl.state = SslState::Byte7SsnidLenMsb;
            }

            // cc:131-134
            SslState::Byte7SsnidLenMsb => {
                ssl.ssnid_len = (val as u32) << 8;
                ssl.state = SslState::Byte8SsnidLenLsb;
            }

            // cc:136-148
            SslState::Byte8SsnidLenLsb => {
                ssl.ssnid_len |= val as u32;
                if ssl.total_len < ssl.ssnid_len {
                    ssl.state = SslState::SslNotFound;
                    return false;
                }
                // cc:146 — guarded by cc:139 above
                ssl.total_len -= ssl.ssnid_len;
                ssl.state = SslState::Byte9ChlngLenMsb;
            }

            // cc:150-153
            SslState::Byte9ChlngLenMsb => {
                ssl.chlng_len = (val as u32) << 8;
                ssl.state = SslState::Byte10ChlngLenLsb;
            }

            // cc:155-167
            SslState::Byte10ChlngLenLsb => {
                ssl.chlng_len |= val as u32;
                if ssl.total_len < ssl.chlng_len {
                    ssl.state = SslState::SslNotFound;
                    return false;
                }
                ssl.state = SslState::SslFound;
                return true;
            }

            // cc:169-171 — default: return false; (Found/NotFound return
            // earlier at cc:43-46, so this arm is the ground's safety net
            // and also makes the match exhaustive)
            SslState::SslFound | SslState::SslNotFound => return false,
        }
    }

    // cc:174
    false
}