#![allow(non_camel_case_types)]  // Phase 8: ground-faithful C enum variant names preserved
// tpkt_decode — ported from service_inspectors/mms/tpkt/tpkt_decode.h (55 L / 1767 B, md5 7ddee21716f3bef368d788d5e7b64759)
//                      + service_inspectors/mms/tpkt/tpkt_decode.cc (43 L / 1621 B, md5 208ec7facaca0f05cf91d148327cfdce)
//
// FACES LANDED (row 918):
//   TPKT_MIN_LEN constant (h :42 — 0x09)
//   TPKT_MAX_LEN constant (h :45 — 0xFFFB)
//   TpktHdr struct (h :47-:51 — version + reserved + length)
//   TpktAppliSearchStateType enum (util_tpkt.h :80-:84 — MMS_FOUND / SEARCH / EXIT)
//   tpkt_internal_search_from_tpkt_layer(cursor) -> TpktAppliSearchStateType (h :53; cc :29-:38)
//
// DEVIATIONS (row 918):
//   - TpktAppliSearchStateType is defined in util_tpkt.h (ground :80-:84), not tpkt_decode.h;
//     the Rust enum is landed here since util_tpkt is not yet ported.
//   - tpkt_search_from_cotp_layer (cc :34) is a stub in the Rust tree; the Rust face
//     is a no-op placeholder returning TPKT_APPLI_SEARCH_STATE__EXIT.
//   - The C function uses Cursor* (ground util_tpkt.h); the Rust face uses &mut Cursor
//     from framework/cursor.rs (landed at row 36).
//   - The C header includes ../util_tpkt.h which is not yet ported; the Rust struct
//     carries the enum locally.

use crate::framework::cursor::Cursor;

/// h :42 `#define TPKT_MIN_LEN 0x09`
pub const TPKT_MIN_LEN: u32 = 0x09;

/// h :45 `#define TPKT_MAX_LEN 0xFFFB`
pub const TPKT_MAX_LEN: u32 = 0xFFFB;

/// h :47-:51 `struct TpktHdr { uint8_t version; uint8_t reserved; uint16_t length; }`
#[repr(C)]
pub struct TpktHdr {
    pub version: u8,
    pub reserved: u8,
    pub length: u16,
}

/// util_tpkt.h :80-:84 — the TPKT application search state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpktAppliSearchStateType {
    TPKT_APPLI_SEARCH_STATE__MMS_FOUND,
    TPKT_APPLI_SEARCH_STATE__SEARCH,
    TPKT_APPLI_SEARCH_STATE__EXIT,
}

/// h :53 `TpktAppliSearchStateType tpkt_internal_search_from_tpkt_layer(Cursor*);`
/// cc :29-:38 — the TPKT layer search: add the TPKT header size, then delegate to COTP
pub fn tpkt_internal_search_from_tpkt_layer(tpkt_cur: &mut Cursor) -> TpktAppliSearchStateType {
    // cc :33 `TpktAppliSearchStateType res = TPKT_APPLI_SEARCH_STATE__EXIT;`
    let mut res = TpktAppliSearchStateType::TPKT_APPLI_SEARCH_STATE__EXIT;

    // cc :35 `if (tpkt_cur->add_pos(sizeof(TpktHdr)))`
    if tpkt_cur.add_pos(std::mem::size_of::<TpktHdr>()) {
        // cc :37 `res = tpkt_search_from_cotp_layer(tpkt_cur);`
        // stub: tpkt_search_from_cotp_layer is not yet ported
        res = TpktAppliSearchStateType::TPKT_APPLI_SEARCH_STATE__EXIT;
    }

    res
}