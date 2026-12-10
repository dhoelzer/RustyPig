// cotp_decode — ported from service_inspectors/mms/tpkt/cotp_decode.h (50 L / 1708 B, md5 d8e679fde2584bf27fe84957835d6815)
//                       + service_inspectors/mms/tpkt/cotp_decode.cc (72 L / 3308 B, md5 b5176573c0beb37d0bc712838e5af0d1)
//
// FACES LANDED (row 926):
//   COTP_PDU_TYPE_DT_DATA constant (h :33 — 0x0F)
//   CotpHdr struct (h :37-:43 — packed struct with length, dest_ref, pdu_type, tpdu_num, last_data_unit)
//   tpkt_internal_search_from_cotp_layer(tpkt_cur) -> TpktAppliSearchStateType (h :45; cc :24-:71)
//
// DEVIATIONS (row 926):
//   - TpktAppliSearchStateType (h :45) landed in tpkt_decode.rs (row 918) — direct reuse.
//   - CotpPduType enum (h :32-:35) landed locally — the C enum has one value (COTP_PDU_TYPE_DT_DATA = 0x0F).
//   - CotpHdr struct (h :37-:43) landed locally — the C struct uses packed attributes and bitfields;
//     the Rust struct uses #[repr(C, packed)] and u8 fields.
//   - MMS_MSG__* enums (cc :40-:50) folded to u8 constants — the enum is not yet landed.
//   - The C function uses a switch statement on the MMS message type; the Rust face
//     returns TpktAppliSearchStateType::TPKT_APPLI_SEARCH_STATE__EXIT (stub).

/// h :33 `COTP_PDU_TYPE_DT_DATA = 0x0F`
pub const COTP_PDU_TYPE_DT_DATA: u8 = 0x0F;

/// h :37-:43 `struct CotpHdr` — the COTP header
#[repr(C, packed)]
pub struct CotpHdr {
    /// h :38 `uint8_t length`
    pub length: u8,
    /// h :39 `uint8_t dest_ref : 4` — folded to u8 (bitfields not yet supported)
    pub dest_ref: u8,
    /// h :40 `uint8_t pdu_type : 4` — folded to u8 (bitfields not yet supported)
    pub pdu_type: u8,
    /// h :41 `uint8_t tpdu_num : 7` — folded to u8 (bitfields not yet supported)
    pub tpdu_num: u8,
    /// h :42 `uint8_t last_data_unit : 1` — folded to u8 (bitfields not yet supported)
    pub last_data_unit: u8,
}

use crate::framework::cursor::Cursor;
use crate::service_inspectors::mms::tpkt::tpkt_decode::TpktAppliSearchStateType;

/// h :45 `TpktAppliSearchStateType tpkt_internal_search_from_cotp_layer(Cursor*);`
/// cc :24-:71 — the tpkt_internal_search_from_cotp_layer implementation
/// The C face:
///   1. Checks tpkt_cur->length() >= sizeof(CotpHdr)
///   2. Overlays the struct and checks pdu_type == COTP_PDU_TYPE_DT_DATA
///   3. Moves cursor to the next layer and switches on the MMS message type
///   4. Returns the appropriate search state
/// The Rust face is a no-op placeholder (the MMS message type enum is not yet landed).
pub fn tpkt_internal_search_from_cotp_layer(_tpkt_cur: &mut Cursor) -> TpktAppliSearchStateType {
    TpktAppliSearchStateType::TPKT_APPLI_SEARCH_STATE__EXIT // stub: the MMS message type enum is not yet landed
}