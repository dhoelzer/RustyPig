// mms_decode — ported from service_inspectors/mms/mms_decode.h (44 L / 1614 B, md5 8220d1db6c8a20fc3c2597bdc959f003)
//                       + service_inspectors/mms/mms_decode.cc (72 L / 2716 B, md5 024fd50e235b898b62a7b4e5f7292ba6)
//
// FACES LANDED (row 923):
//   MMS_MIN_LEN constant (h :39 — 3)
//   mms_decode(p, mmsfd) -> bool (h :41; cc :37-:71)
//
// DEVIATIONS (row 923):
//   - snort::Packet* (h :41) folded to *mut c_void — the packet is not yet ported;
//     the C face accesses p->dsize and p->data which are stubs.
//   - MmsFlowData* (h :41) folded to *mut c_void — the flow data is not yet ported;
//     the C face calls mmsfd->get_mms_offset() which is stubs.
//   - MMS_MSG__* enums (cc :44-:56) folded to u8 constants — the enum is not yet landed.
//   - The C function uses a switch statement on the MMS message type; the Rust face
//     is a no-op placeholder returning false (the packet and flow data are stubs).

/// h :39 `#define MMS_MIN_LEN 3`
pub const MMS_MIN_LEN: u32 = 3;

/// h :41 `bool mms_decode(snort::Packet*, MmsFlowData* mmsfd);`
/// cc :37-:71 — the mms_decode implementation
/// The C face:
///   1. Checks p->dsize < MMS_MIN_LEN
///   2. Switches on the MMS message type at p->data + mmsfd->get_mms_offset()
///   3. Returns true for known message types, false otherwise
/// The Rust face is a no-op placeholder (the packet and flow data are stubs).
pub fn mms_decode(_p: *mut std::os::raw::c_void, _mmsfd: *mut std::os::raw::c_void) -> bool {
    false // stub: the packet and flow data are stubs
}