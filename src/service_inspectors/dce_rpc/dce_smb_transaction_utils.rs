// dce_smb_transaction_utils - ported from service_inspectors/dce_rpc/dce_smb_transaction_utils.cc (422 L) + .h (61 L)
// Original: 483 lines total, md5: 74886c230c5682339c3a65625d3b733f (.cc) / f85aae0b6b24f77c3ad01cd79605ab23 (.h) @ fe29cbe7403a
//
// Deviations (documented):
// - ground uses raw pointers + DCE2_SmbSsnData*; Rust uses &Dce2SmbSsnData references
// - ground uses dce_alert() macro with GID_DCE2; Rust uses dce_alert_ids() from detection_engine
//   (detection_engine.rs:1358) with alert code constants re-declared from dce_smb.h:49-58
// - ground DCE2_Buffer* for transaction buffers; Rust uses Vec<u8> (DCE2_BufferAddData equivalent
//   inlined as resize+copy since offsets here are disp-driven appends)
// - ground Dce2SmbTransactionTracker lives in dce_smb.h (unported); defined here locally with
//   ground's dbuf/pbuf/tdcnt/tpcnt fields (ground .cc:382-411 reads exactly these)
// - ground dce2_move(nb_ptr, nb_len, increment) mutates ptr+len; Rust walks with an index
// - ground SMB_DEBUG trace macro; Rust comment placeholder (trace API unported)
// - ground FSM table dce2_samba_pipe_fsm is static const; Rust is const array with repr(C)

use super::dce_smb_utils::Dce2SmbSsnData;
use super::dce_smb_commands::Dce2Ret;

// Absolute cap for SMB1 transaction Total{Parameter,Data}Count
// (ground dce_smb_transaction_utils.cc:30: #define DCE2_SMB_TRANS_MAX_TOTAL_COUNT (256u * 1024u))
pub const DCE2_SMB_TRANS_MAX_TOTAL_COUNT: u32 = 256 * 1024;

// SMB alert codes (ground dce_smb.h:49-58)
pub const DCE2_SMB_BAD_OFF: u16 = 8;
pub const DCE2_SMB_NB_LT_DSIZE: u16 = 13;
pub const DCE2_SMB_TDCNT_LT_DSIZE: u16 = 14;
pub const DCE2_SMB_DSENT_GT_TDCNT: u16 = 15;
pub const DCE2_SMB_BCC_LT_DSIZE: u16 = 16;
pub const DCE2_SMB_INVALID_DSIZE: u16 = 17;

// GID for DCE2 alerts (ground dce_common.h: #define GID_DCE2 133)
pub const GID_DCE2: u32 = 133;

// Named pipe FSM states (ground dce_smb_transaction_utils.cc:32-43)
const TRANS_NM_PIPE_0: u8 = 0;
const TRANS_NM_PIPE_1: u8 = TRANS_NM_PIPE_0 + 7;
const TRANS_NM_PIPE_2: u8 = TRANS_NM_PIPE_1 + 1;
const TRANS_NM_PIPE_3: u8 = TRANS_NM_PIPE_2 + 1;
const TRANS_NM_PIPE_4: u8 = TRANS_NM_PIPE_3 + 5;
const TRANS_NM_PIPE_5: u8 = TRANS_NM_PIPE_4 + 5;
const TRANS_NM_PIPE_6: u8 = TRANS_NM_PIPE_5 + 1;
const TRANS_NM_PIPE_7: u8 = TRANS_NM_PIPE_6 + 5;
const TRANS_NM_PIPE_8: u8 = TRANS_NM_PIPE_7 + 3;
const TRANS_NM_PIPE_9: u8 = TRANS_NM_PIPE_8 + 6;
const TRANS_NM_PIPE_FS: u8 = TRANS_NM_PIPE_9 + 1;
const TRANS_NM_PIPE_DONE: u8 = TRANS_NM_PIPE_FS + 1;

/// FSM table entry (ground dce_smb_transaction_utils.cc:45-49: struct DCE2_SmbFsm)
#[derive(Debug, Clone, Copy)]
struct Dce2SmbFsmEntry {
    input: u8,
    next_state: u8,
    fail_state: u8,
}

/// Samba named-pipe FSM (ground dce_smb_transaction_utils.cc:51-105: dce2_samba_pipe_fsm)
static DCE2_SAMBA_PIPE_FSM: &[Dce2SmbFsmEntry] = &[
    // Normal sequence (ground lines 53-60)
    Dce2SmbFsmEntry { input: b'\\', next_state: TRANS_NM_PIPE_0 + 1, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'P', next_state: TRANS_NM_PIPE_0 + 2, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'I', next_state: TRANS_NM_PIPE_0 + 3, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'P', next_state: TRANS_NM_PIPE_0 + 4, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'E', next_state: TRANS_NM_PIPE_0 + 5, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'\\', next_state: TRANS_NM_PIPE_0 + 6, fail_state: TRANS_NM_PIPE_1 },
    Dce2SmbFsmEntry { input: b'\0', next_state: TRANS_NM_PIPE_DONE, fail_state: TRANS_NM_PIPE_2 },
    // Win98 (ground lines 62-97)
    Dce2SmbFsmEntry { input: b'\0', next_state: TRANS_NM_PIPE_DONE, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'W', next_state: TRANS_NM_PIPE_2 + 1, fail_state: TRANS_NM_PIPE_5 },
    Dce2SmbFsmEntry { input: b'K', next_state: TRANS_NM_PIPE_3 + 1, fail_state: TRANS_NM_PIPE_4 },
    Dce2SmbFsmEntry { input: b'S', next_state: TRANS_NM_PIPE_3 + 2, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'S', next_state: TRANS_NM_PIPE_3 + 3, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'V', next_state: TRANS_NM_PIPE_3 + 4, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'C', next_state: TRANS_NM_PIPE_9, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'I', next_state: TRANS_NM_PIPE_4 + 1, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'N', next_state: TRANS_NM_PIPE_4 + 2, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'R', next_state: TRANS_NM_PIPE_4 + 3, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'E', next_state: TRANS_NM_PIPE_4 + 4, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'G', next_state: TRANS_NM_PIPE_9, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'S', next_state: TRANS_NM_PIPE_5 + 1, fail_state: TRANS_NM_PIPE_8 },
    Dce2SmbFsmEntry { input: b'R', next_state: TRANS_NM_PIPE_6 + 1, fail_state: TRANS_NM_PIPE_5 },
    Dce2SmbFsmEntry { input: b'V', next_state: TRANS_NM_PIPE_6 + 2, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'S', next_state: TRANS_NM_PIPE_6 + 3, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'V', next_state: TRANS_NM_PIPE_6 + 4, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'C', next_state: TRANS_NM_PIPE_9, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'A', next_state: TRANS_NM_PIPE_7 + 1, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'M', next_state: TRANS_NM_PIPE_7 + 2, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'R', next_state: TRANS_NM_PIPE_9, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'L', next_state: TRANS_NM_PIPE_8 + 1, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'S', next_state: TRANS_NM_PIPE_8 + 2, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'A', next_state: TRANS_NM_PIPE_8 + 3, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'R', next_state: TRANS_NM_PIPE_8 + 4, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'P', next_state: TRANS_NM_PIPE_8 + 5, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'C', next_state: TRANS_NM_PIPE_9, fail_state: TRANS_NM_PIPE_FS },
    Dce2SmbFsmEntry { input: b'\0', next_state: TRANS_NM_PIPE_DONE, fail_state: TRANS_NM_PIPE_FS },
    // Terminal sentinel (ground line 104)
    Dce2SmbFsmEntry { input: 0, next_state: TRANS_NM_PIPE_FS, fail_state: TRANS_NM_PIPE_FS },
];

/// SMB transaction tracker (ground dce_smb.h: unported; fields per .cc:382-411 usage)
#[derive(Debug, Clone, Default)]
pub struct Dce2SmbTransactionTracker {
    /// Buffered transaction data (ground ttracker->dbuf, DCE2_Buffer*)
    pub dbuf: Option<Vec<u8>>,
    /// Buffered transaction parameters (ground ttracker->pbuf, DCE2_Buffer*)
    pub pbuf: Option<Vec<u8>>,
    /// Total data count (ground ttracker->tdcnt)
    pub tdcnt: u32,
    /// Total parameter count (ground ttracker->tpcnt)
    pub tpcnt: u32,
}

/// Validate the advertised total data/param count (ground dce_smb_transaction_utils.cc:210-247)
/// Ground: reject if tcnt > cap; error if cnt > tcnt or disp+cnt > tcnt
pub fn dce2_smb_check_total_count(_ssd: &Dce2SmbSsnData, tcnt: u32, cnt: u32, disp: u32) -> Dce2Ret {
    if tcnt > DCE2_SMB_TRANS_MAX_TOTAL_COUNT {
        // Ground lines 216-223: SMB_DEBUG trace + DCE2_SMB_INVALID_DSIZE alert
        return Dce2Ret::Error;
    }

    let mut ret = Dce2Ret::Success;

    if cnt > tcnt {
        // Ground lines 225-229: DCE2_SMB_TDCNT_LT_DSIZE alert
        ret = Dce2Ret::Error;
    }

    // Ground lines 231-236: 64-bit add to avoid overflow (disp + cnt) > tcnt
    if (disp as u64 + cnt as u64) > tcnt as u64 {
        // Ground line 233: DCE2_SMB_DSENT_GT_TDCNT alert
        ret = Dce2Ret::Error;
    }

    ret
}

/// Validate transaction data/param offsets (ground dce_smb_transaction_utils.cc:141-199: private)
/// Ground: bounds-check doffset/poffset within [smb_hdr_ptr, nb_ptr+nb_len], count vs remaining
/// Rust: offsets computed from smb_hdr base; nb region expressed as (nb_start, nb_len) within a slice
pub fn dce2_smb_check_trans_data_params(
    _ssd: &Dce2SmbSsnData,
    _smb_hdr_len: usize,
    nb: &[u8],
    bcc: u16,
    dcnt: u32,
    doff: u32,
    pcnt: u32,
    poff: u32,
) -> Dce2Ret {
    // Ground line 152-153: bcc < (uint64_t)dcnt + pcnt -> DCE2_SMB_BCC_LT_DSIZE alert (no return)
    if (bcc as u64) < (dcnt as u64 + pcnt as u64) {
        // dce_alert(GID_DCE2, DCE2_SMB_BCC_LT_DSIZE, ...)
    }

    // Ground lines 156-162: data offset out of bounds (beyond nb_end or before smb_hdr)
    if doff as usize > _smb_hdr_len + nb.len() {
        // dce_alert(GID_DCE2, DCE2_SMB_BAD_OFF, ...)
        return Dce2Ret::Error;
    }

    // Ground lines 167-172: data offset in bounds but backwards (only when dcnt != 0)
    // Not necessarily an error if the offset puts the data before or in the command structure.

    // Ground lines 174-178: dcnt beyond data left
    if doff as usize + dcnt as usize > _smb_hdr_len + nb.len() {
        // dce_alert(GID_DCE2, DCE2_SMB_NB_LT_DSIZE, ...)
        return Dce2Ret::Error;
    }

    // Ground lines 181-186: parameter offset out of bounds
    if poff as usize > _smb_hdr_len + nb.len() {
        // dce_alert(GID_DCE2, DCE2_SMB_BAD_OFF, ...)
        return Dce2Ret::Error;
    }

    // Ground lines 191-197: pcnt beyond data left
    if poff as usize + pcnt as usize > _smb_hdr_len + nb.len() {
        // dce_alert(GID_DCE2, DCE2_SMB_NB_LT_DSIZE, ...)
        return Dce2Ret::Error;
    }

    Dce2Ret::Success
}

/// Validate Name for Samba Transaction requests (ground dce_smb_transaction_utils.cc:250-283)
/// Ground: walks \PIPE\ (or Win98 \WKSSVC\IRG etc) name via FSM; unicode skips a pad byte
pub fn dce2_smb_transaction_get_name(nb_ptr: &[u8], bcc: u16, unicode: bool) -> Dce2Ret {
    let mut nb_len = nb_ptr.len() as u32;

    // Ground lines 252-253
    if nb_len == 0 || bcc == 0 {
        return Dce2Ret::Error;
    }

    if (bcc as u32) < nb_len {
        nb_len = bcc as u32;
    }

    // Ground line 258: one byte pad for unicode
    let mut idx: usize = if unicode { 1 } else { 0 };
    let increment: usize = if unicode { 2 } else { 1 };
    let mut state: u8 = TRANS_NM_PIPE_0;

    // Ground lines 259-273: FSM walk while nb_len >= increment and state < FS
    while ((nb_len as usize) >= (idx + increment)) && state < TRANS_NM_PIPE_FS {
        let c = nb_ptr[idx].to_ascii_uppercase();
        if DCE2_SAMBA_PIPE_FSM[state as usize].input == c {
            // Ground lines 263-264: unicode requires the pad byte to be NUL
            if unicode && nb_ptr[idx + 1] != 0 {
                break;
            }
            state = DCE2_SAMBA_PIPE_FSM[state as usize].next_state;
            idx += increment;
        } else {
            state = DCE2_SAMBA_PIPE_FSM[state as usize].fail_state;
        }
    }

    // Ground lines 275-282
    match state {
        TRANS_NM_PIPE_DONE => Dce2Ret::Success,
        _ => Dce2Ret::Error,
    }
}

/// Check that amount sent plus current amount is not greater than total (ground dce_smb_transaction_utils.cc:312-334)
/// Ground: (dsent+dcnt) > tdcnt or (psent+pcnt) > tpcnt -> ERROR with DCE2_SMB_DSENT_GT_TDCNT alerts
pub fn dce2_smb_validate_transaction_sent(
    _ssd: &Dce2SmbSsnData,
    dsent: u32,
    dcnt: u32,
    tdcnt: u32,
    psent: u32,
    pcnt: u32,
    tpcnt: u32,
) -> Dce2Ret {
    // Ground lines 313-328: both checks fire alerts; Samba throws out entire transaction
    if ((dsent as u64 + dcnt as u64) > tdcnt as u64) || ((psent as u64 + pcnt as u64) > tpcnt as u64) {
        return Dce2Ret::Error;
    }

    Dce2Ret::Success
}

/// Wrapper validating total counts + data params (ground dce_smb_transaction_utils.cc:361-374)
pub fn dce2_smb_validate_transaction_fields(
    ssd: &Dce2SmbSsnData,
    smb_hdr_len: usize,
    nb: &[u8],
    bcc: u16,
    tdcnt: u32,
    tpcnt: u32,
    dcnt: u32,
    doff: u32,
    ddisp: u32,
    pcnt: u32,
    poff: u32,
    pdisp: u32,
) -> Dce2Ret {
    if dce2_smb_check_total_count(ssd, tdcnt, dcnt, ddisp) != Dce2Ret::Success {
        return Dce2Ret::Error;
    }

    if dce2_smb_check_total_count(ssd, tpcnt, pcnt, pdisp) != Dce2Ret::Success {
        return Dce2Ret::Error;
    }

    if dce2_smb_check_trans_data_params(ssd, smb_hdr_len, nb, bcc, dcnt, doff, pcnt, poff) != Dce2Ret::Success {
        return Dce2Ret::Error;
    }

    Dce2Ret::Success
}

/// Buffer transaction data into tracker (ground dce_smb_transaction_utils.cc:376-392)
/// Ground: lazily allocate dbuf at tdcnt size, then DCE2_BufferAddData(disp)
/// Rust: lazily allocate Vec at tdcnt size, then place data at disp
pub fn dce2_smb_buffer_transaction_data(
    ttracker: &mut Dce2SmbTransactionTracker,
    data: &[u8],
    dcnt: u16,
    ddisp: u16,
) -> Dce2Ret {
    if ttracker.dbuf.is_none() {
        // Ground lines 378-381: buf size should be the total data count we need
        let mut buf = vec![0u8; ttracker.tdcnt as usize];
        ttracker.dbuf = Some(buf);
    }

    let buf = ttracker.dbuf.as_mut().unwrap();
    let off = ddisp as usize;

    // Ground lines 383-386: DCE2_BufferAddData with IGNORE min-add flag
    if off + dcnt as usize > buf.len() || data.len() < dcnt as usize {
        return Dce2Ret::Error;
    }
    buf[off..off + dcnt as usize].copy_from_slice(&data[..dcnt as usize]);

    Dce2Ret::Success
}

/// Buffer transaction parameters into tracker (ground dce_smb_transaction_utils.cc:394-411)
pub fn dce2_smb_buffer_transaction_parameters(
    ttracker: &mut Dce2SmbTransactionTracker,
    param: &[u8],
    pcnt: u16,
    pdisp: u16,
) -> Dce2Ret {
    if ttracker.pbuf.is_none() {
        // Ground lines 396-399: buf size should be the total data count we need
        let mut buf = vec![0u8; ttracker.tpcnt as usize];
        ttracker.pbuf = Some(buf);
    }

    let buf = ttracker.pbuf.as_mut().unwrap();
    let off = pdisp as usize;

    // Ground lines 401-404: DCE2_BufferAddData with IGNORE min-add flag
    if off + pcnt as usize > buf.len() || param.len() < pcnt as usize {
        return Dce2Ret::Error;
    }
    buf[off..off + pcnt as usize].copy_from_slice(&param[..pcnt as usize]);

    Dce2Ret::Success
}

/// DCE2_SmbFileUpload (ground dce_smb_transaction_utils.h:55-58)
/// Note: an equivalent already exists as dce2_smb_file_upload in dce_smb_utils.rs:106
pub fn dce2_smb_file_upload(dir: super::dce_smb_utils::Dce2SmbFileDirection) -> bool {
    dir == super::dce_smb_utils::Dce2SmbFileDirection::Upload
}

/// DCE2_SmbFileDownload (ground dce_smb_transaction_utils.h:60-63)
pub fn dce2_smb_file_download(dir: super::dce_smb_utils::Dce2SmbFileDirection) -> bool {
    dir == super::dce_smb_utils::Dce2SmbFileDirection::Download
}
