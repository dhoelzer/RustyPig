//! Port of snort3 framework/ips_info.h (47 L, md5
//! ed747e6764238089854f131b3a1d4314) — the IpsInfo carrier the row-19p
//! seam deferred ("the IpsInfo carrier stays deferred with the first body
//! that actually consumes it", ips_rem.rs :19-:21). Row 19r lands it:
//! ips_gid.cc's gid_ctor (cc:82-:87) is the FIRST body that CONSUMES
//! IpsInfo — it casts the module and calls IpsOption::set_gid(info, gid),
//! which writes info.otn->sigInfo.gid (framework/ips_option.cc :140-:141).
//!
//! GROUND (framework/ips_info.h :33-:44):
//!   struct IpsInfo
//!   {
//!   public:
//!       IpsInfo(OptTreeNode* o, snort::SnortConfig* s) { otn = o; sc = s; }
//!   private:
//!       friend class snort::IpsOption;
//!       OptTreeNode* otn;
//!       snort::SnortConfig* sc;
//!   };
//!
//! DEVIATIONS (row 19r):
//! * the raw OptTreeNode* / SnortConfig* pointers ride the landed owned
//!   handle faces: otn -> OtnHandle = Rc<RefCell<OptTreeNode>> (treenodes.rs
//!   :421), sc -> Option<SnortConfig> (the never-read-in-this-row sc seat,
//!   carried so the carrier is whole). The ground otn/sc are written ONCE
//!   by the ctor and read through the IpsOption friend only; the Rc/Option
//!   seats carry that read-only posture honestly.
//! * the `friend class snort::IpsOption` write privilege rides the pub
//!   otn/sc fields (Rust has no friend; the ONLY writer is
//!   IpsOption::set_gid in framework/ips_option.rs, twin-pinned).
//!
//! The SnortConfig seat is a forward-declared pointer in the ground (the
//! `snort::SnortConfig;` fwd at :23); the repo's landed SnortConfig home
//! is main/snort_configp.rs :379 (the five detection/*.rs cite precedent).

use crate::detection::treenodes::OtnHandle;
use crate::main::snort_configp::SnortConfig;

/// framework/ips_info.h :33-:44 `struct IpsInfo` — the per-instantiation
/// carrier the option ctor reads (the otn write seat) and the sc context.
/// The ground ctor (ips_info.h :36-:37) takes (OptTreeNode*, SnortConfig*);
/// the Rust face takes the owned handle + the Option sc seat. (No
/// derive(Debug): the ground SnortConfig does not carry a Debug face.)
pub struct IpsInfo {
    /// ips_info.h :42 `OptTreeNode* otn;` — the option-write seat
    /// (IpsOption::set_gid/set_sid/set_rev/set_target write through it).
    pub otn: OtnHandle,
    /// ips_info.h :43 `snort::SnortConfig* sc;` — the config context;
    /// NEVER read by the row-19r bodies (gid_ctor touches otn only), so
    /// it rides the Option seat (the never-into-a-never-read rule).
    pub sc: Option<SnortConfig>,
}

impl IpsInfo {
    /// ips_info.h :36-:37 `IpsInfo(OptTreeNode* o, snort::SnortConfig* s)
    /// { otn = o; sc = s; }` — the ground ctor; the Rust face takes the
    /// owned otn handle and the Option sc seat (the never-read face).
    pub fn new(otn: OtnHandle, sc: Option<SnortConfig>) -> IpsInfo {
        IpsInfo { otn, sc }
    }
}