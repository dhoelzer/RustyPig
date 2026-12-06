//! The ips_options fleet campaign (row 19p opener, row 19q first body,
//! row 19r second body, row 19s third body, row 19t fourth body): port of
//! the 61-file ground src/ips_options/*.cc family. Row 19q lands the
//! FIRST body, ips_rem.cc (the smallest META body, 109 L); row 19r lands
//! ips_gid.cc (122 L) — the FIRST body that CONSUMES IpsInfo (gid_ctor ->
//! IpsOption::set_gid -> otn sigInfo write); row 19s lands ips_rev.cc
//! (122 L, the second of the four-way 122-L tie — rev_ctor ->
//! IpsOption::set_rev -> otn sigInfo.rev, the gid_ctor twin); row 19t
//! lands ips_sid.cc (122 L, the third of the tie — sid_ctor ->
//! IpsOption::set_sid -> otn sigInfo.sid).

pub mod ips_gid;
pub mod ips_rem;
pub mod ips_rev;
pub mod ips_sid;