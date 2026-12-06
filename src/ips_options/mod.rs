//! The ips_options fleet campaign (row 19p opener, row 19q first body,
//! row 19r second body): port of the 61-file ground src/ips_options/*.cc
//! family. Row 19q lands the FIRST body, ips_rem.cc (the smallest META
//! body, 109 L); row 19r lands ips_gid.cc (122 L) — the FIRST body that
//! CONSUMES IpsInfo (gid_ctor -> IpsOption::set_gid -> otn sigInfo write).

pub mod ips_gid;
pub mod ips_rem;