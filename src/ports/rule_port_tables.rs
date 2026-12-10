// rule_port_tables — row 932: the ground faces were already landed inside
// src/ports/port_table.rs (PortProto at port_table.rs:75, RulePortTables at
// port_table.rs:111, PortTablesNew folded into RulePortTables::new at
// port_table.rs:123). This module re-exports those landed faces so the
// ground module path ports/rule_port_tables.{h,cc} has a canonical Rust home.
//
// FACES RE-EXPORTED (row 932):
//   PortProto (h :28-:37 — landed at port_table.rs:75-:107)
//   RulePortTables (h :39-:48 — landed at port_table.rs:111-:140)
//   PortTablesNew (h :50, cc :62-:70 — landed as RulePortTables::new, port_table.rs:123)
//
// DEVIATIONS (row 932):
//   - PortTablesFree (h :51, cc :72-:79) not landed — Rust ownership drops the
//     struct and its Rc<RefCell<PortObject>> handles automatically; an explicit
//     free function would be a no-op and is documented in KNOWN DEVIATIONS.md.

pub use crate::ports::port_table::{PortProto, RulePortTables};

/// h :50 `RulePortTables* PortTablesNew();` — the C constructor;
/// landed as RulePortTables::new (port_table.rs:123), re-exported here.
pub fn port_tables_new() -> RulePortTables {
    RulePortTables::new()
}