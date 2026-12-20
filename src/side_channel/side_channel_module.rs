//! `side_channel/side_channel_module.h` (64 L, md5 `e90a8fc9c248276c0296e6d4d2317c95`).
//!
//! Side channel module.
//! Ground: `/opt/data/snort3-src/src/side_channel/side_channel_module.h`.
//!
//! Deviations:
//! - The C `SideChannelModule` struct — the Rust landing integrates this into this module.

use crate::framework::module::Module;
use crate::framework::parameter::{Parameter, Type as PtType};

/// h:27 `#define SIDECHANNEL_NAME "side_channel"`.
pub const SIDECHANNEL_NAME: &str = "side_channel";

/// h:28 `#define SIDECHANNEL_HELP "implement the side-channel asynchronous messaging subsystem"`.
pub const SIDECHANNEL_HELP: &str = "implement the side-channel asynchronous messaging subsystem";

/// cc:47-:61 `static const Parameter sc_params[]` — FOUR named rows + the
/// `{ nullptr, Parameter::PT_MAX, ... }` terminator (:60). The `connectors`
/// PT_LIST row cites the nested `sc_connectors_params[]` table (cc:39) in a
/// comment — the landed Parameter face carries no nested-Parameter* seat
/// (the modules.rs:455/:679 precedent). The `ports` row: C table format
/// {name, type, RANGE, default, help} — range "65535" rides a cited comment,
/// default is nullptr (the landed Parameter face omits the range seat).
pub static SC_PARAMS: [Parameter; 5] = [
    Parameter { name: Some("ports"), ptype: PtType::PtBitList, deflt: None },  // cc:49 range "65535" (cited), default nullptr
    Parameter { name: Some("connectors"), ptype: PtType::PtList, deflt: None },        // cc:52 nested sc_connectors_params cc:39
    Parameter { name: Some("connector"), ptype: PtType::PtString, deflt: None },       // cc:55
    Parameter { name: Some("format"), ptype: PtType::PtEnum, deflt: None },            // cc:58 range "binary | text" (cited)
    Parameter { name: None, ptype: PtType::PtMax, deflt: None },                       // cc:60 sentinel
];

/// `SideChannelModule` (side_channel_module.h:25-59). The ctor is zero-arg
/// (side_channel_module.cc:93-:94 `SideChannelModule::SideChannelModule() :
/// Module(SIDECHANNEL_NAME, SIDECHANNEL_HELP, sc_params, true){}` — NOTE the
/// is_list=TRUE arg, the rare list-mode arm). The landed composition seat
/// (base: Module, the memory_module.rs:203 precedent).
pub struct SideChannelModule
{
    /// the landed `Module` base (framework/module.rs:276).
    pub base: Module,
}

impl SideChannelModule
{
    /// side_channel_module.cc:93-:94 `SideChannelModule::SideChannelModule()
    /// : Module(SIDECHANNEL_NAME, SIDECHANNEL_HELP, sc_params, true){}` — the
    /// params ctor face with is_list=TRUE (the module.cc :65-:70 list-mode
    /// arm; the memory_module.rs:214 precedent).
    pub fn new() -> SideChannelModule {
        SideChannelModule {
            base: Module::new_params(SIDECHANNEL_NAME, SIDECHANNEL_HELP, Some(&SC_PARAMS), true),
        }
    }
}
