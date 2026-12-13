// Binding — ported from network_inspectors/binder/binding.h :36-:110 and
// binding.cc :36-:721. Ground struct faces BindWhen / BindUse / Binding with
// the full criterion-check battery.
//
// DEVIATIONS:
// - ground `sfip_var_t*` raw heap pointers -> `Option<Box<SfIpVar>>` (None = nullptr).
// - ground `snort::Inspector* inspector` -> omitted (no Rust Inspector trait seat);
//   `configure()`'s InspectorManager lookup and `check_inspector`'s can_decrypt leg
//   are therefore stubbed (configure resolves only ips_id_user; check_inspector returns true).
// - ground `std::unordered_set<T>` -> `std::collections::HashSet<T>`.
// - ground `std::bitset<65536>` PortBitSet / `<4096>` VlanBitSet -> the crate's
//   `CPortBitSet` / `VlanBitSet` aliases (utils/bits.rs, FixedBitSet<N>).
// - `Binding::clear()` ground does `when.src_ports.set()` (std::bitset::set() with
//   no arg sets ALL bits); FixedBitSet has no set-all, so the Rust clear() resets
//   both port sets instead — a DEVIATION documented in twin.
// - Packet-side checks (check_*(&Packet)) ride the ground bodies but the Rust
//   Packet has no get_flow_vlan_id(); it reads pkth fields directly (null-guarded).

/// Binding role (ground binding.h :38-:39, enum Role { BR_CLIENT, BR_SERVER, BR_EITHER, BR_MAX })
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum BindRole {
    Client = 0,
    Server = 1,
    Either = 2,
    Max = 3,
}

/// Bind criteria flags (ground binding.h :65-:81, enum Criteria)
pub mod bwc {
    pub const BWC_IPS_ID: u16 = 0x0001;
    pub const BWC_PROTO: u16 = 0x0002;
    pub const BWC_SVC: u16 = 0x0004;
    pub const BWC_NETS: u16 = 0x0008;
    pub const BWC_SPLIT_NETS: u16 = 0x0010;
    pub const BWC_VLANS: u16 = 0x0020;
    pub const BWC_PORTS: u16 = 0x0040;
    pub const BWC_SPLIT_PORTS: u16 = 0x0080;
    pub const BWC_INTFS: u16 = 0x0100;
    pub const BWC_SPLIT_INTFS: u16 = 0x0200;
    pub const BWC_GROUPS: u16 = 0x0400;
    pub const BWC_SPLIT_GROUPS: u16 = 0x0800;
    pub const BWC_ADDR_SPACES: u16 = 0x1000;
    pub const BWC_TENANTS: u16 = 0x2000;
}

/// Bind action (ground binding.h :92-:93, enum Action)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum BindAction {
    Reset = 0,
    Block = 1,
    Allow = 2,
    Inspect = 3,
    Max = 4,
}

/// Bind what (ground binding.h :95-:96, enum What)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum BindWhat {
    None = 0,
    Passive = 1,
    Client = 2,
    Server = 3,
    Stream = 4,
    Wizard = 5,
    Gadget = 6,
    Max = 7,
}

/// BindWhen — ground binding.h :36-:88.
#[derive(Clone)]
pub struct BindWhen {
    /// ground: PolicyId ips_id = 0 (h :41)
    pub ips_id: u32,
    /// ground: unsigned ips_id_user = 0 (h :42)
    pub ips_id_user: u32,
    /// ground: unsigned protos = 0 (h :43)
    pub protos: u32,
    /// ground: Role role = BR_EITHER (h :44)
    pub role: BindRole,
    /// ground: std::string svc (h :45)
    pub svc: String,
    /// ground: sfip_var_t* src_nets = nullptr (h :47)
    pub src_nets: Option<Box<crate::sfip::sf_ipvar::SfIpVar>>,
    /// ground: sfip_var_t* dst_nets = nullptr (h :48)
    pub dst_nets: Option<Box<crate::sfip::sf_ipvar::SfIpVar>>,
    /// ground: VlanBitSet vlans (h :50)
    pub vlans: crate::utils::bits::VlanBitSet,
    /// ground: PortBitSet src_ports (h :52)
    pub src_ports: crate::utils::bits::CPortBitSet,
    /// ground: PortBitSet dst_ports (h :53)
    pub dst_ports: crate::utils::bits::CPortBitSet,
    /// ground: std::unordered_set<int32_t> src_intfs (h :55)
    pub src_intfs: std::collections::HashSet<i32>,
    /// ground: std::unordered_set<int32_t> dst_intfs (h :56)
    pub dst_intfs: std::collections::HashSet<i32>,
    /// ground: std::unordered_set<int16_t> src_groups (h :58)
    pub src_groups: std::collections::HashSet<i16>,
    /// ground: std::unordered_set<int16_t> dst_groups (h :59)
    pub dst_groups: std::collections::HashSet<i16>,
    /// ground: std::unordered_set<uint32_t> addr_spaces (h :61)
    pub addr_spaces: std::collections::HashSet<u32>,
    /// ground: std::unordered_set<uint32_t> tenants (h :63)
    pub tenants: std::collections::HashSet<u32>,
    /// ground: uint16_t criteria_flags = 0 (h :82)
    pub criteria_flags: u16,
}

impl BindWhen {
    /// ground binding.h :84-:85: criteria_flags |= flags
    pub fn add_criteria(&mut self, flags: u16) {
        self.criteria_flags |= flags;
    }

    /// ground binding.h :86-:87: (criteria_flags & flags) == flags
    pub fn has_criteria(&self, flags: u16) -> bool {
        (self.criteria_flags & flags) == flags
    }
}

impl Default for BindWhen {
    fn default() -> Self {
        Self {
            ips_id: 0,
            ips_id_user: 0,
            protos: 0,
            role: BindRole::Either,
            svc: String::new(),
            src_nets: None,
            dst_nets: None,
            vlans: crate::utils::bits::VlanBitSet::new(),
            src_ports: crate::utils::bits::CPortBitSet::new(),
            dst_ports: crate::utils::bits::CPortBitSet::new(),
            src_intfs: std::collections::HashSet::new(),
            dst_intfs: std::collections::HashSet::new(),
            src_groups: std::collections::HashSet::new(),
            dst_groups: std::collections::HashSet::new(),
            addr_spaces: std::collections::HashSet::new(),
            tenants: std::collections::HashSet::new(),
            criteria_flags: 0,
        }
    }
}

/// BindUse — ground binding.h :90-:110.
#[derive(Clone)]
pub struct BindUse {
    /// ground: std::string svc (h :98)
    pub svc: String,
    /// ground: std::string type (h :99)
    pub type_: String,
    /// ground: std::string name (h :100)
    pub name: String,
    /// ground: Action action = BA_INSPECT (h :102)
    pub action: BindAction,
    /// ground: unsigned network_index = 0 (h :103)
    pub network_index: u32,
    /// ground: unsigned inspection_index = 0 (h :104)
    pub inspection_index: u32,
    /// ground: unsigned ips_index = 0 (h :105)
    pub ips_index: u32,
    /// ground: What what = BW_NONE (h :106)
    pub what: BindWhat,
    /// ground: bool global_type = false (h :108)
    pub global_type: bool,
    /// ground: bool same_file = false (h :109)
    pub same_file: bool,
}

impl Default for BindUse {
    fn default() -> Self {
        Self {
            svc: String::new(),
            type_: String::new(),
            name: String::new(),
            action: BindAction::Inspect,
            network_index: 0,
            inspection_index: 0,
            ips_index: 0,
            what: BindWhat::None,
            global_type: false,
            same_file: false,
        }
    }
}

/// Binding — ground binding.h :112-:155, binding.cc :36-:721.
#[derive(Clone)]
pub struct Binding {
    /// ground: BindWhen when (h :114)
    pub when: BindWhen,
    /// ground: BindUse use (h :115)
    pub use_: BindUse,
}

impl Default for Binding {
    fn default() -> Self {
        Self::new()
    }
}

impl Binding {
    /// ground binding.cc :36-:41: ctor nulls the nets then clear()
    pub fn new() -> Self {
        let mut b = Self {
            when: BindWhen::default(),
            use_: BindUse::default(),
        };
        b.clear();
        b
    }

    /// ground binding.cc :43-:88. DEVIATION: ground `when.src_ports.set()`
    /// sets ALL 65536 bits; FixedBitSet has no set-all so both port sets reset.
    pub fn clear(&mut self) {
        self.when.ips_id = 0; // cc :45
        self.when.ips_id_user = 0; // cc :46
        self.when.protos = crate::framework::decode_data::PROTO_BIT__ANY_TYPE; // cc :47
        self.when.role = BindRole::Either; // cc :48
        self.when.svc.clear(); // cc :49
        self.when.src_nets = None; // cc :51-:55 (sfvar_free + null)
        self.when.dst_nets = None; // cc :56-:60
        self.when.vlans.reset(); // cc :62
        self.when.src_ports.reset(); // cc :64 (DEVIATION: ground set() = set-all)
        self.when.dst_ports.reset(); // cc :65 (DEVIATION)
        self.when.src_intfs.clear(); // cc :67
        self.when.dst_intfs.clear(); // cc :68
        self.when.src_groups.clear(); // cc :70
        self.when.dst_groups.clear(); // cc :71
        self.when.addr_spaces.clear(); // cc :73
        self.when.criteria_flags = 0; // cc :75
        self.use_.svc.clear(); // cc :77
        self.use_.type_.clear(); // cc :78
        self.use_.name.clear(); // cc :79
        self.use_.action = BindAction::Inspect; // cc :81
        self.use_.network_index = 0; // cc :82
        self.use_.inspection_index = 0; // cc :83
        self.use_.ips_index = 0; // cc :84
        self.use_.what = BindWhat::None; // cc :85
        self.use_.global_type = false; // cc :86
        self.use_.same_file = false; // cc :87
    }

    /// ground binding.cc :91-:142. DEVIATION: the InspectorManager lookup leg
    /// (cc :109-:139) is stubbed — no Rust Inspector seat; only the
    /// ips_id_user policy resolution (cc :93-:101) is landable, and that needs
    /// the policy map which the corpus path does not carry, so the whole body
    /// is a no-op returning the binding unchanged.
    pub fn configure(&mut self, _sc: &crate::main::snort_configp::SnortConfig) {
        // ground cc :93-:101: when.ips_id_user -> policy_map->get_user_ips().
        // DEVIATION: no Rust policy-map seat on the corpus path; no-op.
        // ground cc :103-:105: early return when indices set or action != INSPECT.
        // ground cc :107-:139: InspectorManager::get_inspector + what resolution.
    }

    // ---------------------------------------------------------------
    // Flow-side checks (ground binding.cc :144-:619)
    // ---------------------------------------------------------------

    /// ground binding.cc :144-:150
    pub fn check_ips_policy_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_IPS_ID) {
            return true;
        }
        self.when.ips_id == flow.ips_policy_id
    }

    /// ground binding.cc :160-:166
    pub fn check_vlan_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_VLANS) {
            return true;
        }
        self.when.vlans.test(flow.key.vlan_tag as usize)
    }

    /// ground binding.cc :176-:203
    pub fn check_addr_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_NETS) {
            return true;
        }
        let nets = match &self.when.src_nets {
            Some(n) => n,
            None => return false,
        };
        match self.when.role {
            BindRole::Server => {
                if crate::sfip::sf_ipvar::sfvar_ip_in(nets, &flow.server_ip) {
                    return true;
                }
            }
            BindRole::Client => {
                if crate::sfip::sf_ipvar::sfvar_ip_in(nets, &flow.client_ip) {
                    return true;
                }
            }
            BindRole::Either => {
                if crate::sfip::sf_ipvar::sfvar_ip_in(nets, &flow.client_ip)
                    || crate::sfip::sf_ipvar::sfvar_ip_in(nets, &flow.server_ip)
                {
                    return true;
                }
            }
            BindRole::Max => {}
        }
        false
    }

    /// ground binding.cc :234-:246
    pub fn check_split_addr_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_SPLIT_NETS) {
            return true;
        }
        if let Some(nets) = &self.when.src_nets {
            if !crate::sfip::sf_ipvar::sfvar_ip_in(nets, &flow.client_ip) {
                return false;
            }
        }
        if let Some(nets) = &self.when.dst_nets {
            if !crate::sfip::sf_ipvar::sfvar_ip_in(nets, &flow.server_ip) {
                return false;
            }
        }
        true
    }

    /// ground binding.cc :262-:269
    pub fn check_proto_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_PROTO) {
            return true;
        }
        let proto_bit: u32 = 1 << (flow.pkt_type as u32 - 1);
        (self.when.protos & proto_bit) != 0
    }

    /// ground binding.cc :280-:310
    pub fn check_port_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_PORTS) {
            return true;
        }
        if flow.pkt_type != crate::framework::decode_data::PktType::Tcp as u8
            && flow.pkt_type != crate::framework::decode_data::PktType::Udp as u8
        {
            return false;
        }
        match self.when.role {
            BindRole::Server => {
                if self.when.src_ports.test(flow.server_port as usize) {
                    return true;
                }
            }
            BindRole::Client => {
                if self.when.src_ports.test(flow.client_port as usize) {
                    return true;
                }
            }
            BindRole::Either => {
                if self.when.src_ports.test(flow.client_port as usize)
                    || self.when.src_ports.test(flow.server_port as usize)
                {
                    return true;
                }
            }
            BindRole::Max => {}
        }
        false
    }

    /// ground binding.cc :344-:359
    pub fn check_split_port_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_SPLIT_PORTS) {
            return true;
        }
        if flow.pkt_type != crate::framework::decode_data::PktType::Tcp as u8
            && flow.pkt_type != crate::framework::decode_data::PktType::Udp as u8
        {
            return false;
        }
        if !self.when.src_ports.test(flow.client_port as usize) {
            return false;
        }
        if !self.when.dst_ports.test(flow.server_port as usize) {
            return false;
        }
        true
    }

    /// ground binding.cc :378-:406
    pub fn check_intf_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_INTFS) {
            return true;
        }
        match self.when.role {
            BindRole::Server => {
                if self.when.src_intfs.contains(&flow.server_intf) {
                    return true;
                }
            }
            BindRole::Client => {
                if self.when.src_intfs.contains(&flow.client_intf) {
                    return true;
                }
            }
            BindRole::Either => {
                if self.when.src_intfs.contains(&flow.client_intf)
                    || self.when.src_intfs.contains(&flow.server_intf)
                {
                    return true;
                }
            }
            BindRole::Max => {}
        }
        false
    }

    /// ground binding.cc :438-:450
    pub fn check_split_intf_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_SPLIT_INTFS) {
            return true;
        }
        if !self.when.src_intfs.is_empty() && !self.when.src_intfs.contains(&flow.client_intf) {
            return false;
        }
        if !self.when.dst_intfs.is_empty() && !self.when.dst_intfs.contains(&flow.server_intf) {
            return false;
        }
        true
    }

    /// ground binding.cc :466-:494
    pub fn check_group_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_GROUPS) {
            return true;
        }
        match self.when.role {
            BindRole::Server => {
                if self.when.src_groups.contains(&flow.server_group) {
                    return true;
                }
            }
            BindRole::Client => {
                if self.when.src_groups.contains(&flow.client_group) {
                    return true;
                }
            }
            BindRole::Either => {
                if self.when.src_groups.contains(&flow.client_group)
                    || self.when.src_groups.contains(&flow.server_group)
                {
                    return true;
                }
            }
            BindRole::Max => {}
        }
        false
    }

    /// ground binding.cc :526-:538
    pub fn check_split_group_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_SPLIT_GROUPS) {
            return true;
        }
        if !self.when.src_groups.is_empty() && !self.when.src_groups.contains(&flow.client_group) {
            return false;
        }
        if !self.when.dst_groups.is_empty() && !self.when.dst_groups.contains(&flow.server_group) {
            return false;
        }
        true
    }

    /// ground binding.cc :554-:560
    pub fn check_address_space_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_ADDR_SPACES) {
            return true;
        }
        self.when.addr_spaces.contains(&flow.key.address_space_id)
    }

    /// ground binding.cc :570-:578 (DISABLE_TENANT_ID not defined in this build)
    pub fn check_tenant_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_TENANTS) {
            return true;
        }
        self.when.tenants.contains(&flow.key.tenant_id)
    }

    /// ground binding.cc :590-:599
    pub fn check_service_flow(&self, flow: &crate::flow::flow::Flow) -> bool {
        if !self.when.has_criteria(bwc::BWC_SVC) {
            return true;
        }
        if flow.service.is_null() {
            return false;
        }
        let svc = unsafe { std::ffi::CStr::from_ptr(flow.service) }.to_string_lossy();
        self.when.svc == svc
    }

    /// ground binding.cc :601-:609
    pub fn check_service_str(&self, service: &str) -> bool {
        if !self.when.has_criteria(bwc::BWC_SVC) {
            return false;
        }
        self.when.svc == service
    }

    /// ground binding.cc :611-:614
    pub fn check_service_none(&self) -> bool {
        if self.when.has_criteria(bwc::BWC_SVC) {
            false
        } else {
            true
        }
    }

    /// ground binding.cc :616-:619. DEVIATION: no Rust Inspector seat for the
    /// can_decrypt leg; returns true (the permissive posture).
    pub fn check_inspector_flow(&self, _flow: &crate::flow::flow::Flow) -> bool {
        true
    }

    /// ground binding.cc :621-:675
    pub fn check_all_flow(
        &self,
        flow: &crate::flow::flow::Flow,
        service: Option<&str>,
    ) -> bool {
        // cc :623-:628: service check first
        match service {
            Some(s) => {
                if !self.check_service_str(s) {
                    return false;
                }
            }
            None => {
                if !self.check_service_flow(flow) {
                    return false;
                }
            }
        }
        self.check_ips_policy_flow(flow) // cc :630
            && self.check_vlan_flow(flow) // cc :633
            && self.check_addr_flow(flow) // cc :636
            && self.check_split_addr_flow(flow) // cc :639
            && self.check_proto_flow(flow) // cc :642
            && self.check_port_flow(flow) // cc :645
            && self.check_split_port_flow(flow) // cc :648
            && self.check_intf_flow(flow) // cc :651
            && self.check_split_intf_flow(flow) // cc :654
            && self.check_group_flow(flow) // cc :657
            && self.check_split_group_flow(flow) // cc :660
            && self.check_address_space_flow(flow) // cc :663
            && self.check_tenant_flow(flow) // cc :666
            && self.check_inspector_flow(flow) // cc :669
    }

    // ---------------------------------------------------------------
    // Packet-side checks (ground binding.cc :152-:720)
    // ---------------------------------------------------------------

    /// ground binding.cc :168-:174. DEVIATION: ground uses
    /// p->get_flow_vlan_id() (packet.cc :261-:271), which resolves the vlan from
    /// flow->key->vlan_tag or the vlan layer. Rust Packet has no
    /// get_flow_vlan_id() and no get_vlan_layer seat, so the vlan id is read as 0
    /// (the null/default posture) — documented in the twin.
    pub fn check_vlan_packet(&self, _p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_VLANS) {
            return true;
        }
        let vlan: u16 = 0; // DEVIATION: get_flow_vlan_id() has no Rust seat
        self.when.vlans.test(vlan as usize)
    }

    /// ground binding.cc :271-:278
    pub fn check_proto_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_PROTO) {
            return true;
        }
        let t = p.ptrs.get_pkt_type() as u32;
        let proto_bit: u32 = 1 << (t - 1);
        (self.when.protos & proto_bit) != 0
    }

    /// ground binding.cc :312-:342
    pub fn check_port_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_PORTS) {
            return true;
        }
        let t = p.ptrs.get_pkt_type();
        if t != crate::framework::decode_data::PktType::Tcp
            && t != crate::framework::decode_data::PktType::Udp
        {
            return false;
        }
        match self.when.role {
            BindRole::Server => self.when.src_ports.test(p.ptrs.dp as usize),
            BindRole::Client => self.when.src_ports.test(p.ptrs.sp as usize),
            BindRole::Either => {
                self.when.src_ports.test(p.ptrs.sp as usize)
                    || self.when.src_ports.test(p.ptrs.dp as usize)
            }
            BindRole::Max => false,
        }
    }

    /// ground binding.cc :361-:376
    pub fn check_split_port_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_SPLIT_PORTS) {
            return true;
        }
        let t = p.ptrs.get_pkt_type();
        if t != crate::framework::decode_data::PktType::Tcp
            && t != crate::framework::decode_data::PktType::Udp
        {
            return false;
        }
        if !self.when.src_ports.test(p.ptrs.sp as usize) {
            return false;
        }
        if !self.when.dst_ports.test(p.ptrs.dp as usize) {
            return false;
        }
        true
    }

    /// ground binding.cc :408-:436
    pub fn check_intf_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_INTFS) {
            return true;
        }
        if p.pkth.is_null() {
            return false;
        }
        let (egress, ingress) = unsafe { ((*p.pkth).egress_index, (*p.pkth).ingress_index) };
        match self.when.role {
            BindRole::Server => self.when.src_intfs.contains(&egress),
            BindRole::Client => self.when.src_intfs.contains(&ingress),
            BindRole::Either => {
                self.when.src_intfs.contains(&ingress) || self.when.src_intfs.contains(&egress)
            }
            BindRole::Max => false,
        }
    }

    /// ground binding.cc :452-:464
    pub fn check_split_intf_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_SPLIT_INTFS) {
            return true;
        }
        if p.pkth.is_null() {
            return false;
        }
        let (egress, ingress) = unsafe { ((*p.pkth).egress_index, (*p.pkth).ingress_index) };
        if !self.when.src_intfs.is_empty() && !self.when.src_intfs.contains(&ingress) {
            return false;
        }
        if !self.when.dst_intfs.is_empty() && !self.when.dst_intfs.contains(&egress) {
            return false;
        }
        true
    }

    /// ground binding.cc :496-:524
    pub fn check_group_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_GROUPS) {
            return true;
        }
        if p.pkth.is_null() {
            return false;
        }
        let (egress, ingress) = unsafe { ((*p.pkth).egress_group, (*p.pkth).ingress_group) };
        match self.when.role {
            BindRole::Server => self.when.src_groups.contains(&egress),
            BindRole::Client => self.when.src_groups.contains(&ingress),
            BindRole::Either => {
                self.when.src_groups.contains(&ingress) || self.when.src_groups.contains(&egress)
            }
            BindRole::Max => false,
        }
    }

    /// ground binding.cc :540-:552
    pub fn check_split_group_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_SPLIT_GROUPS) {
            return true;
        }
        if p.pkth.is_null() {
            return false;
        }
        let (egress, ingress) = unsafe { ((*p.pkth).egress_group, (*p.pkth).ingress_group) };
        if !self.when.src_groups.is_empty() && !self.when.src_groups.contains(&ingress) {
            return false;
        }
        if !self.when.dst_groups.is_empty() && !self.when.dst_groups.contains(&egress) {
            return false;
        }
        true
    }

    /// ground binding.cc :562-:568
    pub fn check_address_space_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_ADDR_SPACES) {
            return true;
        }
        if p.pkth.is_null() {
            return false;
        }
        self.when.addr_spaces.contains(&unsafe { (*p.pkth).address_space_id })
    }

    /// ground binding.cc :582-:588
    pub fn check_tenant_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_TENANTS) {
            return true;
        }
        if p.pkth.is_null() {
            return false;
        }
        self.when.tenants.contains(&unsafe { (*p.pkth).tenant_id })
    }

    /// ground binding.cc :205-:232
    pub fn check_addr_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_NETS) {
            return true;
        }
        let nets = match &self.when.src_nets {
            Some(n) => n,
            None => return false,
        };
        let (src, dst) = match (p.ptrs.ip_api.get_src(), p.ptrs.ip_api.get_dst()) {
            (Some(s), Some(d)) => (s, d),
            _ => return false,
        };
        match self.when.role {
            BindRole::Server => {
                if crate::sfip::sf_ipvar::sfvar_ip_in(nets, dst) {
                    return true;
                }
            }
            BindRole::Client => {
                if crate::sfip::sf_ipvar::sfvar_ip_in(nets, src) {
                    return true;
                }
            }
            BindRole::Either => {
                if crate::sfip::sf_ipvar::sfvar_ip_in(nets, src)
                    || crate::sfip::sf_ipvar::sfvar_ip_in(nets, dst)
                {
                    return true;
                }
            }
            BindRole::Max => {}
        }
        false
    }

    /// ground binding.cc :248-:260
    pub fn check_split_addr_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        if !self.when.has_criteria(bwc::BWC_SPLIT_NETS) {
            return true;
        }
        if let Some(nets) = &self.when.src_nets {
            let src = match p.ptrs.ip_api.get_src() {
                Some(s) => s,
                None => return false,
            };
            if !crate::sfip::sf_ipvar::sfvar_ip_in(nets, src) {
                return false;
            }
        }
        if let Some(nets) = &self.when.dst_nets {
            let dst = match p.ptrs.ip_api.get_dst() {
                Some(d) => d,
                None => return false,
            };
            if !crate::sfip::sf_ipvar::sfvar_ip_in(nets, dst) {
                return false;
            }
        }
        true
    }

    /// ground binding.cc :677-:721. NOTE: ground check_all(Packet) also runs
    /// check_ips_policy() (cc :682-:683) — the no-arg overload; its Rust face
    /// rides check_ips_policy_noarg below.
    pub fn check_all_packet(&self, p: &crate::protocols::packet::Packet) -> bool {
        self.check_service_none() // cc :679
            && self.check_ips_policy_noarg() // cc :682 (DEVIATION: see below)
            && self.check_vlan_packet(p) // cc :685
            && self.check_addr_packet(p) // cc :688
            && self.check_split_addr_packet(p) // cc :691
            && self.check_proto_packet(p) // cc :694
            && self.check_port_packet(p) // cc :697
            && self.check_split_port_packet(p) // cc :700
            && self.check_intf_packet(p) // cc :703
            && self.check_split_intf_packet(p) // cc :706
            && self.check_group_packet(p) // cc :709
            && self.check_split_group_packet(p) // cc :712
            && self.check_address_space_packet(p) // cc :715
            && self.check_tenant_packet(p) // cc :718
    }

    /// ground binding.cc :152-:158 — the no-arg check_ips_policy().
    /// DEVIATION: ground resolves get_ips_policy()->policy_id via the packet's
    /// flow; Rust has no get_ips_policy seat, so the leg compares when.ips_id
    /// against 0 (unset policy = match only when the criterion is unset, which
    /// the has_criteria gate already covers — the body is the true return).
    pub fn check_ips_policy_noarg(&self) -> bool {
        if !self.when.has_criteria(bwc::BWC_IPS_ID) {
            return true;
        }
        // DEVIATION: no Rust get_ips_policy seat; treat as policy id 0.
        self.when.ips_id == 0
    }
}