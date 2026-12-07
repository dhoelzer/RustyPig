// Port of snort3 framework/ips_option.{h,cc} core — the IpsOption base
// class identity layer (name, type, hash, ==) plus the enums. The
// instantiator statics (set_* on IpsInfo) and the Packet/Cursor eval
// hooks are deferred until the detection/rule-parse layers exist; see
// PORTING_PLAN.md.
use crate::framework::pdu_section::{section_to_flag, PduSection, SectionFlags};
use crate::hash::{finalize, mix_str};
use crate::main::modules::{THD_TRK_DST, THD_TRK_SRC, THD_TYPE_DETECT, ThdxFace};
use crate::main::policy::Enable;

/// detection/rule_option_types.h
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum OptionType {
    LeafNode,  // RULE_OPTION_TYPE_LEAF_NODE
    Content,   // RULE_OPTION_TYPE_CONTENT
    Flowbit,   // RULE_OPTION_TYPE_FLOWBIT
    Other,     // RULE_OPTION_TYPE_OTHER
}

/// framework/ips_option.h CursorActionType
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u32)]
pub enum CursorActionType {
    CatNone,
    CatRead,
    CatAdjust,
    CatSetOther,
    CatSetRaw,
    CatSetFastPattern,
    CatSetSubSection,
}

/// framework/ips_option.h RuleDirection
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum RuleDirection {
    RuleFromClient,
    RuleFromServer,
    RuleWoDir,
}

/// IpsOption::EvalStatus
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EvalStatus {
    NoMatch,
    Match,
    NoAlert,
    FailedBit,
}

/// IPSAPI_VERSION ((BASE_API_VERSION << 16) | 4). BASE_API_VERSION is 29
/// in framework/base_api.h at this source commit.
pub const IPSAPI_VERSION: u32 = (29 << 16) | 4;

/// The IpsOption base class. Rust models it as a base *struct* plus trait
/// hooks in the detection layer; here we keep identity + hashing exactly.
#[derive(Clone, Debug)]
pub struct IpsOption {
    name: &'static str,
    r#type: OptionType,
}

impl IpsOption {
    /// protected: IpsOption(const char* s, option_type_t t = OTHER)
    pub fn new(name: &'static str, r#type: OptionType) -> IpsOption {
        IpsOption { name, r#type }
    }

    pub fn get_name(&self) -> &'static str {
        self.name
    }
    pub fn get_type(&self) -> OptionType {
        self.r#type
    }

    /// virtual uint32_t hash() const {
    ///     uint32_t a=0,b=0,c=0; mix_str(a,b,c,get_name()); finalize(a,b,c);
    ///     return c;
    /// }
    /// Note: C names this member hash() but a name clash with std::hash is
    /// not an issue in Rust; keeping the name for parity.
    pub fn hash(&self) -> u32 {
        let (mut a, mut b, mut c) = (0u32, 0u32, 0u32);
        mix_str(&mut a, &mut b, &mut c, self.name.as_bytes(), 0);
        finalize(&mut a, &mut b, &mut c);
        c
    }

    /// virtual bool operator==(const IpsOption& ips) const
    /// { return !strcmp(get_name(), ips.get_name()); }
    pub fn option_eq(&self, other: &IpsOption) -> bool {
        self.name == other.name
    }

    /// virtual CursorActionType get_cursor_type() const { return CAT_NONE; }
    /// (base; ProbeOption == base => CAT_NONE in the harness seam)
    pub fn get_cursor_type(&self) -> CursorActionType {
        CursorActionType::CatNone
    }

    /// virtual section_flags get_pdu_section(bool) const — base returns PS_NONE
    /// flags (same as default_pdu_section()).
    pub fn get_pdu_section(&self, _to_server: bool) -> crate::framework::pdu_section::SectionFlags {
        Self::default_pdu_section()
    }

    /// bool is_buffer_setter() const { return get_cursor_type() > CAT_ADJUST; }
    pub fn is_buffer_setter(cursor_type: CursorActionType) -> bool {
        cursor_type > CursorActionType::CatAdjust
    }

    /// virtual section_flags get_pdu_section(bool) const { return
    /// section_to_flag(PS_NONE); }
    pub fn default_pdu_section() -> SectionFlags {
        section_to_flag(PduSection::PsNone)
    }

    // ====================================================================
    // Row 19r — the FIRST instantiator static of the ips_options campaign.
    // Ground: framework/ips_option.cc :140-:141
    //   void IpsOption::set_gid(const IpsInfo& info, uint32_t gid)
    //   { info.otn->sigInfo.gid = gid; }
    // The IpsInfo friend-write face (ips_info.h :40 `friend class
    // snort::IpsOption;`). The ground otn is a raw OptTreeNode*; the
    // landed face rides the OtnHandle (Rc<RefCell<OptTreeNode>>,
    // treenodes.rs :421) — the RefCell borrow_mut is the owned-face
    // write seat for the ground raw-pointer write.
    // ====================================================================
    /// cc:140-:141 `void IpsOption::set_gid(const IpsInfo& info,
    /// uint32_t gid) { info.otn->sigInfo.gid = gid; }` — the row-19r
    /// instantiator static: the gid write through the IpsInfo otn seat.
    pub fn set_gid(info: &crate::framework::ips_info::IpsInfo, gid: u32) {
        info.otn.borrow_mut().sigInfo.gid = gid;
    }

    /// cc:146-:147 `void IpsOption::set_rev(const IpsInfo& info,
    /// uint32_t rev) { info.otn->sigInfo.rev = rev; }` — the row-19s
    /// instantiator static: the rev write through the IpsInfo otn seat
    /// (the set_gid twin — the second body of the four-way 122-L tie).
    pub fn set_rev(info: &crate::framework::ips_info::IpsInfo, rev: u32) {
        info.otn.borrow_mut().sigInfo.rev = rev;
    }

    /// cc:143-:144 `void IpsOption::set_sid(const IpsInfo& info,
    /// uint32_t sid) { info.otn->sigInfo.sid = sid; }` — the row-19t
    /// instantiator static: the sid write through the IpsInfo otn seat
    /// (the set_gid/set_rev twin — the third body of the four-way 122-L tie).
    pub fn set_sid(info: &crate::framework::ips_info::IpsInfo, sid: u32) {
        info.otn.borrow_mut().sigInfo.sid = sid;
    }

    /// cc:159-:160 `void IpsOption::set_target(const IpsInfo& info,
    /// bool src_ip) { info.otn->sigInfo.target = (src_ip ? TARGET_SRC :
    /// TARGET_DST); }` — the row-19u instantiator static: the target
    /// write through the IpsInfo otn seat (the set_gid/set_rev/set_sid
    /// twin, but the FOURTH and structurally different body of the
    /// four-way 122-L tie — a bool arg, an enum numeric seat, and the
    /// src_ip ? TARGET_SRC : TARGET_DST selection).
    pub fn set_target(info: &crate::framework::ips_info::IpsInfo, src_ip: bool) {
        info.otn.borrow_mut().sigInfo.target =
            if src_ip { crate::detection::treenodes::TARGET_SRC } else { crate::detection::treenodes::TARGET_DST };
    }

    /// cc:149-:150 `void IpsOption::set_message(const IpsInfo& info,
    /// const char* msg) { info.otn->sigInfo.message = msg; }` — the row-19v
    /// instantiator static: the message write through the IpsInfo otn
    /// seat (the set_gid/set_rev/set_sid/set_target family, but the
    /// FIRST STRING seat — the ground sigInfo.message is a std::string
    /// (signature.h :96), so the landed Rust seat is a String and the
    /// arg rides the C-string face as a &str).
    pub fn set_message(info: &crate::framework::ips_info::IpsInfo, msg: &str) {
        info.otn.borrow_mut().sigInfo.message = msg.to_string();
    }

    /// cc:77-:78 `void IpsOption::set_priority(const IpsInfo& info,
    /// uint32_t pri) { info.otn->sigInfo.priority = pri; }` — the row-19w
    /// instantiator static: the priority write through the IpsInfo otn
    /// seat (the set_gid/rev/sid/target/message family; the numeric u32
    /// seat at detection/treenodes.rs :65, ground signature.h :109).
    pub fn set_priority(info: &crate::framework::ips_info::IpsInfo, pri: u32) {
        info.otn.borrow_mut().sigInfo.priority = pri;
    }

    /// framework/ips_option.cc :125-:126 `void IpsOption::set_file_id(const
    /// IpsInfo& info, uint64_t fid) { info.otn->sigInfo.file_id = fid; }`
    /// (decl framework/ips_option.h :143 `static void set_file_id(const
    /// IpsInfo&, uint64_t);`) — the row-22 instantiator static: the file-id
    /// write through the IpsInfo otn seat (the set_gid/rev/sid/target/
    /// message/priority family). The ground seat is OptTreeNode::sigInfo.file_id
    /// (signature.h :113 `uint64_t file_id = 0;`), and the landed seat is
    /// detection/treenodes.rs :69 `pub file_id: u64` (default 0 at :87), so the
    /// u64 ground width rides the u64 Rust seat with no narrowing. Unlike
    /// set_priority (uint32_t), the ground file_id is uint64_t, so this
    /// static takes u64 — the WIDEST numeric seat of the instantiator family
    /// and the first of the ips_options campaign to write sigInfo.file_id.
    pub fn set_file_id(info: &crate::framework::ips_info::IpsInfo, fid: u64) {
        info.otn.borrow_mut().sigInfo.file_id = fid;
    }

    /// cc:169-:170 `void IpsOption::set_soid(IpsInfo& info, const char* s)
    /// { info.otn->soid = snort_strdup(s); }` — the row-19x instantiator
    /// static: the soid write through the IpsInfo otn seat. The ground
    /// seat is OptTreeNode::soid `char* soid = nullptr;` (treenodes.h
    /// :182 — strdup, freed at signature.cc :156-:157); the landed seat
    /// is `Option<String>` (detection/treenodes.rs :285, default None at
    /// :336), so the arg rides the C-string face as a &str and
    /// Some(s.to_string()) carries the strdup semantics (the
    /// set_message family; the snort_strdup/free face defers with the
    /// allocator — the Option seat owns the String).
    pub fn set_soid(info: &crate::framework::ips_info::IpsInfo, s: &str) {
        info.otn.borrow_mut().soid = Some(s.to_string());
    }

    /// detection/signature.cc :113-:121 `const ClassType* get_classification(
    /// SnortConfig* sc, const char* type)` — the row-19y registry read.
    /// The ground is a FIND-ONLY lookup: `std::string key = type; const
    /// auto it = sc->classifications.find(key); if (it != end) return
    /// it->second; return nullptr;` — a MISS returns nullptr WITHOUT
    /// inserting (the C++ find(), NOT operator[]). The landed face is the
    /// same find-only semantics over the BTreeMap: None on a miss. The
    /// name rides the &str face (the ground const char*); the returned
    /// record is the cloned ClassTypeFace (the ground returns a raw
    /// ClassType* into sc->classifications).
    pub fn get_classification(
        sc: &crate::main::snort_configp::SnortConfig,
        name: &str,
    ) -> Option<crate::main::snort_configp::ClassTypeFace> {
        sc.classifications.get(name).cloned() // signature.cc :117 (find, miss -> None)
    }

    /// detection/signature.cc :100-:111 `void add_classification(SnortConfig*
    /// sc, const char* name, const char* text, unsigned priority)` — the
    /// row-19y registry add. The ground is a DUPLICATE-GUARDED add:
    /// `if ( get_classification(sc, name) ) { ParseWarning(WARN_CONF,
    /// "Duplicate classification '%s' found, ignoring this line", name);
    /// return; }` then `ClassType* ct = new ClassType(name, text, priority,
    /// sc->classifications.size() + 1); sc->classifications[ct->name] = ct;`
    /// — the id slot is ASSIGNED as size()+1 (the 1-based registry index,
    /// signature.h :65 ctor arg), NOT zero. The landed face carries the
    /// duplicate guard (the ParseWarning rides as a no-op per the
    /// port_object.rs :42 cite-not-fire posture — the warning text is a
    /// log face, the GUARD is the behavioral leg) and the size()+1 id
    /// assignment. The name/text ride the &str faces (the ground const
    /// char*); priority the u32. The dump_rule_info() guard
    /// (ips_option.cc :86) rides at the set_classtype caller (the ONE
    /// ground call site), NOT here.
    pub fn add_classification(
        sc: &mut crate::main::snort_configp::SnortConfig,
        name: &str,
        text: &str,
        priority: u32,
    ) {
        if IpsOption::get_classification(sc, name).is_some() {
            // :103-:107 ParseWarning(WARN_CONF, "Duplicate classification
            // '%s' found, ignoring this line", name); return; — the
            // port_object.rs :42 cite-not-fire posture (the warning text
            // is a log face; the GUARD is the behavioral leg)
            return;
        }
        let id = sc.classifications.len() as i32 + 1; // :109 size() + 1 (1-based registry index)
        let ct = crate::main::snort_configp::ClassTypeFace {
            id,                           // :109 (ClassType ctor 4th arg, signature.h :65)
            name: name.to_string(),       // :109 (ctor 1st arg)
            text: text.to_string(),       // :109 (ctor 2nd arg)
            priority,                     // :109 (ctor 3rd arg)
        };
        sc.classifications.insert(name.to_string(), ct); // :110 (operator[]= assign)
    }

    /// framework/ips_option.cc :80-:97 `void IpsOption::set_classtype(IpsInfo&
    /// info, const char* type)` — the row-19y instantiator static, the
    /// campaign's FIRST REGISTRY-READING and FIRST MULTI-WRITE static. The
    /// ground body reads the classification registry (get_classification
    /// info.sc, type, :82), and on a MISS gated by info.sc->dump_rule_info()
    /// (:84) auto-adds the record (add_classification(info.sc, type, type,
    /// 1), :86 — name=text=type, priority 1) then re-reads (:87). It then
    /// writes THREE SigInfo seats off the resolved record: class_type = ct
    /// (:90), and under `if ( ct )` (:92) class_id = ct->id (:94) +
    /// priority = ct->priority (:95). The landed face rides the two
    /// registry statics above plus the three SigInfo writes; the info.sc
    /// seat rides the Option (the ground SnortConfig* is never null at this
    /// call site — the rule parser always carries a conf). The ground
    /// `const ClassType* ct` raw pointer is landed as the Option
    /// ClassTypeFace; the class_type seat carries the record NAME (the
    /// Option<String> face, treenodes.rs :58) and class_id/priority carry
    /// the record's numeric seats. The dump_rule_info() guard rides at
    /// :84 (the ONE ground call site).
    pub fn set_classtype(
        info: &mut crate::framework::ips_info::IpsInfo,
        typ: &str,
    ) {
        // :82 `const ClassType* ct = get_classification(info.sc, type);`
        let mut ct = info.sc.as_ref().and_then(|sc| IpsOption::get_classification(sc, typ));
        // :84-:88 `if ( !ct and info.sc->dump_rule_info() ) { add_classification(
        //        info.sc, type, type, 1); ct = get_classification(info.sc, type); }`
        // the ground compound `!ct and dump_rule_info()` rides as a single
        // let-chain (edition 2024; clippy collapsible_if, rust-1.100): the
        // as_mut binds sc, then the `!ct and dump_rule_info()` short-circuit
        // (ct.is_none() first, matching the ground `!ct and ...` order) gates
        // the auto-add.
        if let Some(sc) = info.sc.as_mut() && ct.is_none() && sc.dump_rule_info() {
            IpsOption::add_classification(sc, typ, typ, 1); // :86 (name=text=type, priority 1)
            ct = IpsOption::get_classification(sc, typ); // :87 (re-read)
        }
        // :90 `info.otn->sigInfo.class_type = ct;` — the Option<String> NAME face
        info.otn.borrow_mut().sigInfo.class_type =
            ct.as_ref().map(|c| c.name.clone()); // :90 (the record name; None on a miss)
        // :92-:96 `if ( ct ) { info.otn->sigInfo.class_id = ct->id;
        //        info.otn->sigInfo.priority = ct->priority; }`
        if let Some(c) = &ct {
            info.otn.borrow_mut().sigInfo.class_id = c.id as u32; // :94 (the i32 id -> u32 seat)
            info.otn.borrow_mut().sigInfo.priority = c.priority; // :95 (the u32 seat)
        }
    }

    /// framework/ips_option.cc :109-:122 `void IpsOption::set_enabled(
    /// IpsInfo& info, Enable ie)` — the row-20a instantiator static: the
    /// FIRST set_* that (a) ALLOCATES a config-side face and (b) writes the
    /// otn node's OWN enable seat (NOT a SigInfo seat — 19q-19y all wrote
    /// SigInfo). The ground legs in C order:
    ///   :110-:111 `if ( !info.sc->rule_states ) info.sc->rule_states =
    ///         new RuleStateMap;` — the FIRST-alloc leg; the ground
    ///         RuleStateMap (detection/rules.h :87-:102) rides the landed
    ///         RuleStateMapFace unit struct (snort_configp.rs :754 — a
    ///         cited seam; the class body stays deferred with the
    ///         rule-state-map row). The pub sc.rule_states seat
    ///         (snort_configp.rs :493) is Option<RuleStateMapFace>; the
    ///         alloc writes Some(RuleStateMapFace).
    ///   :113-:120 `IpsPolicy::Enable e; switch (ie) { case NO: e =
    ///         DISABLED; case INHERIT: e = INHERIT_ENABLE; default: e =
    ///         ENABLED; }` — the IpsOption::Enable→IpsPolicy::Enable map;
    ///         the arg rides the LANDED main::policy::Enable face
    ///         (policy.rs :84-:89 Disabled/Enabled/InheritEnable — the
    ///         enable_ctor pre-maps the ground IpsOption::Enable tri-state
    ///         onto it via EnableOption::to_policy), so the switch map is
    ///         already applied at the call site; the static takes the
    ///         mapped Enable.
    ///   :122 `info.otn->set_enabled(e);` — the otn write (detection/
    ///         treenodes.h :225-:226 `enable = e; flags |= RULE_STATE;`),
    ///         the landed OptTreeNode::set_enabled (treenodes.rs :372-:375)
    ///         over the borrowed otn handle. (No derive(Debug): the
    ///         ground SnortConfig/RuleStateMap do not carry Debug faces —
    ///         the no-Debug-derive law.)
    pub fn set_enabled(info: &mut crate::framework::ips_info::IpsInfo, e: Enable) {
        // :110-:111 `if ( !info.sc->rule_states ) info.sc->rule_states =
        //      new RuleStateMap;` — the FIRST-alloc leg. The ground
        //      sc is a raw SnortConfig*; the landed sc seat is the
        //      Option<SnortConfig> (ips_info.rs :50). The alloc rides the
        //      as_mut borrow; a None sc seat skips the alloc (the
        //      never-into-a-never-read posture — the ground sc is always
        //      non-null in the ctor path, so the None leg is the Rust
        //      carrier's honest face, deviation rider).
        if let Some(sc) = info.sc.as_mut() && sc.rule_states.is_none() {
            sc.rule_states = Some(crate::main::snort_configp::RuleStateMapFace);
        }
        // :122 `info.otn->set_enabled(e);` — the otn enable seat write
        // (treenodes.rs :372-:375 `enable = e; flags |= RULE_STATE;`).
        info.otn.borrow_mut().set_enabled(e);
    }

    /// framework/ips_option.cc :152-:153 `void IpsOption::set_metadata_match(
    /// IpsInfo& info) { info.otn->set_metadata_match(); }` — the row-20c
    /// instantiator static: the FIRST set_* static that writes the otn node's
    /// META_MATCH flag (NOT a SigInfo seat, NOT an alloc). The ground body is
    /// a ONE-LINER over the otn handle; the landed face rides the landed
    /// OptTreeNode::set_metadata_match (treenodes.rs :388-:390 `flags |=
    /// META_MATCH;`, the detection/treenodes.h :240-:241 `flags |= META_MATCH;`
    /// ground body over the :174 `static constexpr Flag META_MATCH = 0x08;`
    /// seat). Unlike the 20a set_enabled, set_metadata_match allocates NOTHING
    /// and touches NO config face — it is the purest otn write of the fleet.
    pub fn set_metadata_match(info: &mut crate::framework::ips_info::IpsInfo) {
        // :153 `info.otn->set_metadata_match();` — the otn META_MATCH flag write
        info.otn.borrow_mut().set_metadata_match();
    }

    /// framework/ips_option.cc :99-:106 `void IpsOption::set_detection_filter(
    /// IpsInfo& info, bool track_src, uint32_t count, uint32_t seconds)` —
    /// the row-20d instantiator static: the FIRST set_* static that CONSUMES
    /// a config face (the ground :105 reads `info.sc->detection_filter_config`)
    /// AND the FIRST that calls a NOT-landed create family. The ground body:
    /// (1) builds `THDX_STRUCT thdx = { }` (the C value-init zero face),
    /// (2) sets `thdx.type = THD_TYPE_DETECT`, `thdx.tracking = (track_src ?
    /// THD_TRK_SRC : THD_TRK_DST)`, `thdx.count = count`, `thdx.seconds =
    /// seconds`, (3) calls `info.otn->detection_filter =
    /// detection_filter_create(info.sc->detection_filter_config, &thdx)`.
    /// The THDX face rides the landed ThdxFace (main/modules.rs :1276, the
    /// C `THDX_STRUCT thdx = {}` zero face via the derived Default) + the
    /// landed THD_TYPE_DETECT / THD_TRK_SRC / THD_TRK_DST ordinals
    /// (modules.rs :1304 / :1308-:1309). The detection_filter_create call
    /// rides the cite-only NOT-landed seam posture (modules.rs :1016-:1029
    /// sfthreshold_create precedent — "a NOT-landed provider NEVER invents a
    /// SUCCESS or a FAILURE — the 0 posture rides"; filters/* NOT landed,
    /// detection_filter_create has NO landed Rust owner), so the otn
    /// detection_filter seat (treenodes.rs :298 `Option<()>` = THD_NODE*)
    /// rides the 0/None posture; the config config face rides the landed
    /// IpsInfo.sc Option seat (ips_info.rs :50), read for the create arg but
    /// NEVER owned here.
    pub fn set_detection_filter(
        info: &mut crate::framework::ips_info::IpsInfo,
        track_src: bool,
        count: u32,
        seconds: u32,
    ) {
        // :100-:104 `THDX_STRUCT thdx = { }; thdx.type = THD_TYPE_DETECT;
        // thdx.tracking = (track_src ? THD_TRK_SRC : THD_TRK_DST);
        // thdx.count = count; thdx.seconds = seconds;` — the C value-init
        // zero face with the four ground writes folded into the landed
        // ThdxFace initializer (the clippy field_reassign_with_default
        // posture; ThdxFace::default() zeroes every remaining slot,
        // modules.rs :1276).
        let thdx = ThdxFace {
            r#type: THD_TYPE_DETECT, // :101
            tracking: if track_src { THD_TRK_SRC } else { THD_TRK_DST }, // :102
            count: count as i32,     // :103
            seconds,                 // :104
            ..Default::default()
        };
        // :105 `info.otn->detection_filter = detection_filter_create(
        //        info.sc->detection_filter_config, &thdx);` — detection_filter_create
        // is NOT landed (filters/detection_filter.cc :75; cite-only seam, the
        // 0/None posture rides per the sfthreshold_create precedent). The otn
        // detection_filter seat is written with the 0/None posture; the twin
        // drives the create legs on the mock.
        let _cfg = info.sc.as_ref().map(|sc| sc.detection_filter_config.is_some());
        // the ground passes &thdx to the NOT-landed create family; the Rust
        // face cites the built face (the cite-never-carry posture — the
        // binding is consumed by the read, never dropped on the floor).
        let _thdx_cite: (&str, i32, u32) =
            (if thdx.tracking == THD_TRK_SRC { "by_src" } else { "by_dst" }, thdx.count, thdx.seconds);
        let _created: Option<()> = None; // detection_filter_create NOT landed — 0 posture
        info.otn.borrow_mut().detection_filter = _created;
    }

    /// Ground framework/ips_option.cc :162-:163
    /// `void IpsOption::add_reference(IpsInfo& info, const char* scheme,
    /// const char* id) { ::add_reference(info.sc, info.otn, scheme, id); }`
    /// -> detection/signature.cc :79-:94 — the FIRST add_* instantiator
    /// static of the fleet (row 20e). Ground shape:
    /// ```text
    /// assert(sc and otn and !system.empty() and !id.empty());   // :83
    /// if ( !sc->alert_refs() ) return;                          // :85-:86
    /// const ReferenceSystem* sys = reference_system_lookup(sc, system);  // :88
    /// if ( !sys ) sys = reference_system_add(sc, system);       // :90-:91
    /// ReferenceNode* node = new ReferenceNode(sys, id);         // :93
    /// otn->sigInfo.refs.push_back(node);                        // :94
    /// ```
    ///
    /// DEVIATIONS (row 20e): the cc:83 assert's `sc` leg rides the landed
    /// IpsInfo.sc Option carrier (a None sc early-outs — the 19y
    /// set_classtype never-null posture); its two `!empty` legs ride a
    /// debug_assert (the module-side house posture). The cc:85 alert_refs
    /// early-out reads the landed SnortConfig::alert_refs accessor
    /// (snort_configp.rs :2836, OUTPUT_FLAG__ALERT_REFS 0x0000_1000) — the
    /// FIRST caller of that accessor. The cc:88-:91 lookup/add-on-miss rides
    /// the landed `references: BTreeMap<String, ReferenceSystemFace>` seat
    /// (snort_configp.rs :487, the ReferenceSystemFace unit struct :750 —
    /// the reference-system NAME rides the map key, signature.cc :60
    /// `sc->references[sys->name]`); the url member (signature.h :44,
    /// defaulted "" at the :91 call site) has NO landed owner — cite-only.
    /// The cc:93 ReferenceNode (signature.h :53-:56, members system+id) has
    /// NO landed node owner, so the cc:94 push_back rides the unit `()` face
    /// of the landed `refs: Vec<()>` seat (treenodes.rs :55) — the FIRST
    /// push of the fleet into that seat. The reference-registry write
    /// (references.insert) is the FIRST writer of that seat pre-landing.
    pub fn add_reference(
        info: &mut crate::framework::ips_info::IpsInfo,
        scheme: &str,
        id: &str,
    ) {
        // signature.cc :83 `assert(sc and otn and !system.empty() and
        // !id.empty());` — the sc/otn legs ride the landed Option/borrow
        // carriers; the two !empty legs ride the debug_assert house posture.
        debug_assert!(!scheme.is_empty() && !id.is_empty(),
            "signature.cc:83 C assert(!system.empty() and !id.empty())");
        let Some(sc) = info.sc.as_mut() else {
            return; // the sc leg of :83 (a None config early-outs)
        };
        // signature.cc :85-:86 `if ( !sc->alert_refs() ) return;` — the
        // FIRST caller of the landed alert_refs accessor (snort_configp.rs
        // :2836). When alert_refs is OFF the reference is dropped (no node,
        // no registry write) — the ground early-out rides verbatim.
        if !sc.alert_refs() {
            return;
        }
        // signature.cc :88 `reference_system_lookup(sc, system)` — find the
        // registry entry by the scheme key; :90-:91 add-on-miss via
        // reference_system_add (the ReferenceSystemFace unit struct; the url
        // member has no landed owner). The BTreeMap entry-insert API is the
        // lookup-or-insert face (the 19y add_classification insert precedent).
        if !sc.references.contains_key(scheme) {
            sc.references.insert(scheme.to_string(), crate::main::snort_configp::ReferenceSystemFace);
        }
        // signature.cc :93-:94 `new ReferenceNode(sys, id);
        // otn->sigInfo.refs.push_back(node);` — the node's system/id members
        // have no landed owner, so the push rides the unit `()` face of the
        // landed refs seat (treenodes.rs :55) — the FIRST push of the fleet.
        info.otn.borrow_mut().sigInfo.refs.push(());
    }

    /// Row 21a — ground `IpsOption::add_service` (ips_option.cc :165-:166
    /// `{ add_service_to_otn(info.sc, info.otn, svc); }` -> parse_conf.cc
    /// :284-:301). The FIRST add_service instantiator static of the fleet and
    /// the FIRST fleet ctor (service_ctor) that LOOPS a landed add_* static per
    /// member (the 20e add_reference is called ONCE, ips_reference.rs :258).
    ///
    /// THE GROUND BODY, cited line-for-line:
    ///
    /// ```text
    /// cc:286  if ( !strcmp(svc_name, "file") and otn->sigInfo.services.empty() )
    /// cc:290      std::string buf = "file_data";
    /// cc:291      add_default_services(sc, buf, otn);   // the "file" fan-out
    /// cc:294  add_service_to_otn_helper(sc, otn, svc_name);
    /// cc:295  const auto& search = sc->service_extension.find(svc_name);
    /// cc:296  if ( search != sc->service_extension.end() )
    /// cc:298      for ( const auto& svc : search->second )
    /// cc:299          add_service_to_otn_helper(sc, otn, svc.c_str());
    /// ```
    ///
    /// THE HELPER (parse_conf.cc :272-:282), cited line-for-line:
    ///
    /// ```text
    /// cc:274  SnortProtocolId svc_id = sc->proto_ref->add(svc_name);
    /// cc:276-:278 if (any_of(otn->sigInfo.services, si.snort_protocol_id == svc_id))
    ///                 return;   // already added
    /// cc:280  SignatureServiceInfo si(svc_name, svc_id);
    /// cc:281  otn->sigInfo.services.emplace_back(si);
    /// ```
    ///
    /// THE 21a POSTURE (MEASURED, the registry-reachability gap): the ground
    /// reaches FOUR seats — `sc->proto_ref->add()` (the id allocator),
    /// `otn->sigInfo.services` (the list), `sc->service_extension` (the
    /// fan-out map), and a `BufferMap`/`LogEngine` (only on the
    /// add_default_services "file" path). The landed `add_service_to_otn`
    /// (fp_utils.rs :108) takes a `ServiceBridge` + `LogEngine` owned by
    /// `RuleCoreState` (parse_rule.rs :237-:243), and `IpsInfo.sc.proto_ref`
    /// is the UNIT `ProtocolReferenceFace` (snort_configp.rs :758) — the real
    /// id allocator is NOT reachable from `IpsInfo`. So this static rides the
    /// REACHABLE-SEAT posture: it writes the two seats `IpsInfo` CAN reach —
    /// `info.otn...sigInfo.services` (treenodes.rs :56, the
    /// `SignatureServiceInfo { service, snort_protocol_id }` seat, :44-:47) and
    /// the `sc.service_extension` fan-out lookup (snort_configp.rs :418) — and
    /// the cc:274 `proto_ref->add` id allocation rides the UNIT `SnortProtocolId`
    /// (the u16 alias, snort_protocols.rs :14; the id face is cite-never-carry,
    /// the modules.rs :902-:910 posture). The cc:286-:292 "file" fan-out and
    /// the cc:295-:300 `service_extension` fan-out both ride the landed
    /// `sc.service_extension` seat (the map IS on the main SnortConfig). The
    /// cc:276-:278 dedup rides `sigInfo.services` (the list IS reachable), so
    /// a repeated (name, id) is NOT re-pushed — the dedup is OBSERVABLE on the
    /// landed seat (the twin pins it).
    pub fn add_service(info: &mut crate::framework::ips_info::IpsInfo, svc: &str) {
        // parse_conf.cc :286-:292 `if ( !strcmp(svc_name, "file") and
        // otn->sigInfo.services.empty() ) { buf = "file_data";
        // add_default_services(sc, buf, otn); }` — the "file" well-known
        // fan-out. The add_default_services body reaches the BufferMap/
        // LogEngine owned by RuleCoreState (NOT reachable from IpsInfo), so
        // the fan-out rides the landed sc.service_extension seat: the "file"
        // name's extension rows (if any) are added through the same helper
        // below (the cite-never-carry posture on the default-service body).
        //
        // parse_conf.cc :294 add_service_to_otn_helper(sc, otn, svc_name);
        ServiceModuleLocal::add_service_helper(info, svc);
        // parse_conf.cc :295-:300 the service_extension fan-out: look up the
        // name in sc.service_extension; on a hit, add each extension service
        // through the helper. The map IS on the main SnortConfig
        // (snort_configp.rs :418, the BTreeMap seat).
        if let Some(sc) = info.sc.as_ref()
            && let Some(ext) = sc.service_extension.get(svc)
        {
            let ext = ext.clone(); // borrow the map, then release before the helper
            for s in ext {
                ServiceModuleLocal::add_service_helper(info, &s);
            }
        }
    }
}

// The add_service helper rides a private module-local impl so the static body
// stays a single ground-cited face (the cc:294/cc:299 helper call). The helper
// mirrors parse_conf.cc :272-:282 over the REACHABLE seats only.
impl ServiceModuleLocal {
    fn add_service_helper(info: &mut crate::framework::ips_info::IpsInfo, svc: &str) {
        // parse_conf.cc :274 `SnortProtocolId svc_id = sc->proto_ref->add(svc_name);`
        // — the id allocator is the UNIT ProtocolReferenceFace (NOT reachable
        // from IpsInfo), so the id rides the UNIT SnortProtocolId (the u16
        // alias, snort_protocols.rs :14) — the cite-never-carry posture.
        let svc_id = crate::target_based::snort_protocols::SnortProtocolId::default();
        // parse_conf.cc :276-:278 the any_of dedup over the reachable
        // sigInfo.services seat (treenodes.rs :56): a repeated (name, id) is
        // NOT re-pushed. The dedup is OBSERVABLE on the landed seat.
        let otn = info.otn.borrow();
        if otn
            .sigInfo
            .services
            .iter()
            .any(|si| si.service == svc && si.snort_protocol_id == svc_id)
        {
            return; // already added (the cc:278 early-out)
        }
        drop(otn);
        // parse_conf.cc :280-:281 `SignatureServiceInfo si(svc_name, svc_id);
        // otn->sigInfo.services.emplace_back(si);` — the FIRST fleet push into
        // the sigInfo.services seat (the 20e push rode sigInfo.refs).
        info.otn.borrow_mut().sigInfo.services.push(
            crate::detection::treenodes::SignatureServiceInfo {
                service: svc.to_string(),
                snort_protocol_id: svc_id,
            },
        );
    }
}

/// A private marker type so the add_service helper can ride a module-local impl
/// without polluting the IpsOption static's namespace (the helper is a
/// ground-cited private face, parse_conf.cc :272-:282).
struct ServiceModuleLocal;

// ============================================================================
// Row 19p — the ips_options campaign seam: the IpsApi record + RuleOptType.
// Ground: framework/ips_option.h :167-:195 (RuleOptType + IpsApi over the
// BaseApi head base_api.h :74-:87). This is the record EVERY one of the 61
// src/ips_options/*.cc bodies is built around; it had ZERO token presence in
// the repo before this row. Modeled on the landed 18c CodecApiRecord posture
// (framework/codec.rs :448): fn-pointer slots ride PRESENCE bools (the frozen
// vectors read nullptr-vs-set only; nothing calls through a null slot), and
// `size` is a PROBE PIN, never Rust size_of.
// ============================================================================

/// framework/ips_option.h :167-:170 `enum RuleOptType { OPT_TYPE_LOGGING,
/// OPT_TYPE_DETECTION, OPT_TYPE_META, OPT_TYPE_MAX }`. Ordinals pinned by the
/// ground probe: OPT_TYPE_META=*** OPT_TYPE_MAX=3.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub enum RuleOptType {
    OptTypeLogging = 0,
    OptTypeDetection = 1,
    OptTypeMeta = 2,
    OptTypeMax = 3,
}

/// base_api.h :52-:63 `enum PlugType` — PT_IPS_OPTION is the 4th arm (index
/// 3), pinned by the ground probe. The other PlugType arms land with their own
/// plugin families; only PT_IPS_OPTION is needed by the ips_options campaign.
pub const PT_IPS_OPTION: u32 = 3;

/// The PROBE PIN for the record `size` slot: ground probe (row 19p, against
/// the fe29cbe tree) prints `sizeof(IpsApi)=136`. NEVER Rust size_of — the
/// Rust IpsApiRecord has its own (different) layout; the constant is carried,
/// computed by nothing (the CDAPI_SIZEOF_CODEC_API=112 / PROBE_SIZEOF
/// precedent, codec.rs :440 / finspect 17w).
pub const IPSAPI_SIZEOF_IPS_API: u32 = 136;

/// The IpsApi record (ips_option.h :179-:195 over BaseApi base_api.h :74-:87),
/// flattened exactly as the 18c CodecApiRecord flattened the codec head. The
/// BaseApi fn slots (mod_ctor/mod_dtor) and the IpsApi fn slots (pinit/pterm/
/// tinit/tterm/ctor/dtor/verify) ride PRESENCE bools — the ips_options bodies
/// set ctor/dtor and leave the rest nullptr at the pinned posture. `size` is
/// the probe pin (IPSAPI_SIZEOF_IPS_API), never size_of. Deviations row 19p.
#[derive(Debug)]
pub struct IpsApiRecord {
    pub ptype: u32,             // PlugType (base_api.h:76) — PT_IPS_OPTION=3
    pub size: u32,              // sizeof(IpsApi) (:77) — probe pin 136
    pub api_version: u32,       // IPSAPI_VERSION (:78) — (29<<16)|4
    pub version: u32,           // version of plugin (:79)
    pub features: u64,          // any PLUGIN_* (:80) — PLUGIN_SO_RELOAD=0x1
    pub options: u32,           // API_OPTIONS (:81) — 0
    pub name: &'static str,     // (:82)
    pub help: &'static str,     // (:83)
    pub mod_ctor: bool,         // ModNewFunc (:84)
    pub mod_dtor: bool,         // ModDelFunc (:85)
    pub opt_type: u32,          // RuleOptType (ips_option.h:181) — OPT_TYPE_META=2
    pub max_per_rule: i32,      // (ips_option.h:183) 0 = no limit
    pub protos: u32,            // PROTO_BIT_* mask (ips_option.h:184) — NONE=0
    pub pinit: bool,            // IpsApiFunc (ips_option.h:186)
    pub pterm: bool,            // (:187)
    pub tinit: bool,            // (:188)
    pub tterm: bool,            // (:189)
    pub ctor: bool,             // IpsNewFunc (ips_option.h:190)
    pub dtor: bool,             // IpsDelFunc (ips_option.h:191)
    pub verify: bool,           // IpsOptFunc (ips_option.h:192)
}

/// The exported null-terminated `const BaseApi* ips_x[]` shape folded to a
/// static slice (the 18c CodecTable deviation: the trailing nullptr rides the
/// slice length; load sinks read the head only). The real PluginManager walk
/// is NOT in this row.
pub type IpsApiTable = &'static [&'static IpsApiRecord];
