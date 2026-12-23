//! The ips_options fleet campaign (row 19p opener, row 19q first body,
//! row 19r second body, row 19s third body, row 19t fourth body, row 19u
//! fifth body, row 19v sixth body): port of the 61-file ground
//! src/ips_options/*.cc family. Row 19q lands the FIRST body, ips_rem.cc
//! (the smallest META body, 109 L); row 19r lands ips_gid.cc (122 L) — the
//! FIRST body that CONSUMES IpsInfo (gid_ctor -> IpsOption::set_gid ->
//! otn sigInfo write); row 19s lands ips_rev.cc (122 L, the second of the
//! four-way 122-L tie — rev_ctor -> IpsOption::set_rev -> otn sigInfo.rev,
//! the gid_ctor twin); row 19t lands ips_sid.cc (122 L, the third of the
//! tie — sid_ctor -> IpsOption::set_sid -> otn sigInfo.sid); row 19u lands
//! ips_target.cc (122 L, the FOURTH and FINAL member of the tie —
//! target_ctor -> IpsOption::set_target -> otn sigInfo.target, the
//! structurally different body: bool arg, enum-numeric seat, src_ip ?
//! SRC : DST); row 19v lands ips_msg.cc (123 L, the FIRST STRING-seat
//! body — msg_ctor -> IpsOption::set_message -> otn sigInfo.message, a
//! std::string seat over the PT_STRING param); row 19w lands
//! ips_priority.cc (123 L — priority_ctor -> IpsOption::set_priority ->
//! otn sigInfo.priority, the tie-body record shape with the PT_INT param
//! + the i32-read-into-u32-seat face); row 19x lands ips_soid.cc (123 L —
//!   soid_ctor -> IpsOption::set_soid -> otn soid, the SECOND STRING-seat
//!   body and the FIRST NON-SigInfo seat: the otn-level Option<String>
//!   over the PT_STRING param); row 19y lands ips_classtype.cc (125 L —
//!   classtype_ctor -> IpsOption::set_classtype -> otn sigInfo class_type/
//!   class_id/priority, the FIRST REGISTRY-READING and FIRST MULTI-WRITE
//!   body: the classification-registry read over the PT_STRING param with
//!   the dump_rule_info-gated auto-add); row 19z lands ips_js_data.cc
//!   (128 L — the FIRST DETECTION body (OPT_TYPE_DETECTION cc:109), the
//!   FIRST REAL option-object ctor (js_data_ctor cc:89-:90) and FIRST
//!   non-null dtor, the FIRST parameter-less module (cc:41) and FIRST
//!   non-zero proto mask (PROTO_BIT__TCP cc:110); the eval rides a
//!   row-scoped read face — the Packet OWNER never lands before row 20).
//!   row 20a lands ips_enable.cc (129 L — the FIRST body that WRITES the
//!   otn node's OWN enable seat (NOT SigInfo): enable_ctor -> IpsOption::
//!   set_enabled -> otn set_enabled + the FIRST-alloc rule_states leg; the
//!   FIRST begin() override forcing the member YES; the FIRST "~enable"
//!   tilde-param; the FIRST IpsOption::Enable tri-state; the FIRST META
//!   body after the 19q-19y run).
//!   row 20b lands ips_pkt_data.cc (135 L — the FIRST CAT_SET_RAW cursor
//!   override + the FIRST c.reset(p) packet-runtime eval (row-scoped
//!   PktDataEvalReadFace) + the FIRST zero proto mask on a DETECTION
//!   record (0,0 cc:116) + the first non-null dtor after 20a).
//!   row 20c lands ips_metadata.cc (136 L — the FIRST wildcard "*" param +
//!   the FIRST config-READ inside a set() callback (sc->metadata_filter
//!   substring test) + the FIRST conditional otn write (metadata_ctor ->
//!   IpsOption::set_metadata_match ONLY when match) + the FIRST
//!   set_metadata_match static (a FLAG write, not a SigInfo seat)).
//!   row 20d lands ips_detection_filter.cc (138 L — the FIRST NAMED PT_ENUM
//!   param + the FIRST named-enum read in a set() ladder + the FIRST
//!   THREE-branch set() ladder (track/count/seconds) + the FIRST
//!   set_detection_filter static that CONSUMES a config face
//!   (info.sc->detection_filter_config) and calls a NOT-landed create
//!   family + the FIRST API_RESERVED (0) features slot of the fleet).
//!   row 20e lands ips_reference.cc (141 L — the FIRST set() of the fleet
//!   that returns FALSE on a malformed operand (cc:77-:78 !sep or empty
//!   tail) + the FIRST two-member std::string clear in begin() (cc:65-:66
//!   scheme/id) + the FIRST Vec push into the SigInfo.refs seat (signature
//!   .cc :94) + the FIRST config-side reference-registry write
//!   (references.insert, signature.cc :60/:88-:91) + the FIRST add_reference
//!   static (ips_option.cc :162-:163 -> signature.cc :79-:94) + the FIRST
//!   caller of the landed alert_refs accessor (snort_configp.rs :2836)).
//!   row 21a lands ips_service.cc (142 L — the FIRST fleet vector<string>
//!   member cleared in begin() (cc:67) + the FIRST fleet dedup-warn in set()
//!   (cc:76-:78 any_of + ParseWarning, the warn rides cite-never-carry) +
//!   the FIRST fleet .any() over a member + the FIRST add_service static
//!   (ips_option.cc :165-:166 -> parse_conf.cc :284-:301) + the FIRST fleet
//!   ctor looping a landed add_* static per member (cc:103-:104) + the FIRST
//!   push into the SigInfo.services seat (parse_conf.cc :281)).
//!   row 21b lands ips_file_data.cc (151 L — the FIRST file-data eval of
//!   the fleet (cc:55-:71 DetectionEngine::get_file_data over
//!   p->context) + the FIRST 5-arg c.set(s_name, sid, data, len, ext)
//!   overload (cc:67, cursor.h :101) + the FIRST set_pos_file/set_
//!   accumulation seat pair (cc:68-:69, no landed Cursor face, no-op
//!   cites) + the FIRST data-presence gate `!dp.data || !dp.len` (cc:64);
//!   the cursor type RETURNS to CAT_SET_FAST_PATTERN (cc:43, the 19z
//!   posture; 20b rode CAT_SET_RAW)).
//!   row 21c lands ips_options.cc (162 L — the SIXTIETH body of the fleet,
//!   the LAST body, and the FIRST body that is NOT an IpsApi record: the
//!   plugin-loading REGISTRY, the BaseApi class, one of the "2 other"
//!   bodies. The census that settles 61-files / 60-bodies: 61 .cc files,
//!   EXACTLY 59 define an IpsApi record, EXACTLY TWO do not — ips_options.cc
//!   (this registry, landed HERE) and sd_credit_card.cc (EXCLUDED, 136 L).
//!   The ground has NO record/Module/Option class, only the extern band
//!   (cc:31-:36 the six UNCONDITIONAL registrees, cc:39-:88 the 50 under
//!   STATIC_IPS_OPTIONS, cc:91-:92 the two under HAVE_HYPERSCAN) + the
//!   load_ips_options() body (cc:96-:162) calling PluginManager::load_plugins
//!   per table across the three #ifdef bands. The port has NO PluginManager
//!   sink (the 18c CodecTable posture, codec.rs :470), so the registry lands
//!   as a PURE-DATA walk surface — load_ips_options() returns the ordered
//!   landed IpsApiTables in the ground's order; the load_plugins /
//!   register_plugin legs (plugin_manager.cc :602-:606 / :227-:282) ride as
//!   cites. twin 0/0 until the twin lands).
//!   row 22 lands ips_file_meta.cc (189 L — OPT_TYPE_META cc:169 while
//!   get_usage() still returns DETECT cc:81-:84 — the META seat lives in the
//!   record, NOT the usage; the META class itself is NOT new here: 20d
//!   detection_filter already carries OPT_TYPE_META at its cc:123). The FIRST
//!   five-param s_params table (cc:50-:68,
//!   [Parameter; 6] with the PT_MAX sentinel — the LARGEST param table of the
//!   campaign, 20d detection_filter carries four); the final PT_INT seat cc:55
//!   "1:1023" (the range DEFERS — the port Parameter carries no range slot;
//!   20d detection_filter already carries PT_INT-with-range "1:max32" at its
//!   cc:45/:48); the FIRST end() of the fleet (cc:127-:131 — the
//!   set_rule_id_from_type call, a FRESH inherent (&mut self) face since
//!   ModuleVirt carries no writable end); the FIRST multi-token CSV split in a
//!   set() arm (cc:112-:117 istringstream + getline ',' → String::split(','),
//!   the 20e split_once is first-comma-only); the FIRST set_file_id static
//!   (ips_option.cc :125-:126, uint64_t ⇒ u64, the WIDEST numeric seat of the
//!   instantiator family). The file_meta_ctor returns nullptr (cc:152 — a META
//!   option carries NO IpsOption; the file-id is written straight into
//!   sigInfo.file_id). twin 0/0 until the twin lands).
//!
//!   row 23 lands ips_raw_data.cc (132 L — OPT_TYPE_DETECTION cc:112 while
//!   get_usage() still returns DETECT cc:70-:71, so the record seat and the
//!   usage agree here, unlike row 22's META/DETECT split). The SIMPLEST eval
//!   of the fleet (cc:47-:53 — a single unconditional c.set(s_name, p->data,
//!   p->dsize) cc:51 + return MATCH cc:52; 19z js_data / 21b file_data gate
//!   on NO_MATCH, 20b pkt_data carries the two-leg reset). The only eval
//!   whose c.set argument is the packet's OWN payload pointer directly
//!   (cc:51 p->data, packet.h :165) with its own length (p->dsize,
//!   packet.h :166 uint16_t) — NOT a reset-derived buffer, NOT a gadget
//!   inspection buffer, NOT reassembled file data. The only CAT_SET_RAW body
//!   that does NOT override get_pdu_section (20b pkt_data overrides it to
//!   PS_BODY). GROUND ARTIFACT: the cc:18 author comment reads "ips_priority.cc
//!   author Russ Combs" — a copy-paste carry-over; recorded, NOT corrected.
//!
//!   row 24 lands ips_vba_data.cc (190 L — DETECTION record cc:132 + CAT_SET_FAST_PATTERN
//!   cc:35-:36). THE FIRST MODULE DESTRUCTOR of the fleet (cc:65-:78
//!   ~VbaDataModule override — no landed module owns ANY Drop/dtor face); THE
//!   FIRST AND ONLY body to carry the TRACE-OPTION faces (cc:83-:84 set_trace,
//!   cc:87-:91 get_trace_options — ips_vba_data.h is the ONLY ground header in
//!   the whole fleet that declares them); THE FIRST to own a module-level
//!   LiteralSearch lifecycle (cc:53-:63 end() instantiates a LiteralSearch over
//!   "ATTRIBUT", 8 bytes no_case — only 22 file_meta has an end(), owning no
//!   searcher). NOT first: CAT_SET_FAST_PATTERN (19z js_data), PROTO_BIT__TCP
//!   (19z js_data :279), API_RESERVED (20d detection_filter :280).
//!   row 25 lands ips_ack.cc (194 L — DETECTION record cc:175 + PROTO_BIT__TCP
//!   cc:176). THE FIRST `~range` / PT_INTERVAL PARAMETER landed in the port
//!   (cc:100 — PT_INTERVAL in NO landed param table pre-row-25); THE FIRST
//!   option ctor taking the module's RangeCheck (cc:150-:154 `new
//!   TcpAckOption(m->data)`); THE FIRST landed body reading the TCP header at
//!   packet runtime (cc:84-:88 `p->ptrs.tcph->ack()` — js_data/vba_data/pkt_data
//!   all read the flow gadget buffer). NOT first: -1 max_per_rule (20 ground
//!   bodies), PROTO_BIT__TCP (19z js_data :279), API_OPTIONS seat.
//!   row 26 lands ips_fragoffset.cc (195 L — DETECTION record cc:176 +
//!   `-1, 0,` protos NONE cc:177, mirroring the ack RangeCheck shape over the
//!   IP header). THE FIRST LANDED/ported option body to read the IP header at
//!   packet runtime (cc:80-:87 `!p->has_ip()` + `p->ptrs.ip_api.off()` —
//!   ip_api.off() appears in EXACTLY ONE ground body, ips_fragoffset.cc; NO
//!   prior landed body reads p->ptrs.ip_api). NOT a first ground ordinal:
//!   ground ips_fragbits.cc / ips_id.cc also gate on has_ip(), both
//!   DETECTION. NOT first: the ~range/PT_INTERVAL param + the RangeCheck-ctor
//!   seats (row 25 ack cc:100 / cc:150-:154), -1 max_per_rule (20 ground
//!   bodies), PROTO_BIT__NONE (6 landed records), API_OPTIONS seat.
//!
//! Row 27: ips_seq.cc -> ips_seq.rs (195 L — DETECTION record cc:176 +
//!   `-1, PROTO_BIT__TCP,` cc:177, the ack RangeCheck shape reading the TCP
//!   seq field cc:84 `p->ptrs.tcph->seq()` — tcp.h :116-:117 seq() =
//!   ntohl(th_seq); repo-wide grep: tcph->seq() in EXACTLY ONE ground body,
//!   ips_seq.cc. NOT a first ground ordinal for the TCP-header read (the
//!   row-25 ack seat); NOT first: ~range/PT_INTERVAL + RangeCheck-ctor
//!   seats (row 25 ack cc:100 / cc:150-:154), -1 max_per_rule (20 ground
//!   bodies), PROTO_BIT__TCP (row-25 ack cc:177 + 19z js_data). RANGE "0:"
//!   (cc:94, the ack open-bound posture). Twin 15/15 (r01-r15).
//!
//! Row 28: ips_ttl.cc -> ips_ttl.rs (195 L — DETECTION record cc:176 +
//!   `-1, 0,` cc:177, the fragoffset RangeCheck shape reading the IP TTL
//!   field cc:84 `p->ptrs.ip_api.ttl()` — protocols/ip.h :115 uint8_t ttl(),
//!   ipv4.h :71-:72 return ip_ttl; repo-wide grep: ip_api.ttl() in EXACTLY
//!   ONE ground body, ips_ttl.cc. NOT a first ground ordinal for the
//!   IP-header read (the row-26 fragoffset seat); NOT first: ~range/PT_INTERVAL
//!   + RangeCheck-ctor seats (row 25 ack cc:100 / cc:150-:154), -1
//!     max_per_rule (20 ground bodies), PROTO_BIT__NONE (61 landed lines).
//!     RANGE "0:255" (cc:94, the ttl-specific bound). Twin 15/15 (r01-r15).
//!
//! Row 29: ips_window.cc -> ips_window.rs (195 L — DETECTION record cc:176
//!     + `-1, PROTO_BIT__TCP,` cc:177, the ack/seq RangeCheck shape reading
//!     the TCP window field cc:84 `p->ptrs.tcph->win()` — tcp.h :107-:108
//!     win() = ntohs(th_win); repo-wide grep: tcph->win() in EXACTLY ONE
//!     ground body, ips_window.cc. NOT a first ground ordinal for the
//!     TCP-header read (the row-25 ack seat); NOT first: ~range/PT_INTERVAL
//!     + RangeCheck-ctor seats (row 25 ack cc:100 / cc:150-:154), -1
//!     max_per_rule (20 ground bodies), PROTO_BIT__TCP (row-25 ack cc:177 +
//!     19z js_data + row-27 seq). RANGE "0:65535" (cc:94, the u16
//!     window-field ceiling bound). Ground cc:18 header artifact "ips_tag.cc
//!     author" recorded, not corrected. Twin 15/15 (r01-r15).
//!
//! Row 30: ips_icode.cc -> ips_icode.rs (196 L — DETECTION record cc:177
//!     + `-1, PROTO_BIT__ICMP,` cc:178, the ack/seq/window RangeCheck shape
//!     reading the ICMP code field cc:85 `p->ptrs.icmph->code` — icmp4.h
//!     :117 IcmpCode code; enum IcmpCode : std::uint8_t at :58; repo-wide
//!     grep: icmph->code in EXACTLY ONE ground body, ips_icode.cc. NOT a
//!     first ground ordinal for the ICMP-header read (the sibling
//!     icmp_id/icmp_seq/itype bodies all read p->ptrs.icmph); NOT first:
//!     ~range/PT_INTERVAL + RangeCheck-ctor seats (row 25 ack cc:99 /
//!     cc:152-:155), -1 max_per_rule (20 ground bodies), PROTO_BIT__ICMP
//!     (sibling icmp_id/icmp_seq/itype records). RANGE "0:255" (cc:95, the
//!     u8 code-field bound). Twin 15/15 (r01-r15).
//!
//! Row 31: ips_itype.cc -> ips_itype.rs (196 L — DETECTION record cc:177
//!     + `-1, PROTO_BIT__ICMP,` cc:178, the ack/seq/window/icode RangeCheck
//!     shape reading the ICMP type field cc:85 `p->ptrs.icmph->type` —
//!     icmp4.h :116 IcmpType type; enum IcmpType : std::uint8_t at :37;
//!     repo-wide grep: config.eval(p->ptrs.icmph->type) in EXACTLY ONE
//!     ground body, ips_itype.cc). NOT a first ground ordinal for the
//!     ICMP-header read (the sibling icmp_id/icmp_seq bodies cc:107-:110 and
//!     the sibling icode read all read p->ptrs.icmph); NOT first:
//!     ~range/PT_INTERVAL + RangeCheck-ctor seats (row 25 ack cc:99 /
//!     cc:152-:155), -1 max_per_rule (20 ground bodies), PROTO_BIT__ICMP
//!     (sibling icode record cc:178). RANGE "0:255" (cc:95, the u8
//!     type-field bound — shared with icode). No ground header artifact this
//!     row. Twin 15/15 (r01-r15).
//!
//! Row 32: ips_dsize.cc -> ips_dsize.rs (198 L — DETECTION record cc:179
//!     + `-1, 0,` cc:180, the ack/seq/window/icode/itype RangeCheck shape
//!     reading the packet PAYLOAD SIZE cc:87 `config.eval(p->dsize)` —
//!     packet.h :166 `uint16_t dsize = 0;`; repo-wide grep:
//!     config.eval(p->dsize) in EXACTLY ONE ground body, ips_dsize.cc). NOT
//!     a first ground ordinal for the p->dsize read (raw_data cc:51 / cvs
//!     cc:147 / rpc cc:166-:169 / replace cc:187 all read p->dsize for buffer
//!     bounds / decode legs — NONE runs it through RangeCheck::eval); the
//!     cc:84 REBUILT_STREAM/is_pdu_start fake-packet gate is dsize-unique
//!     among the option bodies (ips_flow.cc:163 reads the flag ALONE). NOT
//!     first: ~range/PT_INTERVAL + RangeCheck-ctor seats (row 25 ack cc:101 /
//!     cc:154-:157), -1 max_per_rule (20 ground bodies). protos seat 0
//!     (PROTO_BIT__NONE, 20b raw_data zero-mask posture). RANGE "0:65535"
//!     (cc:97, the u16 payload-size bound — shared with window). No ground
//!     header artifact this row (ips_dsize.h does NOT exist). Twin 15/15
//!     (r01-r15).
//! Row 33: ips_id.cc -> ips_id.rs (198 L — DETECTION record cc:179
//!     + `-1, 0,` cc:180, the ack/fragoffset/dsize RangeCheck shape reading
//!     the IP IDENTIFICATION field cc:83
//!     `config.eval(p->ptrs.ip_api.id())` — ip.h :58 `uint32_t id() const;`,
//!     ip.cc :176-:189 the resolver; repo-wide grep:
//!     config.eval(p->ptrs.ip_api.id()) in EXACTLY ONE ground body,
//!     ips_id.cc). NOT a first ground ordinal for the cc:80 `!p->has_ip()`
//!     gate (fragbits cc:320 + fragoffset cc:80 gate the same way) nor for
//!     the IP-header READ seat (row 26 fragoffset = FIRST LANDED body to
//!     read the IP header at packet runtime); NOT first: ~range/PT_INTERVAL
//!     + RangeCheck-ctor seats (row 25 ack cc:97 / cc:154-:157), -1
//!     max_per_rule (20 ground bodies). protos seat 0 (PROTO_BIT__NONE,
//!     20b/fragoffset/dsize zero-mask posture). RANGE "0:" (cc:93, the
//!     OPEN-ENDED ack posture — the u32 id has no field ceiling, so it
//!     diverges from dsize "0:65535" / fragoffset "0:8192"). No ground
//!     header artifact this row (ips_id.h does NOT exist). Twin 15/15
//!     (r01-r15).
//! Row 34: ips_tos.cc -> ips_tos.rs (198 L — DETECTION record cc:179
//!     + `-1, 0,` cc:180, the ack/fragoffset/dsize/ttl RangeCheck shape
//!     reading the IP TYPE-OF-SERVICE field cc:87
//!     `config.eval(p->ptrs.ip_api.tos())` — ip.h :114 `uint16_t tos()
//!     const`, ip.cc :92-:100 the resolver; repo-wide grep:
//!     config.eval(p->ptrs.ip_api.tos()) AND ip_api.tos() each in EXACTLY
//!     ONE ground body, ips_tos.cc). NOT a first ground ordinal for the
//!     cc:84 `!p->ptrs.ip_api.is_ip()` gate (ttl cc:81 gates the same way)
//!     nor for the IP-header READ seat (row 26 fragoffset = FIRST LANDED
//!     body to read the IP header at packet runtime); NOT first:
//!     ~range/PT_INTERVAL + RangeCheck-ctor seats (row 25 ack cc:101 /
//!     cc:154-:158), -1 max_per_rule (20 ground bodies). protos seat 0
//!     (PROTO_BIT__NONE, the 20b/fragoffset/dsize zero-mask posture).
//!     RANGE "0:255" (cc:97 — CONVERGES with the itype ICMP-type ceiling;
//!     DIVERGES from the open-ended "0:" ack/id posture because the u16 tos
//!     field carries a real 0..255 ceiling). cc:73 ground PARATHIZES the
//!     equality return (`return ( config == rhs.config );` — the SAME
//!     parenthesised form as id cc:73, UNLIKE dsize cc:74; ground-verified
//!     with cat -A). u16 -> i64 widening for RangeCheck::eval (range.rs
//!     :290). The module class is `TosModule` (cc:110) — NOT `IpTosModule`
//!     (the ground names it literally; the IpTos* prefix stays on the
//!     OPTION class only, cc:37). No ground header artifact this row
//!     (ips_tos.h does NOT exist). Twin 15/15 (r01-r15).
//! Row 35: ips_bufferlen.cc -> ips_bufferlen.rs (210 L — DETECTION record
//!     cc:191 + `-5, 0,` cc:192 — THE ONLY ground body carrying -5
//!     max_per_rule — the FIRST option body whose eval reads the CURSOR
//!     buffer size/length instead of a packet header field: cc:89 `unsigned
//!     n = relative ? c.length() : c.size();` then cc:91 `range.eval(n)`.
//!     THE ONLY ground body running `relative ? c.length() : c.size()`
//!     (repo-wide grep: EXACTLY ONE hit, ips_bufferlen.cc:89). NOT a first
//!     ground ordinal for the ~range/PT_INTERVAL param + RangeCheck-ctor
//!     seat (row 25 ack cc:105 / cc:166-:170), the PT_IMPLIED param seat
//!     (14 ground bodies), the is_relative override (15 ground bodies), the
//!     get_cursor_type override (22 ground bodies), nor the
//!     c.length()/c.size() read (10 ground bodies). RANGE "0:65535" (cc:101
//!     — CONVERGES with the dsize u16 ceiling; the cursor size/length is an
//!     `unsigned` face). protos seat 0 (PROTO_BIT__NONE — protocol-agnostic
//!     buffer read). Option class LenOption (cc:40), module class LenModule
//!     (cc:114) — BOTH differ from the file stem `bufferlen` (the ground
//!     names them literally). No ground header artifact this row
//!     (ips_bufferlen.h does NOT exist). Twin 15/15 (r01-r15).
//! Row 36: ips_ber_data.cc -> ips_ber_data.rs (211 L — DETECTION record
//!     cc:192 + `0, 0,` cc:193 — THE FIRST landed option body to ride a BER
//!     TLV decode: eval cc:85-:105 builds the landed BerReader
//!     (helpers/ber.rs) over the cursor, `read_uncapped(c.start(), e)` cc:92,
//!     checks `e.type != type` cc:95, bounds-checks `e.header_length >
//!     c.length()` cc:98, then advances the cursor `c.add_pos(e.header_length)`
//!     cc:101 → MATCH. THE ONLY ground body whose hash seat reads the option's
//!     own `type` member (cc:64 `a = type, b = IpsOption::hash(), c = 0;` —
//!     repo-wide grep: EXACTLY ONE hit). THE ONLY ground option body calling
//!     `c.add_pos(e.header_length)` (cc:101 — the other add_pos(e.header_length)
//!     hits are service_inspectors mms code; the sibling ber_skip body cc:110
//!     advances `e.total_length` instead). THE FIRST landed get_cursor_type
//!     override to ride CAT_ADJUST (cc:51-:52 — all 8 ground CAT_ADJUST bodies
//!     were unlanded before this row). NOT a first: is_relative override (15
//!     ground bodies), literal-true is_relative (3: ber_data/ber_skip/replace),
//!     BerReader + read_uncapped (the sibling ber_skip body cc:96 uses the same
//!     face), PT_INT param with "0:255" default (cc:113; sibling ber_skip cc:122
//!     rides the same default). RANGE absent — ber_data carries NO ~range param
//!     (the single ~type param cc:113-:114). protos seat 0 (PROTO_BIT__NONE —
//!     cc:193 `0, 0,`), max_per_rule 0 (cc:193 `0,` — the common seat). Option
//!     class BerDataOption (cc:37), module class BerDataModule (cc:122) — the
//!     ground names them literally. The add_pos face (cursor.h :141-:144) is
//!     landed with this row (the Rust Cursor had no add_pos). No ground header
//!     artifact this row (ips_ber_data.h does NOT exist). Twin 15/15 (r01-r15).
//! Row 37: ips_icmp_id.cc -> ips_icmp_id.rs (224 L — DETECTION record
//!     cc:205 + `-1, PROTO_BIT__ICMP,` cc:206). THE FIRST landed option body
//!     to gate eval on the ICMP TYPE before reading the ID field: eval
//!     cc:100-:117 checks `p->ptrs.icmph` cc:104, then the cc:107-:110
//!     four-way TYPE gate — ICMP_ECHO (8) / ICMP_ECHOREPLY (0) OR the
//!     icmp::Icmp6Types::ECHO_REQUEST (128) / ECHO_REPLY (129) casts — before
//!     `ntohs(p->ptrs.icmph->s_icmp_id)` cc:112 (the idseq.id u16, icmp4.h
//!     :155) rides config.eval cc:113. THE ONLY landed option body carrying
//!     BOTH a u16 ID seat AND the four-way type gate (the sibling icmp_seq
//!     body cc:112-:117 shares the shape but has not landed; icode/itype
//!     gate nothing — they read the resolved code/type directly). NOT a
//!     first: RangeCheck + ~range/PT_INTERVAL param (the 19r-35 seat; RANGE
//!     "0:65535" cc:123 — the u16 ceiling, same as bufferlen cc:101);
//!     `-1, PROTO_BIT__ICMP,` record seat (cc:206 — ack/dsize/icode/itype
//!     already landed it); is_relative ABSENT (the base face rides — UNLIKE
//!     ber_data); the hash c=0 seat (icode cc:84 / itype precedent; the a
//!     seat rides config.hash cc:82 — ber_data cc:64 was the type-member
//!     outlier). Option class IcmpIdOption (cc:61), module class IcmpIdModule
//!     (cc:136). No ground header artifact this row (ips_icmp_id.h does NOT
//!     exist). Twin 15/15 (r01-r15).
//! Row 38: ips_icmp_seq.cc -> ips_icmp_seq.rs (225 L — DETECTION record
//!     cc:206 + `-1, PROTO_BIT__ICMP,` cc:207). The SIBLING of the row-37
//!     icmp_id body: a line-for-line twin that reads the SEQUENCE seat
//!     instead of the ID seat. eval cc:100-:118 — the cc:104 p->ptrs.icmph
//!     null gate, the SAME cc:107-:110 four-way TYPE gate (ICMP_ECHO 8 /
//!     ICMP_ECHOREPLY 0 / icmp6 ECHO_REQUEST 128 / ECHO_REPLY 129), then
//!     `ntohs(p->ptrs.icmph->s_icmp_seq)` cc:112 (the idseq.seq u16,
//!     icmp4.h :156) rides config.eval cc:114. NOT a first: the four-way
//!     type gate is SHARED with the landed icmp_id body (row 37); the u16
//!     seat is the seq twin of the landed id seat; RANGE "0:65535" cc:124 +
//!     `-1, PROTO_BIT__ICMP,` cc:207 are the row-37 seats. The ONLY
//!     genuinely new face is the seq read (s_icmp_seq). Option class
//!     IcmpSeqOption (cc:61), module class IcmpSeqModule (cc:137). No ground
//!     header artifact this row (ips_icmp_seq.h does NOT exist). Twin
//!     15/15 (r01-r15).
//! Row 39: ips_ber_skip.cc -> ips_ber_skip.rs (228 L — DETECTION record
//!     cc:209 + `0, 0,` cc:210). The SIBLING of the row-36 ber_data body:
//!     reads the SAME BER TLV header via BerReader::read_uncapped (cc:93-:96)
//!     and rides the SAME CAT_ADJUST override (cc:51-:52), but SKIPS WHOLE
//!     elements — `add_pos(e.total_length)` cc:110 (the FULL header+payload
//!     advance, NOT ber_data cc:101 `e.header_length`) — and gains an
//!     `optional` flag (cc:56) that makes a MISSING type a MATCH (cc:99-:105).
//!     THE FIRST landed option body with a PT_IMPLIED param (14 ground bodies
//!     hold it, none landed before); ONLY landed body whose `optional` member
//!     reads the param (ber_skip + regex hold it, regex unlanded); ONLY
//!     `add_pos(e.total_length)` caller. Option class BerSkipOption (cc:37),
//!     module class BerSkipModule (cc:133). No ground header artifact this
//!     row (ips_ber_skip.h does NOT exist). Twin 15/15 (r01-r15).
//! Row 40: ips_so.cc -> ips_so.rs (247 L — DETECTION record cc:231 + `-1,
//!     0x0,` cc:232). The DYNAMIC-FUNCTION dispatch body: ctor takes a plugin
//!     id + so name + relative flag + eval-func + data (cc:45), eval (cc:113)
//!     is a pure `func(data, c, p)` delegate. FIRST landed body to ride
//!     API_RESERVED (cc:224) in the features slot; ONLY landed body whose hash
//!     mixes STRING seats (mix_str soid + so, cc:88-:89); ONLY landed ctor with
//!     TWO ParseError failure paths (cc:198 no-soid + cc:205 can't-link);
//!     ONLY body whose eval is a function-pointer call. Option class SoOption
//!     (cc:42), module class SoModule (cc:137). No ground header artifact this
//!     row (ips_so.h does NOT exist). Twin 15/15 (r01-r15).
//! Row 41: ips_luajit.cc -> ips_luajit.rs (254 L — DETECTION record cc:243 +
//!     `-1, PROTO_BIT__TCP,` cc:244). The LUA-SCRIPT detection body: module
//!     ctor TAKES a plugin key (cc:75), set() rides the QUOTED-STRING face
//!     (cc:101 get_unquoted_string), option ctor builds a per-thread Lua state
//!     vector (cc:135-:142). THE ONLY landed module ctor taking a NAME arg;
//!     ONLY landed body with the bare "~" param (cc:63); ONLY landed body
//!     mixing a single CONFIG string seat (cc:153 mix_str(config)); ONLY landed
//!     record riding a literal "tbd" name (cc:238); ONLY landed export that is
//!     a POINTER (cc:254), not the ips_x[] array. CAT_READ override cc:121.
//!     Option class LuaJitOption (cc:109), module class LuaJitModule (cc:72).
//!     No ground header artifact this row (ips_luajit.h does NOT exist).
//!     Twin 15/15 (r01-r15).
//!
//! Row 42 — ips_ipopts.cc (282 L, md5 9172f3d44863abe150e9d49b36dc301f; no
//! ips_ipopts.h - the .cc is SELF-CONTAINED) -> ips_ipopts.rs. The IP-OPTIONS
//! detection body: its param is the FIRST landed `PT_SELECT` row (cc:184
//! `{"~opt", Parameter::PT_SELECT, s_opts, ...}` — the cc:179-:180 s_opts is
//! the `rr|eol|nop|ts|sec|esec|lsrr|lsrre|ssrr|satid|any` select list), and
//! its set() rides the `ipopts_parse` 11-way strcasecmp cascade (cc:126-:173)
//! mapping a keyword to an `ip::IPOptionCodes` + the any_flag. THE ONLY landed
//! body whose param is PT_SELECT (rows 19a-41 rode PT_STRING/PT_INT/PT_IMPLIED/
//! PT_RANGE/PT_IP, never PT_SELECT). THE FIRST landed body carrying a STRUCT
//! config seat (`IpOptionData` cc:38-:42 — the ip_option code + any_flag pair;
//! rows 19a-41 rode scalar or string seats; row 45 ips_ip_proto landed the
//! SECOND, `IpProtoData`). THE ONLY landed body whose eval
//! rides an IpOptionIterator range-for over the IPv4 option list (cc:111-:117).
//! CAT_READ is NOT overridden (NO get_cursor_type override — the base default
//! rides). Option class IpOptOption (cc:44), module class IpOptModule (cc:193).
//! No ground header artifact this row (ips_ipopts.h does NOT exist).
//! Twin 16/16 (r01-r16).
//!
//! Row 43 (2026-12-07): ips_file_type.cc (283 L, md5 f813566a) -> ips_file_type.rs.
//! The file-type detection body: config seat = FileTypeBitSet
//! (file_api.h:119 std::bitset<FILE_ID_MAX=1024>, landed as FixedBitSet<1024>);
//! FIRST + ONLY landed body overriding get_pdu_section (PS_BODY, cc:50-:51);
//! hash mixes the STRING form of the bitset (mix_str(types.to_string()), cc:66);
//! set() rides the landed Value token loop (value.rs :587/:590) into the
//! parse_type_and_version TYPENAME,VER1,VER2 comma cascade (cc:183-:223) feeding
//! get_magic_rule_ids_from_type; eval's file-flow ladder (cc:83-:101) rides as
//! the presence seat (FileFlows/FileContext un-landed in detectable form).
//! No ground header artifact this row (ips_file_type.h does NOT exist).
//! Twin target 16/16 (r01-r16).
//!
//! Row 45 (2026-12-07): ips_ip_proto.cc (306 L, md5 5de39213) -> ips_ip_proto.rs.
//! The IP-PROTOCOL-NUMBER detection body: config seat = IpProtoData
//! (protocol u8 + comparison_flag u8) — the SECOND landed body carrying a
//! STRUCT config (row 42 ipopts cc:38-:42 carried the FIRST); FIRST four-way
//! comparison switch of the fleet (cc:110-:135 — EQUAL / NOT_EQUAL /
//! GREATER_THAN / LESS_THAN over p->get_ip_proto_next(), cc:108); FIRST
//! non-zero PROTO_BIT__IP protos seat (cc:288 `0, PROTO_BIT__IP,` — the 19q-44
//! rows rode PROTO_BIT__NONE / TCP / ICMP / UDP only); THE ONLY ground body
//! calling getprotobyname (cc:188), SnortStrtoul (cc:176), or reading
//! get_ip_proto_next in an option eval (cc:108). hash rides the NUMERIC mix
//! face (NO mix_str — the ipopts cc:66-:76 seat shape). CAT_READ is NOT
//! overridden (NO get_cursor_type override — the base default rides, the
//! row-42 ipopts posture). No ground header artifact this row
//! (ips_ip_proto.h does NOT exist). Twin target 16/16 (r01-r16).

pub mod ips_ack;
pub mod ips_appid_option;
pub mod ips_base64;
pub mod ips_ber_data;
pub mod ips_ber_skip;
pub mod ips_file_type;
pub mod ips_ip_proto;
pub mod ips_isdataat;
pub mod ips_rpc;
pub mod ips_replace;
pub mod ips_ipopts;
pub mod ips_luajit;
pub mod ips_so;
pub mod ips_bufferlen;
pub mod ips_classtype;
pub mod ips_detection_filter;
pub mod ips_enable;
pub mod ips_file_data;
pub mod ips_file_meta;
pub mod ips_flags;
pub mod ips_flow;
pub mod ips_fragbits;
pub mod ips_fragoffset;
pub mod ips_gid;
pub mod ips_id;
pub mod ips_dsize;
pub mod ips_icode;
pub mod ips_icmp_id;
pub mod ips_icmp_seq;
pub mod ips_itype;
pub mod ips_js_data;
pub mod ips_msg;
pub mod ips_metadata;
pub mod ips_options_registry;
pub mod ips_dce_iface;
pub mod ips_dce_opnum;
pub mod ips_dce_stub_data;
pub mod ips_pkt_data;
pub mod ips_priority;
pub mod ips_raw_data;
pub mod ips_reference;
pub mod ips_regex;
pub mod ips_rem;
pub mod ips_rev;
pub mod ips_seq;
pub mod ips_service;
pub mod ips_sid;
pub mod ips_soid;
pub mod ips_target;
pub mod ips_tos;
pub mod ips_ttl;
pub mod ips_vba_data;
pub mod ips_window;

// row 53 — ips_sd_pattern.cc (533 L) + sd_credit_card.cc (136 L).
pub mod ips_sd_pattern;
pub mod sd_credit_card;

// row 54 — ips_tag.cc (197 L).
pub mod ips_tag;
// row 55 — ips_cvs.cc (537 L).
pub mod ips_cvs;
// row 56 — ips_flowbits.cc (557 L).
pub mod ips_flowbits;
// row 57 — ips_hash.cc (641 L).
pub mod ips_hash;
// row 58 — ips_pcre.cc (799 L).
pub mod ips_pcre;
// row 59 — ips_content.cc (900 L).
pub mod ips_content;
// row 60 — ips_byte_jump.cc (1158 L).
pub mod ips_byte_jump;

// row 61 — ips_byte_extract.cc (1167 L).
pub mod ips_byte_extract;

// row 62 — ips_byte_test.cc (1200 L).
pub mod ips_byte_test;

// row 63 — ips_byte_math.cc (1621 L).
pub mod ips_byte_math;
