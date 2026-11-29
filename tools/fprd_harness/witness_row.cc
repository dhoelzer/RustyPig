// witness_row.cc — row 19d witness mirror: the NEVER-land homes the fast-
// pattern EVALUATION row TU + its REAL legs drag, mirror-sealed. EVERY
// namespace placement rides the row's OWN raw-NAME nm -C census face (the
// 69-seat wall); the compiler ENFORCED the restructure (the family law).
// The 29 file-statics (incl the tr_-context / tr_-len pair cc :103-:104)
// ride _ZL internal linkage in the row .o and are NEVER mirrored.
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <cstdint>
#include <string>
#include <vector>

#include "main/snort_types.h"
#include "main/snort_config.h"
#include "main/snort.h"
#include "main/policy.h"
#include "main/thread.h"
#include "main/thread_config.h"
#include "framework/module.h"
#include "framework/mpse.h"
#include "framework/mpse_batch.h"
#include "framework/pdu_section.h"
#include "framework/cursor.h"
#include "framework/ips_action.h"
#include "framework/ips_option.h"
#include "parser/parser.h"
#include "framework/act_info.h"
#include "managers/mpse_manager.h"
#include "managers/plugin_manager.h"
#include "log/messages.h"
#include "log/log_stats.h"
#include "utils/stats.h"
#include "search_engines/pat_stats.h"
#include "detection/pcrm.h"
#include "detection/signature.h"
#include "detection/pcrm.h"
#include "detection/tag.h"
#include "detection/extract.h"
#include "detection/tag.h"
#include "detection/treenodes.h"
#include "detection/ips_context.h"
#include "detection/event_trace.h"
#include "detection/detection_options.h"
#include "detection/fp_config.h"
#include "detection/fp_utils.h"
#include "detection/rules.h"
#include "detection/event_trace.h"
#include "detection/detect_trace.h"
#include "detection/detection_engine.h"
#include "detection/fp_config.h"
#include "events/event.h"
#include "events/event_queue.h"
#include "filters/rate_filter.h"
#include "filters/sfthreshold.h"
#include "latency/rule_latency.h"
#include "latency/packet_latency.h"
#include "packet_io/active.h"
#include "packet_io/packet_tracer.h"
#include "packet_io/active_action.h"
#include "protocols/packet.h"
#include "protocols/layer.h"
#include "stream/stream.h"
#include "flow/flow.h"
#include "ips_options/ips_flowbits.h"
#include "parser/parse_rule.h"
#include "parser/parse_conf.h"
#include "ports/port_group.h"
#include "ports/port_table.h"
#include "ports/port_object.h"
#include "ports/port_object2.h"
#include "hash/ghash.h"
#include "hash/hash_key_operations.h"
#include "utils/sflsq.h"
#include "trace/trace_api.h"
#include "trace/trace.h"
#include "profiler/time_profiler_defs.h"
#include "profiler/profiler_defs.h"
#include "target_based/snort_protocols.h"

using namespace snort;

// ---- the row's THREAD_LOCAL stat homes NEVER land (the pc / pmqs homes
// live in the NEVER-land module bodies; the row .o references them) ----
// the pc / pmqs homes ride the GROUND snort:: namespace (main/policy.h
// + packet-tr-ac-er head seats: snort-scoped — the walked nm face)
namespace snort {
THREAD_LOCAL PacketCount pc;
THREAD_LOCAL PatMatQStat pmqs;
}
THREAD_LOCAL bool TimeProfilerStats::enabled = false;

// ---- log/messages.cc NEVER lands ----
void snort::LogMessage(const char* format, ...)
{
    char buf[512]; va_list ap; va_start(ap, format);
    vsnprintf(buf, sizeof(buf), format, ap); va_end(ap);
    printf("W LogMessage: %s", buf);
}
void snort::LogMessage(const char* format, va_list& ap)
{
    char buf[512]; va_list cp; va_copy(cp, ap);
    vsnprintf(buf, sizeof(buf), format, cp); va_end(cp);
    printf("W LogMessage[ive]: %s", buf);
}
void snort::LogMessage(FILE*, const char* format, ...)
{
    char buf[512]; va_list ap; va_start(ap, format);
    vsnprintf(buf, sizeof(buf), format, ap); va_end(ap);
    printf("W LogMessage[fh]: %s", buf);
}
void snort::ErrorMessage(const char* format, ...)
{
    char buf[512]; va_list ap; va_start(ap, format);
    vsnprintf(buf, sizeof(buf), format, ap); va_end(ap);
    printf("W NF ErrorMessage (NEVER fires): %s", buf);
}
void snort::LogCount(const char* what, uint64_t count, FILE*)
{ printf("W LogCount %s=%lu\n", what, (unsigned long)count); }
void snort::LogLabel(const char* label, FILE*)
{ printf("W LogLabel %s\n", label); }
void snort::ParseError(const char* format, ...)
{
    char buf[512]; va_list ap; va_start(ap, format);
    vsnprintf(buf, sizeof(buf), format, ap); va_end(ap);
    printf("W NF ParseError FIRED (the wall NEVER fires by law): %s\n", buf);
}
void snort::ParseWarning(WarningGroup g, const char* format, ...)
{
    char buf[512]; va_list ap; va_start(ap, format);
    vsnprintf(buf, sizeof(buf), format, ap); va_end(ap);
    printf("W NF ParseWarning[g=%d] (NEVER fires): %s\n", (int)g, buf);
}

// ---- the engine-plugin registry NEVER lands: ONE static deterministic
// fake api table (THREE names) the real fp-config home ctor + the
// set-method seats drive THROUGH the PluginManager mirror. NO real
// engine EVER loads. ----
static void fake_start() { printf("W fake-engine start (deterministic seat)\n"); }
static const MpseApi s_fake_apis[3] = {
    { { PT_SEARCH_ENGINE, 0, 0, 0, 0, nullptr, "ac_bnfa", "witness engine 1",
        nullptr, nullptr },
      MPSE_MTBLD, nullptr, nullptr, fake_start, nullptr, nullptr, nullptr,
      nullptr, nullptr, nullptr },
    { { PT_SEARCH_ENGINE, 0, 0, 0, 0, nullptr, "ac_kb", "witness engine 2",
        nullptr, nullptr },
      MPSE_REGEX | MPSE_MTBLD, nullptr, nullptr, nullptr, nullptr, nullptr,
      nullptr, nullptr, nullptr, nullptr },
    { { PT_SEARCH_ENGINE, 0, 0, 0, 0, nullptr, "bc", "witness engine 3",
        nullptr, nullptr },
      MPSE_REGEX, nullptr, nullptr, nullptr, nullptr, nullptr,
      nullptr, nullptr, nullptr, nullptr },
};

const BaseApi* PluginManager::get_api(const char* n)
{
    if (n) for (const auto& a : s_fake_apis)
        if (!strcmp(n, a.base.name)) return &a.base;
    printf("W get_api MISS name=%s (the lookup-MISS FALSE arm)\n", n ? n : "(null)");
    return nullptr;
}
Module* PluginManager::get_module(const char*) { return nullptr; }
PlugInterface* PluginManager::get_interface(const char*) { return nullptr; }
void PluginManager::set_instantiated(const char*) { }
unsigned PluginManager::for_each(PlugType, BaseFunc, void*) { return 0; }

// ---- the detection-options print/seal homes (the 19b-era owner LANDED in
// the Rust port; NEVER-LAND in THIS harness — the detection_options.cc
// body drags the whole XHash fleet) ----
void* add_detection_option_tree(SnortConfig*, detection_option_tree_node_t*)
{ printf("W NF add_detection_option_tree (NEVER fires)\n"); return nullptr; }
void free_detection_option_root(void** t)
{ if (t) *t = nullptr; printf("W NF free_detection_option_root (NEVER fires)\n"); }
int detection_option_node_evaluate(
    const detection_option_tree_node_t*, detection_option_eval_data_t&, const class Cursor&)
{ printf("W NF detection_option_node_evaluate (NEVER fires)\n"); return 0; }

// ---- the tree/seal walls the fp-config + fp-utils REAL legs drag (the
// print-option-tree seat rides the REAL det-ect-trace leg's OWN stub —
// NEVER re-declared HERE, the one-home law) ----
void detection_option_tree_update_otn_stats(std::vector<HashNode*>&,
    std::unordered_map<SigInfo*, OtnState>&, unsigned)
{ printf("W NF detection_option_tree_update_otn_stats (NEVER fires)\n"); }

// ---- main/snort.cc NEVER lands ----
bool Snort::is_reloading()
{ printf("W Snort.is_reloading -> false (the reload wall, NEVER true)\n"); return false; }

// ---- main/policy.cc NEVER lands: the ONE static mirror policy pair (the
// getRtnFromOtn INLINE rides get_ips_policy EVERY fpAddMatch call — the
// W face counts it deterministically) ----
static IpsPolicy* w_ips_mirror()
{
    static IpsPolicy s_ips;
    return &s_ips;
}
static unsigned s_ips_policy_hits = 0;
IpsPolicy* snort::get_ips_policy()
{ printf("W get_ips_policy hits=%u (mirror)\n", ++s_ips_policy_hits); return w_ips_mirror(); }
IpsPolicy* snort::get_ips_policy(const SnortConfig*, unsigned)
{ printf("W NF get_ips_policy-2 (NEVER fires)\n"); return w_ips_mirror(); }
void snort::set_ips_policy(IpsPolicy*) { printf("W NF set_ips_policy (NEVER fires)\n"); }
NetworkPolicy* snort::get_network_policy()
{
    static NetworkPolicy s_np;
    printf("W get_network_policy (mirror)\n");
    return &s_np;
}
IpsPolicy::IpsPolicy(PolicyId id) { policy_id = id; }
IpsPolicy::~IpsPolicy() { }
NetworkPolicy::NetworkPolicy(PolicyId, PolicyId) { }
NetworkPolicy::~NetworkPolicy() { }

// ---- main/thread_config.cc + main/thread.cc NEVER land ----
unsigned ThreadConfig::get_instance_max() { return 1; }
namespace snort { unsigned get_instance_id() { return 0; } }
uint16_t get_run_num() { return 0; }
void set_run_num(uint16_t) { }
void set_instance_id(unsigned id) { (void)id; printf("W NF set_instance_id (NEVER fired)\n"); }
SThreadType snort::get_thread_type() { return STHREAD_TYPE_PACKET; }
void set_thread_type(SThreadType) { printf("W NF set_thread_type (NEVER fires)\n"); }
void show_stats(const PegCount*, const PegInfo*, unsigned, const char*)
{ printf("W show_stats (NEVER fired)\n"); }
void show_stats(const PegCount*, const PegInfo*, const std::vector<unsigned>&, const char*, FILE*)
{ printf("W show_stats_ivecs (NEVER fired)\n"); }

// ---- detection/detection_module.cc NEVER lands ----
THREAD_LOCAL const Trace* detection_trace = nullptr;
void TraceApi::filter(const Packet&) { printf("W NF TraceApi.filter (NEVER fires)\n"); }
uint8_t TraceApi::get_constraints_generation() { return 0; }

// ---- parser/parse_rule.cc NEVER lands ----
int snort::get_rule_count() { printf("W get_rule_count -> 0 (mirror)\n"); return 0; }
void parser_get_rule_ids(int, unsigned& gid, unsigned& sid)
{ gid = 0; sid = 0; printf("W NF parser_get_rule_ids (NEVER fired)\n"); }
int parser_get_rule_index(unsigned, unsigned)
{ printf("W NF parser_get_rule_index (NEVER fired)\n"); return -1; }

// ---- detection/signature.cc NEVER lands ----
OptTreeNode* OtnLookup(GHash*, uint32_t gid, uint32_t sid)
{ printf("W NF OtnLookup g=%u s=%u (NEVER fires)\n", gid, sid); return nullptr; }
void add_service_to_otn(SnortConfig*, OptTreeNode*, const char*)
{ printf("W NF add_service_to_otn (NEVER fires)\n"); }

// ---- ports/port_table.cc + port_object*.cc NEVER land ----
void PortObjectFinalize(PortObject*) { printf("W NF PortObjectFinalize (NEVER fired)\n"); }
void PortTableFinalize(PortTable*) { printf("W NF PortTableFinalize (NEVER fired)\n"); }
PortObject2* PortObject2Dup(PortObject&) { printf("W NF PortObject2Dup (NEVER fired)\n"); return nullptr; }
void PortObject2Free(PortObject2*) { printf("W NF PortObject2Free (NEVER fired)\n"); }
void PortObject2Finalize(PortObject2*) { printf("W NF PortObject2Finalize (NEVER fired)\n"); }
void PortObject2PrintPorts(PortObject2*) { printf("W NF PortObject2PrintPorts (NEVER fired)\n"); }
void PortObject2Iterate(PortObject2*, PortObjectIterator, void*)
{ printf("W NF PortObject2Iterate (NEVER fired)\n"); }

// ---- ports/port_group.cc NEVER lands (the RuleGroup shape seals) ----
RuleGroup::~RuleGroup() { printf("W NF ~RuleGroup (NEVER fired)\n"); }
void RuleGroup::add_rule() { printf("W NF RuleGroup.add_rule (NEVER fired)\n"); }
bool RuleGroup::add_nfp_rule(void*) { printf("W NF RuleGroup.add_nfp_rule (NEVER fired)\n"); return false; }
void RuleGroup::delete_nfp_rules() { printf("W NF RuleGroup.delete_nfp_rules (NEVER fired)\n"); }
PatternMatcher* RuleGroup::get_pattern_matcher(PatternMatcher::Type t, const char* n, PduSection s)
{ printf("W NF RuleGroup.get_pattern_matcher t=%d n=%s s=%d (NEVER fired)\n", (int)t, n, (int)s); return nullptr; }

// ---- framework/mpse_batch.cc NEVER lands (the batch-sync wall the row's
// fp_complete / fp_immediate legs ride; ZERO searches ride the ladder) ----
MpseGroup::~MpseGroup() { }
bool MpseGroup::create_normal_mpse(const SnortConfig*, const MpseAgent*)
{ printf("W NF MpseGroup.create_normal_mpse (NEVER fired)\n"); return false; }
bool MpseGroup::create_normal_mpse(const SnortConfig*, const char*)
{ printf("W NF MpseGroup.create_normal_mpse-cstr (NEVER fired)\n"); return false; }
bool MpseGroup::create_offload_mpse(const SnortConfig*, const MpseAgent*)
{ printf("W NF MpseGroup.create_offload_mpse (NEVER fired)\n"); return false; }
bool MpseGroup::create_offload_mpse(const SnortConfig*)
{ printf("W NF MpseGroup.create_offload_mpse-1 (NEVER fired)\n"); return false; }
bool MpseBatch::search_sync()
{ printf("W NF MpseBatch.search_sync (NEVER fires — ZERO batch items ride)\n"); return false; }

// ---- framework/cursor.cc NEVER lands (the probe drives the DEFAULT ctor
// inline ONLY; the Packet ctor seat sealed, NEVER fired) ----
Cursor::Cursor(Packet*) { printf("W NF Cursor.Packet-ctor (NEVER fires)\n"); }

// ---- framework/ips_option.cc NEVER lands (the probe's MOCK option rides
// this sealed ctor; the eval virtual lands on the mock override) ----
IpsOption::IpsOption(const char* s, option_type_t t)
{
    name = s; type = t; (void)s; (void)t;
}

// ---- framework/ips_action.cc NEVER lands (the wall the row's event-
// action legs ride; the get-string/max ladder cited, NEVER fires) ----
std::string IpsAction::get_string(IpsAction::Type a)
{ printf("W NF IpsAction.get_string a=%u (NEVER fires)\n", (unsigned)a); return "pass"; }
IpsAction::Type IpsAction::get_type(const char* s)
{ printf("W NF IpsAction.get_type s=%s (NEVER fires)\n", s); return 0; }
IpsAction::Type IpsAction::get_max_types()
{ printf("W NF IpsAction.get_max_types (NEVER fires)\n"); return 0; }
bool IpsAction::is_valid_action(Type) { return false; }

// ---- events/event.cc NEVER lands ----
uint16_t Event::get_next_seq_num()
{ printf("W NF Event.get_next_seq_num (NEVER fires — the fpLogEvent wall)\n"); static uint16_t s = 0; return ++s; }

// ---- detection/event_trace.cc NEVER lands (the row's EventTrace_IsEnabled
// INLINE reads sc->event_trace_max = 0 — the FALSE arm, NEVER logs) ----
void EventTrace_Log(const Packet*, const OptTreeNode*, IpsAction::Type)
{ printf("W NF EventTrace_Log (NEVER fires)\n"); }
void EventTrace_Init() { }
void EventTrace_Term() { }
void event_trace_print(Packet*, const OptTreeNode*, const RuleTreeNode*, IpsAction::Type, const char*)
{ printf("W NF event_trace_print (NEVER fires)\n"); }

// ---- filters/rate_filter.cc NEVER lands (rate_action >= 0 short-circuits
// the row's FIRST fpLogEvent arm — the mirror NEVER fires on the ladder) ----
int RateFilter_Test(const OptTreeNode*, Packet*)
{ printf("W NF RateFilter_Test (NEVER fires)\n"); return 0; }

// ---- filters/sfthreshold.cc NEVER lands ----
int sfthreshold_test(unsigned, unsigned, const SfIp*, const SfIp*, long, unsigned)
{ printf("W NF sfthreshold_test (NEVER fires)\n"); return 0; }

// ---- detection/tag.cc NEVER lands ----
void SetTags(const Packet*, const OptTreeNode*, uint16_t)
{ printf("W NF SetTags (NEVER fires)\n"); }

// ---- detection/treenodes.cc NEVER lands (the trigger wall) ----
void otn_trigger_actions(const OptTreeNode*, Packet*)
{ printf("W NF otn_trigger_actions (NEVER fires)\n"); }

// ---- detection/detection_engine.cc NEVER lands: the SIX seats the row's
// search/content legs ride — ZERO packets ride the sealed ladder ----
int DetectionEngine::queue_event(const OptTreeNode*)
{ printf("W NF DE.queue_event-otn (NEVER fires)\n"); return 0; }
int DetectionEngine::queue_event(unsigned, unsigned)
{ printf("W NF DE.queue_event-gid (NEVER fires)\n"); return 0; }
void DetectionEngine::enable_content(Packet*)
{ printf("W NF DE.enable_content (NEVER fires)\n"); }
bool DetectionEngine::content_enabled(Packet*)
{ printf("W NF DE.content_enabled (NEVER fires)\n"); return false; }
IpsContext::ActiveRules DetectionEngine::get_detects(Packet*)
{ printf("W NF DE.get_detects (NEVER fires)\n"); return IpsContext::CONTENT; }
void DetectionEngine::set_detects(Packet*, IpsContext::ActiveRules)
{ printf("W NF DE.set_detects (NEVER fires)\n"); }

// ---- stream/stream.cc NEVER lands (the per-session alert rails) ----
bool Stream::add_flow_alert(Flow*, Packet*, unsigned, unsigned)
{ printf("W NF Stream.add_flow_alert (NEVER fires)\n"); return true; }
bool Stream::check_flow_alerted(Flow*, Packet*, unsigned, unsigned)
{ printf("W NF Stream.check_flow_alerted (NEVER fires)\n"); return false; }

// ---- flow/flow.cc NEVER lands (the skip_raw_tcp wall seat) ----
bool Flow::is_direction_aborted(bool) const
{ printf("W NF Flow.is_direction_aborted (NEVER fires)\n"); return false; }

// ---- packet_io/active.cc NEVER lands (the queued-action walls) ----
void Active::queue(ActiveAction*, Packet*)
{ printf("W NF Active.queue (NEVER fires)\n"); }
bool Active::can_partial_block_session() const
{ printf("W NF Active.can_partial_block_session (NEVER fires)\n"); return false; }

// ---- packet_io/packet_tracer.cc NEVER lands (the daq-log trace ladder the
// row's populate_trace_data rides; tr_len==0 the WHOLE ladder NEVER fires) ----
bool PacketTracer::is_active() { return false; }
bool PacketTracer::is_daq_activated()
{ printf("W NF PacketTracer.is_daq_activated (NEVER fires — tr_len 0 seat)\n"); return false; }
uint64_t PacketTracer::get_time()
{ printf("W NF PacketTracer.get_time (NEVER fires — ZERO wall-clock faces)\n"); return 0; }
void PacketTracer::log(const char*, ...) { printf("W NF PacketTracer.log (NEVER fires)\n"); }
void PacketTracer::daq_log(const char*, ...) { printf("W NF PacketTracer.daq_log (NEVER fires)\n"); }

// the i-p6-frag seat the REAL i-p.cc leg drags (layer.cc NEVER lands)
const ip::IP6Frag* layer::get_inner_ip6_frag()
{ printf("W NF layer.get_inner_ip6_frag (NEVER fires)\n"); return nullptr; }

// ---- protocols/layer.cc NEVER lands (the outer/inner IP recursion walls
// the eval_fp / rule_tree_match legs ride — ZERO packets ride) ----
const udp::UDPHdr* layer::get_outer_udp_lyr(const Packet* const)
{ printf("W NF layer.get_outer_udp_lyr (NEVER fires)\n"); return nullptr; }
bool layer::set_inner_ip_api(const Packet* const, ip::IpApi&, int8_t&)
{ printf("W NF layer.set_inner_ip_api (NEVER fires)\n"); return false; }
bool layer::set_outer_ip_api(const Packet* const, ip::IpApi&, int8_t&)
{ printf("W NF layer.set_outer_ip_api (NEVER fires)\n"); return false; }

// ---- protocols/packet.cc NEVER lands (the is_detection_enabled / proto-id
// seats the fpEvalHeaderSW gate rides — ZERO packets) ----
SnortProtocolId Packet::get_snort_protocol_id()
{ printf("W NF Packet.get_snort_protocol_id (NEVER fires)\n"); return 0; }
bool Packet::is_detection_enabled(bool)
{ printf("W NF Packet.is_detection_enabled (NEVER fires)\n"); return false; }
bool Packet::is_from_application_client() const { return false; }
bool Packet::is_from_application_server() const { return false; }

// ---- latency/*.cc NEVER land (the suspension walls) ----
bool RuleLatency::suspended()
{ printf("W NF RuleLatency.suspended (NEVER fires)\n"); return false; }
void RuleLatency::push(const detection_option_tree_root_t&, Packet*)
{ printf("W NF RuleLatency.push (NEVER fires)\n"); }
void RuleLatency::pop() { printf("W NF RuleLatency.pop (NEVER fires)\n"); }
bool PacketLatency::fastpath()
{ printf("W NF PacketLatency.fastpath (NEVER fires)\n"); return false; }

// ---- detection/extract.cc NEVER lands (the byte-extract var seat the
// detection-continuation INLINE rides — NEVER touched on the ladder) ----
int snort::SetVarValueByIndex(uint32_t, uint8_t)
{ printf("W NF SetVarValueByIndex (NEVER fires)\n"); return 0; }

// ---- detection/detect_trace.cc's trace-vprintf wall companion (the
// TRACE macro shape drags it; detection_trace nullptr, NEVER fires) ----
namespace snort
{
void trace_vprintf(const char* name, TraceLevel level, const char* opt, const Packet* p, const char* format, va_list ap)
{
    char buf[512]; va_list cp; va_copy(cp, ap);
    vsnprintf(buf, sizeof(buf), format, cp); va_end(cp);
    printf("W NF trace_vprintf name=%s lvl=%d (NEVER fires): %s", name, (int)level, buf);
}
}

// ---- utils/sflsq.cc NEVER lands (the list seats the port legs drag) ----
SF_LIST* snort::sflist_new() { printf("W NF sflist_new (NEVER fired)\n"); return nullptr; }
void snort::sflist_add_tail(SF_LIST*, NODE_DATA) { printf("W NF sflist_add_tail (NEVER fired)\n"); }
void snort::sflist_free(SF_LIST*) { printf("W NF sflist_free (NEVER fired)\n"); }
NODE_DATA snort::sflist_first(const SF_LIST* list, SF_LNODE** cursor)
{ (void)list; (void)cursor; return nullptr; }
NODE_DATA snort::sflist_next(SF_LNODE** cursor) { (void)cursor; return nullptr; }

// ---- ips_options/ips_flowbits.cc NEVER lands (the fp_utils flowbit dep) ----
bool flowbits_setter(void* o) { (void)o; return false; }

// ---- main/snort_config.cc NEVER lands: the shape ctor/dtor + the leaked
// get_conf seam (the CITED witness-init deviation — the shape-init drives
// the row's OWN getRtnFromOtn / fpAddMatch rails). num_rule_types rides
// the probe's OWN write AFTER ctor (the 4-rail face).
SnortConfig::SnortConfig(const char* exclude_name)
{
    printf("W SnortConfig.ctor ex=%s (witness shape-init)\n", exclude_name ? exclude_name : "(none)");
    proto_ref = new ProtocolReference();
    fast_pattern_config = new FastPatternConfig();
}
SnortConfig::SnortConfig(ProtocolReference* pr)
{
    printf("W SnortConfig.ctor-from-ref (witness shape)\n");
    proto_ref = pr;
    fast_pattern_config = new FastPatternConfig();
}
SnortConfig::~SnortConfig() { printf("W SnortConfig.dtor (witness shape)\n"); }
void SnortConfig::init(ProtocolReference*, const char*) { }
const SnortConfig* SnortConfig::get_conf()
{
    static SnortConfig* c = new SnortConfig("get-conf-leak");
    return c;
}
void SnortConfig::set_conf(SnortConfig*) { printf("W SnortConfig.set_conf (NEVER fired)\n"); }
unsigned SnortConfig::get_reload_id()
{ printf("W NF SnortConfig.get_reload_id (NEVER fires — the reload wall)\n"); return 0; }
const char* SnortConfig::get_static_name(const char* name) { return name; }
uint32_t SnortConfig::logging_flags = 0;
uint32_t SnortConfig::warning_flags = 0;
THREAD_LOCAL bool SnortConfig::log_quiet_bypassed = false;

// ---- CITED link-closure faces (the DEVIATION, walked by the build.sh nm
// + link arms EVERY build): the prior-run partial witness NEVER closed the
// link — these NEVER-land homes ride the probe + the row .o + the REAL
// legs' undef census face. The IpsContext seal pair (the D6 context shape,
// IPS_CONTEXT_SIZE-0 rail), the option vtable trio (the probe MOCK's base
// seats; the probe's eval lands on its OWN override), DataBus (the
// Sn-or-t-C-nf-i-g shape ctor/dtor seat), the policy-thread seats face —
// ALL mirror-sealed HERE, the one-home law: the witness NEVER re-declares
// any REAL-leg home (f-p-co-nfig + i-p.cc ride REAL legs, NEVER sealed).
namespace snort {
DataBus::DataBus() { }
DataBus::~DataBus() { }
// the D6 context shape rides these SILENT (the ladder NEVER echoes the
// ctor/dtor — the honest silent-shape face; the REAL i-p-s-con-t-e-x-t
// body lands the XHash + Flow fleet and NEVER links HERE)
IpsContext::IpsContext(unsigned) { }
IpsContext::~IpsContext() { }
// the i-p.cc NEVER-land trio the row .o's ip-rail seats drag (the 19b
// gate HAR witness precedent — the REAL i-p home NEVER links HERE)
namespace ip {
const uint8_t* IpApi::ip_data() const { printf("W NF IpApi.ip_data (NEVER fires)\n"); return nullptr; }
uint16_t IpApi::pay_len() const { printf("W NF IpApi.pay_len (NEVER fires)\n"); return 0; }
bool operator!=(const IpApi&, const IpApi&) { printf("W NF ip.!= (NEVER fires)\n"); return false; }
}
uint32_t IpsOption::hash() const { printf("W NF IpsOption.hash (NEVER fires)\n"); return 0; }
bool IpsOption::operator==(const IpsOption&) const { printf("W NF IpsOption.== (NEVER fires)\n"); return false; }
section_flags IpsOption::get_pdu_section(bool) const
{ printf("W NF IpsOption.get_pdu_section (NEVER fires)\n"); return 0; }
} // namespace snort
