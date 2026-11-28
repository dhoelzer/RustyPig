// witness_doopts.cc (row 19b): the NEVER-executed-family mirror. The
// 120-symbol face below is MEASURED from the cold link walk (the REAL
// legs' U-face OUTSIDE the six [runtime-built tag] cases' execution closure),
// NEVER invented (the plg witness law). Namespace scoping rides the
// MANGLED face (the leading digits after _ZN), signatures ride the
// ground headers at each seat. FUNCTIONAL exceptions: the SnortConfig
// boot conf the REAL ips_context.cc leg ctor DEREFs
// (event_queue_config); ThreadConfig::get_instance_max = 1 sizes the
// per-thread node-state arrays the cases really allocate; RuleContext
// stop() short-circuits with the profiler OFF (the row body's
// profile.stop() runs through this seat EVERY case, ground
// rule_profiler.cc face); the counters are plain storage. The
// Flow/DetectionEngine/manager/log-out/dataplane worlds NEVER execute.
#include <cstdarg>
#include <cstdio>

// ---- the Catch TEST_CASE installer pair (the REAL ground
// catch/unit_test.cc :67-:71 body shape cited VERBATIM; the
// unit_test.cc TU NEVER lands (its main + boot world); the FRESH ground
// shim (72-L, the ground-WINS seat) re-defines TEST_CASE to the
// installer form, so the row TU's six registrars + the probe TUs' six
// close their installer legs on these two ctors — the plg shim law;
// REGISTER_TEST_CASE rides the vendored catch.hpp seat; the RUNNER
// .o / MAIN twin carry the catch impl) ----
#include "catch/snort_catch.h"
namespace snort
{
TestCaseInstaller::TestCaseInstaller(void(*fun)(), const char* name)
{ REGISTER_TEST_CASE(fun, name) }
TestCaseInstaller::TestCaseInstaller(void(*fun)(), const char* name, const char* group)
{ REGISTER_TEST_CASE(fun, name, group) }
}

#include <string>
#include <vector>

#include "main/snort_config.h"
#include "main/snort_types.h"
#include "main/thread.h"
#include "main/thread_config.h"
#include "main/snort.h"
#include "main/policy.h"
#include "main/shell.h"
#include "managers/codec_manager.h"
#include "managers/inspector_manager.h"
#include "managers/plugin_manager.h"
#include "managers/module_manager.h"
#include "managers/event_manager.h"
#include "managers/so_manager.h"
#include "protocols/packet_manager.h"
#include "framework/data_bus.h"
#include "framework/counts.h"
#include "framework/parameter.h"
#include "framework/value.h"
#include "framework/inspector.h"
#include "framework/ips_action.h"
#include "framework/mpse_batch.h"
#include "detection/detection_engine.h"
#include "detection/fp_config.h"
#include "detection/signature.h"
#include "profiler/rule_profiler_defs.h"
#include "profiler/profiler_defs.h"
#include "events/event.h"
#include "events/event_queue.h"
#include "filters/rate_filter.h"
#include "file_api/file_policy.h"
#include "flow/flow.h"
#include "flow/expect_flow.h"
#include "packet_io/active.h"
#include "packet_io/sfdaq_instance.h"
#include "packet_io/packet_tracer.h"
#include "stream/stream.h"
#include "log/batched_logger.h"
#include "log/text_log.h"
#include "latency/latency_stats.h"
#include "utils/stats.h"
#include "search_engines/pat_stats.h"
#include "protocols/layer.h"
#include "helpers/json_stream.h"
#include "parser/parser.h"
#include "parser/parse_conf.h"

// ===== SnortConfig boot (the FUNCTIONAL face: the REAL IpsContext ctor
// derefs get_conf()->event_queue_config; ground events/event_queue.h
// field order: max_events, log_events, order, process_all_events) ====
namespace snort
{
SnortConfig::SnortConfig(const char*) { }
SnortConfig::~SnortConfig() { }
void SnortConfig::cleanup_fatal_error() { }
const SnortConfig* SnortConfig::get_conf()
{
    static SnortConfig* c = nullptr;
    if ( !c )
    {
        c = new SnortConfig("gate-boot");
        static EventQueueConfig eq = { 30, 30, 0, 0 };
        c->event_queue_config = &eq;
        static FastPatternConfig fpc;
        c->fast_pattern_config = &fpc;
    }
    return c;
}
unsigned SnortConfig::get_reload_id() { return 0; }
THREAD_LOCAL bool SnortConfig::log_quiet_bypassed = false;
uint32_t SnortConfig::logging_flags = 0;
uint32_t SnortConfig::warning_flags = 0;
unsigned Snort::get_process_id() { return 4242; }

// ===== ThreadConfig (FUNCTIONAL: it sizes the node-state arrays the
// six cases allocate; the init home is ANOTHER gate's row, plg law = 1)
unsigned ThreadConfig::get_instance_max() { return 1; }
int ThreadConfig::get_instance_tid(int) { return 0; }

// ===== Flow / Stream / Active / SFDAQ dataplane (the stream/flow
// world NEVER executes: the packet.cc reset ExpectFlow seat closes) ==
void ExpectFlow::reset_expect_flows() { }
bool Active::can_partial_block_session() const { return false; }
void Active::queue(ActiveAction*, Packet*) { }
bool Flow::is_direction_aborted(bool) const { return false; }
void Flow::release_gadget() { }
void Flow::pin_survivor_flow_data(Inspector&) { }
bool Stream::add_flow_alert(Flow*, Packet*, uint32_t, uint32_t) { return false; }
bool Stream::check_flow_alerted(Flow*, Packet*, uint32_t, uint32_t) { return false; }
void Stream::disable_reassembly(Flow*) { }
bool SFDAQInstance::can_invoke_inject_drop() const { return false; }
int SFDAQInstance::inject(DAQ_Msg_h, int, const uint8_t*, uint32_t) { return 0; }
int SFDAQInstance::ioctl(DAQ_IoctlCmd, void*, unsigned long) { return 0; }

// ===== decode layer riders (the layer world NEVER executes; the
// ip::IpApi mirrors ride the ground protocols/ip.h + layer.h face) ===
namespace ip
{
void IpApi::reset() { }
const uint8_t* IpApi::ip_data() const { return nullptr; }
uint16_t IpApi::pay_len() const { return 0; }
bool operator!=(const IpApi&, const IpApi&) { return false; }
}
namespace layer
{
bool set_inner_ip_api(const Packet* const, ip::IpApi&, int8_t&) { return false; }
bool set_outer_ip_api(const Packet* const, ip::IpApi&, int8_t&) { return false; }
const vlan::VlanTagHdr* get_vlan_layer(const Packet*) { return nullptr; }
const vlan::VlanTagHdr* get_outer_vlan_layer(const Packet*) { return nullptr; }
const udp::UDPHdr* get_outer_udp_lyr(const Packet* const) { return nullptr; }
const geneve::GeneveLyr* get_geneve_layer(const Packet*, bool) { return nullptr; }
}

// ===== DetectionEngine (the detect world; the six cases NEVER reach
// it — the packet.cc reset/release_helpers seats + the ips_context leg
// boot face link-close over these) ==================================
bool DetectionEngine::content_enabled(Packet*) { return true; }
void DetectionEngine::enable_content(Packet*) { }
bool DetectionEngine::detect(Packet*, bool) { return false; }
bool DetectionEngine::get_check_tags(Packet*) { return false; }
void DetectionEngine::set_check_tags(Packet*, bool) { }
IpsContext::ActiveRules DetectionEngine::get_detects(Packet*) { return IpsContext::CONTENT; }
void DetectionEngine::set_detects(Packet*, IpsContext::ActiveRules) { }
unsigned DetectionEngine::get_pub_id() { return 0; }
int DetectionEngine::queue_event(const OptTreeNode*) { return 0; }
int DetectionEngine::queue_event(unsigned, unsigned) { return 0; }

// ===== managers (inspector/module boot, NEVER executed; snort scope
// per the mangled face) =============================================
void Inspector::rem_ref() { }
const Parameter* ModuleManager::get_parameter(const char*, const char*) { return nullptr; }
const Parameter* Parameter::find(const Parameter*, const char*) { return nullptr; }
bool Parameter::validate(Value&) const { return true; }
TrafficPig* InspectorManager::create_traffic_group() { return nullptr; }
void InspectorManager::delete_group(TrafficPig*) { }
ServicePig* InspectorManager::create_service_group() { return nullptr; }
void InspectorManager::delete_group(ServicePig*) { }
GlobalPig* InspectorManager::create_global_group() { return nullptr; }
void InspectorManager::delete_group(GlobalPig*) { }
std::vector<const InspectApi*> InspectorManager::get_apis() { return { }; }
uint8_t PacketManager::max_layers = 15;
const char* PacketManager::get_proto_name(ProtocolId) { return "gate"; }

// ===== IpsAction action-registry seam (the 24e ActionManager shape;
// the gate NEVER commits actions; the fp_detect REAL leg cites these)
IpsAction::Type IpsAction::get_type(const char*) { return 0; }
std::string IpsAction::get_string(IpsAction::Type) { return "reject_both"; }
bool IpsAction::is_valid_action(IpsAction::Type) { return false; }
IpsAction::Type IpsAction::get_max_types() { return 0; }

// ===== DataBus / MpseBatch (the plg mirror family; never executes) ==
DataBus::DataBus() { }
DataBus::~DataBus() { }
void DataBus::subscribe(const PubKey&, unsigned, DataHandler*) { }
void DataBus::publish(unsigned, unsigned, DataEvent&, Flow*) { }
bool MpseBatch::search_sync() { return false; }
MpseGroup::~MpseGroup() { }

// ===== JsonStream (the profiler/control table world, NEVER executed;
// the helpers/json_stream.h header face) ============================
void JsonStream::open(const char*) { }
void JsonStream::close() { }
void JsonStream::open_array(const char*) { }
void JsonStream::close_array() { }
void JsonStream::put(const char*, const char*) { }
void JsonStream::put(const char*, int64_t) { }
void JsonStream::put(const char*, const std::string&) { }

// ===== PacketTracer (the tracer gate rides false everywhere; the
// debug_log trace seats NEVER deref) ================================
bool PacketTracer::is_active() { return false; }
bool PacketTracer::is_daq_activated() { return false; }
uint64_t PacketTracer::get_time() { return 0; }
void PacketTracer::daq_log(const char*, ...) { }
void PacketTracer::log(const char*, ...) { }

// ===== the TextLog out family (the ground log/text_log.h full face:
// name + maxBuf + maxFile + is_critical; NEVER executes) ============
TextLog* TextLog_Init(const char*, unsigned, size_t, bool) { return nullptr; }
void TextLog_Term(TextLog*) { }
bool TextLog_Print(TextLog* const, const char*, ...) { return true; }
} // namespace snort

// ===== counters (ground utils/stats.h + search_engines/pat_stats.h +
// latency/latency_stats.h; the row body + REAL legs cite the storage;
// PegInfo{type,name,help} rides framework/counts.h) =================
namespace snort
{
THREAD_LOCAL PacketCount pc;
THREAD_LOCAL PatMatQStat pmqs;
}
THREAD_LOCAL LatencyStats latency_stats;
const PegInfo pc_names[] = { { END, "pc", "gate" }, { END, nullptr, nullptr } };

// ===== show_stats (ground utils/stats.h free-face; the out world
// NEVER prints) =====================================================
void show_stats(const PegCount*, const PegInfo*, unsigned, const char*) { }
void show_stats(const PegCount*, const PegInfo*, const std::vector<unsigned>&,
    const char*, FILE*) { }

// ===== BatchedLogger (GLOBAL scope per the mangled face; the batched
// out world NEVER executes) =========================================
namespace BatchedLogger
{
void BatchedLogManager::log(FILE*, bool, const char*, va_list&) { }
}

// ===== RuleContext (GLOBAL scope per the mangled face; the profiler
// home NEVER lands; FUNCTIONAL: the row body's profile.stop() runs the
// enabled==false seat EVERY case; the ground rule_profiler.cc :209
// guard is VERBATIM — the stats.update arm needs the full profile-node
// type and is UNREACHABLE with enabled==false, so it link-closes
// without the deref) ================================================
THREAD_LOCAL bool RuleContext::enabled = false;
struct timeval RuleContext::start_time = {0, 0};
struct timeval RuleContext::end_time = {0, 0};
struct timeval RuleContext::total_time = {0, 0};
void RuleContext::stop(bool match)
{
    if ( !enabled or finished )
        return;
    finished = true;
    (void)match;
}

// TimeProfilerStats::enabled rides the snort scope per the ground
// time_profiler_defs.h face; the mangled face says the same.
namespace snort { THREAD_LOCAL bool TimeProfilerStats::enabled = false; }

// ===== parser/config boot seats the REAL parser-adjacent legs cite
// (GLOBAL scope per the mangled face; the parse-time config world
// NEVER executes in the six cases) ==================================
void get_parse_location(const char*& file, unsigned& line) { file = ""; line = 0; }
bool ParseIpVar(const char*, const char*) { return true; }
void add_service_to_otn(snort::SnortConfig*, OptTreeNode*, const char*) { }
ListHead* get_rule_list(snort::SnortConfig*, const char*) { return nullptr; }
int addRtnToOtn(snort::SnortConfig*, OptTreeNode*, RuleTreeNode*, PolicyId) { return 0; }
void DestroyRuleTreeNode(RuleTreeNode*) { }
void parse_rule_process_rtn(RuleTreeNode*) { }
void rule_index_map_print_index(int, char*, int) { }

// ===== managers with GLOBAL linkage per the mangled face (Codec/
// Shell/So/Event/Plugin; the boot NEVER executes) ===================
CodecManager::CodecManager() { }
CodecManager::~CodecManager() { }
Shell::Shell(const char*, bool) { }
Shell::~Shell() { }
SoEvalFunc SoManager::get_so_eval(const char*, const char*, void**) { return nullptr; }
void EventManager::call_alerters(const OutputSet*, snort::Packet*, const char*, const Event&) { }
void EventManager::call_loggers(const OutputSet*, snort::Packet*, const char*, Event*) { }
snort::Module* PluginManager::get_module(const char*) { return nullptr; }
const snort::BaseApi* PluginManager::get_api(const char*) { return nullptr; }
PlugInterface* PluginManager::get_interface(const char*) { return nullptr; }
void PluginManager::set_instantiated(const char*) { }
unsigned PluginManager::for_each(PlugType, BaseFunc, void*) { return 0; }

// ===== Event (GLOBAL scope per the mangled face; the alert world
// NEVER executes: every alerting seat short-circuits upstream of the
// six cases) ========================================================
Event::Event(uint32_t sec, uint32_t usec, const SigInfo& si, const char** b,
    const char* a) : sig_info(si), action(a), buffs_to_dump(b), ts_sec(sec), ts_usec(usec) { }
Event::Event(uint32_t sec, uint32_t usec, const SigInfo& si, const char** b,
    const char* a, uint32_t ref) : sig_info(si), action(a), buffs_to_dump(b),
    ts_sec(sec), ts_usec(usec), event_reference(ref) { }
uint16_t Event::get_curr_seq_num() { static uint16_t n = 0; return n; }
uint16_t Event::get_next_seq_num() { static uint16_t n = 0; return n++; }

// ===== RateFilter_Test (the rate-filter boot seat the REAL fp_detect
// leg cites OUTSIDE the executed early-exit) ========================
int RateFilter_Test(const OptTreeNode*, snort::Packet*) { return 0; }

// ===== FilePolicy family (the file-api boot; the REAL policy leg
// cites add_file_id; the FilePolicy vtable needs the ground THREE
// virtual overrides of file_api/file_policy.h emitted as out-of-line
// definitions — NEVER executed) =====================================
namespace snort
{
FilePolicyBase::FilePolicyBase() : ref_count(1) { }
FilePolicyBase::~FilePolicyBase() { }
void FilePolicyBase::delete_file_policy(FilePolicyBase*) { }
}
FileRule::FileRule() { clear(); }
void FileRule::clear() { }
void FilePolicy::add_file_id(FileRule&) { }
void FilePolicy::policy_check(snort::Flow*, snort::FileInfo*) { }
FileVerdict FilePolicy::type_lookup(snort::Packet*, snort::FileInfo*) { return FILE_VERDICT_UNKNOWN; }
FileVerdict FilePolicy::signature_lookup(snort::Packet*, snort::FileInfo*) { return FILE_VERDICT_UNKNOWN; }
