// witness_row.cc — row 19c witness mirror (DRAFT scratch iteration 2)
#include <cstdio>
#include <cstring>
#include <cstdarg>
#include <string>
#include <vector>

#include "main/snort_types.h"
#include "main/snort_config.h"
#include "main/snort.h"
#include "framework/module.h"
#include "framework/mpse.h"
#include "framework/mpse_batch.h"
#include "framework/pdu_section.h"
#include "managers/mpse_manager.h"
#include "managers/plugin_manager.h"
#include "log/messages.h"
#include "log/log_stats.h"
#include "utils/stats.h"
#include "main/thread_config.h"
#include "detection/pcrm.h"
#include "detection/signature.h"
#include "ports/port_group.h"
#include "ports/port_table.h"
#include "ports/port_object.h"
#include "ports/port_object2.h"
#include "hash/ghash.h"
#include "utils/sflsq.h"
#include "trace/trace_api.h"
#include "detection/detect_trace.h"
#include "detection/detection_options.h"
#include "ips_options/ips_flowbits.h"
#include "parser/parse_rule.h"
#include "parser/parse_conf.h"
#include "main/thread.h"
#include "trace/trace.h"
#include "detection/fp_config.h"
#include "target_based/snort_protocols.h"
#include "hash/hash_key_operations.h"

using namespace snort;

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
// fake api table (THREE names, deterministic flag faces) the fast-pattern
// home ctor + the set-method seats drive THROUGH the PluginManager mirror.
// NO real engine EVER loads. ----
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


// ---- the detection-options print/seal homes cited (the 19b-era op-tions
// owner lanDED in the Rust port; NEVER-LAND in THIS harness): the two
// out-of-TU seats the row TU drags, mirror-sealed — the zero-rule ladder
// NEVER fires them (cited NF in the probe). print_option_tree rides the
// REAL detect-trace leg (a real-ground-leg face). ----
void* add_detection_option_tree(SnortConfig*, detection_option_tree_node_t*)
{ printf("W NF add_detection_option_tree (NEVER fires)\n"); return nullptr; }
void free_detection_option_root(void** t)
{ if (t) *t = nullptr; printf("W NF free_detection_option_root (NEVER fires)\n"); }

// ---- main/snort.cc NEVER lands ----
bool Snort::is_reloading()
{ printf("W Snort.is_reloading -> false (the reload wall, NEVER true)\n"); return false; }

// ---- main/thread_config.cc + main/thread.cc NEVER land ----
unsigned ThreadConfig::get_instance_max() { return 1; }
namespace snort { unsigned get_instance_id() { return 0; } }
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

// ---- detection/signature.cc NEVER lands ----
OptTreeNode* OtnLookup(GHash*, uint32_t gid, uint32_t sid)
{ printf("W NF OtnLookup g=%u s=%u (NEVER fires)\n", gid, sid); return nullptr; }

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

// ---- framework/mpse_batch.cc NEVER lands ----
MpseGroup::~MpseGroup() { }
bool MpseGroup::create_normal_mpse(const SnortConfig*, const MpseAgent*)
{ printf("W NF MpseGroup.create_normal_mpse (NEVER fired)\n"); return false; }
bool MpseGroup::create_normal_mpse(const SnortConfig*, const char*)
{ printf("W NF MpseGroup.create_normal_mpse-cstr (NEVER fired)\n"); return false; }
bool MpseGroup::create_offload_mpse(const SnortConfig*, const MpseAgent*)
{ printf("W NF MpseGroup.create_offload_mpse (NEVER fired)\n"); return false; }
bool MpseGroup::create_offload_mpse(const SnortConfig*)
{ printf("W NF MpseGroup.create_offload_mpse-1 (NEVER fired)\n"); return false; }

// ---- hash/ghash.cc + hash_key_operations + primetable + utils/util +
// utils/util_cstring RIDE REAL LEGS (the table machinery the row's own
// fpCreateInitRuleMap legs DRIVE through the sealed zero-count port face:
// GHash find/insert land REAL, empty tables return the null walk face). ----

// ---- utils/sflsq.cc NEVER lands ----
NODE_DATA snort::sflist_first(const SF_LIST* list, SF_LNODE** cursor)
{ (void)list; (void)cursor; return nullptr; }
NODE_DATA snort::sflist_next(SF_LNODE** cursor) { (void)cursor; return nullptr; }

// ---- ips_options/ips_flowbits.cc NEVER lands (the fp_utils is_flowbit-
// setter dep the flowbit mirror rides; NEVER fired on the zero ladder). ----
bool flowbits_setter(void* o) { (void)o; return false; }

// ---- trace/trace_api.cc NEVER lands: the vprintf wall seat the TRACE
// macro shape drags (detection_trace rides nullptr — the leg NEVER fires;
// zero-rule ladder, zero packet). ----
namespace snort
{
void trace_vprintf(const char* name, TraceLevel level, const char* opt, const Packet* p, const char* format, va_list ap)
{
    char buf[512]; va_list cp; va_copy(cp, ap);
    vsnprintf(buf, sizeof(buf), format, cp); va_end(cp);
    printf("W NF trace_vprintf name=%s lvl=%d (NEVER fires): %s", name, (int)level, buf);
}
}

// ---- main/thread.cc NEVER lands ----
void set_instance_id(unsigned id) { (void)id; printf("W NF set_instance_id (NEVER fired)\n"); }

// ---- log/messages.cc ErrorMessage (the fp_utils pcrm-conflict wall face,
// NEVER fired on the zero ladder) ----
void snort::ErrorMessage(const char* format, ...)
{
    char buf[512]; va_list ap; va_start(ap, format);
    vsnprintf(buf, sizeof(buf), format, ap); va_end(ap);
    printf("W NF ErrorMessage (NEVER fires): %s", buf);
}

// ---- main/snort_config.cc get_static_name (the pcrm home shape) ----
const char* SnortConfig::get_static_name(const char* name) { return name; }

// ---- utils/sflsq.cc NEVER lands: the list seats the port-static legs
// drag; NEVER fired (zero rule count). ----
SF_LIST* snort::sflist_new() { printf("W NF sflist_new (NEVER fired)\n"); return nullptr; }
void snort::sflist_add_tail(SF_LIST*, NODE_DATA) { printf("W NF sflist_add_tail (NEVER fired)\n"); }
void snort::sflist_free(SF_LIST*) { printf("W NF sflist_free (NEVER fired)\n"); }

// ---- detection/signature.cc add_service_to_otn wall (the service-map
// home the fp_utils leg drags; NEVER fired on the zero ladder). ----
void add_service_to_otn(SnortConfig*, OptTreeNode*, const char*)
{ printf("W NF add_service_to_otn (NEVER fired)\n"); }

// ---- the row's OWN detection-home statics NEVER mirrored: the add/free-
// detection_option_tree + print_option_tree faces ride REAL legs (the
// detection-options + detect-trace legs). See build.sh. ----

// ---- main/snort_config.cc NEVER lands: the SnortConfig shape ctor/dtor +
// the leaked get_conf + the static flag seats (the CITED witness-init
// deviation — the shape-init drives the row's OWN create/delete legs;
// proto_ref + fast_pattern_config ride their REAL homes).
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
uint32_t SnortConfig::logging_flags = 0;
uint32_t SnortConfig::warning_flags = 0;
THREAD_LOCAL bool SnortConfig::log_quiet_bypassed = false;
