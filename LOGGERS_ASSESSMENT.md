# Loggers Module Assessment

## Current State
- **Ground**: 13 .cc files, 5,616 lines total
- **Rust**: 1 file ported (loggers.cc, 68 lines - plugin loader stub)
- **Status**: BLOCKED by dependency walls

## Dependency Walls

### Critical Missing Dependencies
1. **Event** (events/event.h) - NOT PORTED
   - Required by ALL 13 logger implementations
   - Central to the detection/alerting system
   - Blocks: alert_csv, alert_fast, alert_full, alert_json, alert_luajit, alert_syslog, alert_talos, alert_unixsock, log_codecs, log_hext, log_pcap, unified2

2. **Logger** (framework/logger.h) - NOT PORTED
   - Base class for all loggers
   - Depends on Event
   - Defines the LogApi interface

3. **PluginManager::load_plugins()** - EXISTS but is a STUB
   - Needed by loggers.cc
   - Complex plugin loading system

### Dependencies That Exist
- **TextLog** (log/text_log.h) - EXISTS
- **Module** (framework/module.h) - EXISTS
- **Packet** structures - EXIST
- **DetectionEngine** - EXISTS

## Logger Implementation Breakdown

### Simplest (but still blocked)
1. **loggers.cc** (69 lines) - ✅ PORTED (plugin loader)
2. **log_codecs.cc** (199 lines) - Blocked by Event
3. **alert_talos.cc** (241 lines) - Blocked by Event
4. **alert_luajit.cc** (230 lines) - Blocked by Event

### Complex
5. **alert_full.cc** (261 lines) - Blocked by Event
6. **alert_unixsock.cc** (316 lines) - Blocked by Event
7. **log_hext.cc** (359 lines) - Blocked by Event + DaqMessageEvent
8. **alert_syslog.cc** (349 lines) - Blocked by Event
9. **log_pcap.cc** (351 lines) - Blocked by Event
10. **alert_fast.cc** (489 lines) - Blocked by Event
11. **alert_csv.cc** (703 lines) - Blocked by Event
12. **alert_json.cc** (908 lines) - Blocked by Event
13. **unified2.cc** (1,141 lines) - Blocked by Event + complex binary format

## Recommended Approach

### Option 1: Port Event First (Recommended)
- Port events/event.h and event.cc
- This unblocks ALL loggers
- Event is fundamental to the detection system
- Estimated: 500-1000 lines

### Option 2: Port Logger Base Class
- Port framework/logger.h
- Depends on Event (so Event must come first)
- Creates the LogApi interface
- Estimated: 100-200 lines

### Option 3: Work Around Dependencies
- Create minimal Event stub
- Create minimal Logger stub
- Port loggers with stubs
- Risk: May need rework when real Event/Logger are ported

## Conclusion

**The loggers module CANNOT be completed without first porting Event.**

Event is a fundamental dependency that blocks all 13 logger implementations.
The Logger base class also depends on Event.

**Recommendation**: Port Event first, then Logger, then the individual loggers.

## Estimated Effort
- Event: 500-1000 lines, 1-2 weeks
- Logger: 100-200 lines, 2-3 days
- Individual loggers: 5,616 lines total, 4-6 weeks
- **Total**: 6-8 weeks of systematic work
