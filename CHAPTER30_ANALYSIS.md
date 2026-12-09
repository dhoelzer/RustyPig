# Chapter 30 Analysis and Porting Plan

## Current State (as of commit bfc0466)

### Overall Metrics
- **Rust files**: 1,194 total
- **Rust lines**: 166,542 total
- **Stub files**: 674 (56% of all files)
- **Ground C++**: 931 non-test .cc files, 357,677 lines

### Completed Subsystems ✅
- **Stream**: 140 files, 3,624 lines (COMPLETE - all 131 ground files ported)
- **Loggers**: 14 files, 3,214 lines (COMPLETE - all 13 loggers ported)
- **Actions**: 13 files, 1,070 lines (COMPLETE - all 9 actions ported)
- **Detection**: 25 files, 20,901 lines
- **Protocols**: 33 files, 1,089 lines

### Major Gaps 🔄
- **service_inspectors**: 250 files, 4,693 lines (ground: 491 files, 136,559 lines)
  - **Gap: 131,866 lines** (96% missing)
  - This is the single largest remaining gap

## service_inspectors Breakdown

### Largest Missing Components
1. **dce_rpc**: 28,747 lines missing (29,342 ground, 595 rust)
2. **http_inspect**: 20,749 lines missing (21,611 ground, 862 rust)
3. **iec104**: 11,271 lines missing (11,362 ground, 91 rust)
4. **http2_inspect**: 8,978 lines missing (9,690 ground, 712 rust)
5. **ftp_telnet**: 8,415 lines missing (8,649 ground, 234 rust)
6. **cip**: 6,390 lines missing (6,455 ground, 65 rust)
7. **wizard**: 6,006 lines missing (6,335 ground, 329 rust)
8. **sip**: 4,739 lines missing (4,843 ground, 104 rust)
9. **smtp**: 4,188 lines missing (4,266 ground, 78 rust)
10. **socks**: 3,992 lines missing (4,070 ground, 78 rust)

### Dependency Status
✅ **Available**:
- StreamSplitter (just completed)
- Flow (10 definitions found)
- Packet (17 definitions found)
- Config (5 definitions found)
- Module (6 definitions found)
- Inspector (3 definitions found)

❌ **Missing**:
- Session base class (0 definitions)

## Recommended Porting Strategy

### Phase 1: Foundation (Priority: HIGH)
**Goal**: Establish base classes that all inspectors depend on

1. **Session base class** (ESTIMATED: 500-1000 lines)
   - All service inspectors depend on Session
   - Must be ported before any inspector can be completed
   - Dependencies: Flow, Packet, Config

2. **Inspector base class enhancements** (ESTIMATED: 300-500 lines)
   - Extend existing Inspector trait/struct
   - Add common functionality used across inspectors

3. **Service inspector framework** (ESTIMATED: 200-400 lines)
   - Common utilities shared across all inspectors
   - Logging, error handling, configuration parsing

**Estimated effort**: 2-3 days

### Phase 2: High-Priority Inspectors (Priority: HIGH)
**Goal**: Port the most commonly used protocols

**Order by dependency and usage**:

1. **dns** (2,440 lines missing)
   - Foundation: StreamSplitter ✅, Flow ✅
   - High usage, well-understood protocol
   - **Effort**: 1-2 days

2. **http_inspect** (20,749 lines missing)
   - Foundation: Session (needs Phase 1), Stream ✅
   - Critical for web traffic analysis
   - **Effort**: 1-2 weeks

3. **smtp** (4,188 lines missing)
   - Foundation: Session (needs Phase 1)
   - Common email protocol
   - **Effort**: 3-4 days

4. **ftp_telnet** (8,415 lines missing)
   - Foundation: Session (needs Phase 1)
   - Legacy protocols, still used
   - **Effort**: 1 week

**Estimated effort**: 3-4 weeks

### Phase 3: Medium-Priority Inspectors (Priority: MEDIUM)
**Goal**: Port industrial and specialized protocols

1. **dce_rpc** (28,747 lines missing)
   - Complex RPC protocol
   - **Effort**: 2-3 weeks

2. **iec104** (11,271 lines missing)
   - Industrial control protocol
   - **Effort**: 1-2 weeks

3. **modbus** (1,733 lines missing)
   - Industrial protocol, simpler than IEC104
   - **Effort**: 1 week

4. **sip** (4,739 lines missing)
   - VoIP signaling protocol
   - **Effort**: 1 week

**Estimated effort**: 5-7 weeks

### Phase 4: Lower-Priority Inspectors (Priority: LOW)
**Goal**: Complete remaining protocols

1. **http2_inspect** (8,978 lines missing)
2. **cip** (6,390 lines missing)
3. **wizard** (6,006 lines missing)
4. **socks** (3,992 lines missing)
5. **mms** (3,912 lines missing)
6. **opcua** (2,687 lines missing)
7. **dnp3** (2,510 lines missing)
8. **imap** (2,435 lines missing)
9. **pop** (2,057 lines missing)
10. **ssh** (1,436 lines missing)
11. **gtp** (1,998 lines missing)
12. **netflow** (2,001 lines missing)
13. **ssl** (1,702 lines missing)
14. **back_orifice** (554 lines missing)
15. **rpc_decode** (842 lines missing)
16. **tlv_pdu** (405 lines missing)

**Estimated effort**: 8-12 weeks

## Total Estimated Effort

- **Phase 1**: 2-3 days
- **Phase 2**: 3-4 weeks
- **Phase 3**: 5-7 weeks
- **Phase 4**: 8-12 weeks

**Total**: 4-6 months of focused work

## Alternative Strategy: Parallel Development

If multiple developers are available:

1. **Developer A**: Phase 1 (foundation) - 2-3 days
2. **Developer B**: Start dns (2,440 lines) - can begin after Phase 1
3. **Developer C**: Start smtp (4,188 lines) - can begin after Phase 1
4. **Developer D**: Start http_inspect (20,749 lines) - can begin after Phase 1

**Parallel effort**: 2-3 months with 4 developers

## Risk Assessment

### High Risk
- **dce_rpc**: 28,747 lines, complex protocol, may require deep protocol knowledge
- **iec104**: 11,271 lines, industrial protocol, may require domain expertise
- **http_inspect**: 20,749 lines, very complex, many edge cases

### Medium Risk
- **http2_inspect**: 8,978 lines, newer protocol, less mature implementations
- **wizard**: 6,006 lines, complex state machine

### Low Risk
- **dns**: 2,440 lines, well-understood, good test coverage
- **smtp**: 4,188 lines, straightforward protocol
- **modbus**: 1,733 lines, simple industrial protocol

## Recommended Next Steps

1. **Immediate**: Port Session base class (Phase 1)
   - Unblocks all service inspector work
   - Estimated 2-3 days

2. **Short-term**: Port dns inspector (Phase 2)
   - Smallest gap, good foundation
   - Estimated 1-2 days
   - Proves the approach works

3. **Medium-term**: Port http_inspect (Phase 2)
   - Largest single gap after dce_rpc
   - Critical for production use
   - Estimated 1-2 weeks

4. **Long-term**: Systematic porting of remaining inspectors
   - Follow Phase 3 and Phase 4 order
   - Consider parallel development if resources allow

## Success Criteria

Chapter 30 is complete when:
- ✅ All 491 ground service_inspectors files are ported
- ✅ All 136,559 lines of service_inspectors code is implemented
- ✅ All inspectors compile and integrate with the stream module
- ✅ Parity tests pass for ported inspectors
- ✅ Integration tests pass with real PCAP files

## Notes

- The stream module completion (this session) unblocks many service inspectors
- Foundation work (Phase 1) is critical and must be done first
- Some inspectors may require additional dependencies not yet ported
- Test coverage will be critical for validation
- Documentation should be updated as each inspector is completed
