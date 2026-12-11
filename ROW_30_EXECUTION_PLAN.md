# Row 30 Execution Plan: Walled .cc Body Mass

## Status: NOT COMPLETE — Multi-Month Effort

Row 30 represents ~157,000 lines of ground C++ across 405 files in 4 major
subsystems. The plan's assessment is accurate: "months of systematic porting required."

## Scope Breakdown

### Phase 1: Actions (1,931 L ground, 11 files)
**Status**: Structural skeleton in place (1,069 L Rust), 26 no-op markers
**Dependencies to port**:
- PluginManager::load_plugins() — currently 202 L stub
- ActionManager registry — currently 76 L stub
- Packet manipulation operations — currently 67 L minimal
- Thread-local stats structures (PegInfo/PegCount) — exists in framework/module.rs

**Work items**:
1. Port PluginManager implementation (load_plugins, get_module)
2. Port ActionManager implementation (register, lookup)
3. Implement packet operations (p->active, p->rewrite, p->drop)
4. Implement thread-local stats (AlertStats, DropStats, etc.)
5. Fill in 9 action execution functions:
   - alert(): call alert(), increment counter
   - block(): call block(), increment counter
   - drop(): call drop(), increment counter
   - reject(): send TCP RST/ICMP, drop packet
   - react(): reactive response logic
   - replace(): packet rewriting via payload_injector
   - file_id(): file identification via file_api
   - log(): log packet
   - pass(): allow packet through
6. Create parity tests for each action
7. Verify against ground behavior

**Estimated effort**: 2-4 weeks

### Phase 2: Loggers (5,616 L ground, 13 files)
**Status**: Structural skeleton in place (3,212 L Rust)
**Dependencies**: Logging framework, output format implementations

**Work items**:
1. Port logging framework base
2. Implement output formatters:
   - CSV logger
   - JSON logger
   - Unified2 logger
   - Fast/full alert loggers
   - Syslog logger
   - Unix socket logger
3. Implement log rotation
4. Create parity tests
5. Verify output format matches ground

**Estimated effort**: 4-6 weeks

### Phase 3: Stream (22,364 L ground, 73 files)
**Status**: Structural skeleton in place (4,299 L Rust)
**Dependencies**: Packet processing, protocol state machines

**Work items**:
1. Port TCP stream reassembly
2. Port UDP stream handling
3. Implement protocol state machines
4. Port stream reassembly policies
5. Create parity tests
6. Verify stream behavior matches ground

**Estimated effort**: 3-6 months

### Phase 4: Service Inspectors (127,224 L ground, 308 files)
**Status**: Structural skeleton in place (41,044 L Rust)
**Dependencies**: ALL of the above + protocol specifications

**Work items**:
1. Port each protocol inspector (HTTP, DNS, FTP, SMTP, etc.)
   - Each inspector is a complex state machine
   - Each has protocol-specific parsing logic
   - Each has protocol-specific detection rules
2. Create parity tests for each inspector
3. Verify detection behavior matches ground

**Estimated effort**: 6-12 months

## Total Estimated Effort: 12-24 months

## Current Progress
- Structural transcription: ~30% complete (49,600 L of stubs)
- Functional implementation: ~0% complete (no-op markers throughout)
- Parity testing: ~0% complete (no tests for row 30 subsystems)

## Next Steps
1. Complete Phase 1 (actions) — start with PluginManager port
2. Establish pattern for subsequent phases
3. Create detailed work breakdown for each phase
4. Execute systematically, one subsystem at a time

## Conclusion
Row 30 is NOT a single task — it's a multi-month/multi-year effort that cannot
be "completed" in a single session. The plan's "⬜ TODO" status is accurate.
