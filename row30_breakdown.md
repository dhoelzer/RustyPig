# Row 30 Breakdown: The 200k-Line Walled `.cc` Body Mass

**Status:** TODO  
**Estimated Total:** ~157,000 lines of C++ (ground), ~500 Rust stub files  
**Campaign Estimate:** 6-12 months of systematic porting

---

## Category Breakdown

### 1. Service Inspectors (127,224 L ground, 330 Rust stubs)

**Top 20 Largest Files:**
| File | Lines | Notes |
|------|-------|-------|
| iec104/iec104_parse_apdu.cc | 4,319 | IEC 60870-5-104 protocol |
| dce_rpc/dce_co.cc | 2,934 | DCE/COM common objects |
| dce_rpc/smb_message.cc | 2,731 | SMB message parsing |
| dce_rpc/dce_smb_commands.cc | 2,247 | SMB command handlers |
| cip/cip_parsing.cc | 2,132 | Common Industrial Protocol |
| smtp/smtp.cc | 2,076 | SMTP protocol |
| dce_rpc/dce_smb_utils.cc | 2,025 | SMB utilities |
| ftp_telnet/pp_ftp.cc | 2,007 | FTP protocol |
| wizard/mms_curse.cc | 1,857 | MMS protocol curse |
| http2_inspect/http2_huffman_state_machine.cc | 1,855 | HTTP/2 Huffman decoder |
| socks/socks.cc | 1,727 | SOCKS protocol |
| dce_rpc/dce_smb_transaction.cc | 1,704 | SMB transactions |
| dns/dns.cc | 1,423 | DNS protocol |
| sip/sip_parser.cc | 1,328 | SIP protocol |
| dce_rpc/dce_smb2_commands.cc | 1,288 | SMB2 commands |
| http_inspect/http_cutter.cc | 1,256 | HTTP parsing |
| wizard/socks_curse.cc | 1,207 | SOCKS curse |
| iec104/iec104_parse_information_object_elements.cc | 1,172 | IEC 104 info objects |

**Rust Stub State:**
- 330 `.rs` files exist
- Most are 10-50 line stubs (e.g., `dce_curse.rs` = 11 L)
- Some have real structure (e.g., `wizard/wiz_module.rs`)
- **No functional protocol parsers**

**Sub-Phase 1a: Core Protocol Parsers (Est. 3-4 months)**
- Priority: DNS, HTTP, SMTP, FTP (most common protocols)
- Estimated: 15,000 L ground → 20,000 L Rust
- Deliverable: Functional parsers for top 5 protocols

**Sub-Phase 1b: Industrial Protocols (Est. 2-3 months)**
- IEC 104, CIP, DCE/RPC
- Estimated: 20,000 L ground → 25,000 L Rust
- Deliverable: Industrial protocol support

**Sub-Phase 1c: Remaining Service Inspectors (Est. 2-3 months)**
- SOCKS, SIP, MMS, wizard curses
- Estimated: 40,000 L ground → 50,000 L Rust
- Deliverable: Full service inspector coverage

---

### 2. Stream Processing (22,364 L ground, 142 Rust stubs)

**Key Files:**
| File | Lines | Notes |
|------|-------|-------|
| tcp/tcp_state_machine.cc | ~800 | TCP state machine |
| tcp/tcp_reassembler.cc | ~600 | TCP reassembly |
| tcp/tcp_session.cc | ~500 | TCP session tracking |
| tcp/tcp_normalizer.cc | ~400 | TCP normalization |
| ip/ip_defrag.cc | ~300 | IP defragmentation |
| udp/udp_session.cc | ~200 | UDP session |

**Rust Stub State:**
- 142 `.rs` files exist
- Some have real structure (e.g., `tcp_session.rs` = 646 L)
- **No functional TCP state machine or reassembly**

**Sub-Phase 2: Stream Processing (Est. 2-3 months)**
- TCP state machine, reassembly, normalization
- IP defragmentation
- UDP session tracking
- Estimated: 22,000 L ground → 30,000 L Rust
- Deliverable: Functional stream reassembly + state tracking

---

### 3. Loggers (5,616 L ground, 14 Rust stubs)

**Key Files:**
| File | Lines | Notes |
|------|-------|-------|
| alert_fast.cc | 489 | Fast alert logger |
| alert_full.cc | ~400 | Full alert logger |
| log_pcap.cc | ~300 | PCAP output |
| unified2.cc | ~800 | Unified2 format |
| alert_json.cc | ~200 | JSON alerts |

**Rust Stub State:**
- 14 `.rs` files exist
- Some have structure (e.g., `alert_fast.rs` = 247 L)
- **No functional logging**

**Sub-Phase 3: Loggers (Est. 1 month)**
- Alert loggers (fast, full, json)
- PCAP output
- Unified2 format
- Estimated: 5,600 L ground → 8,000 L Rust
- Deliverable: Functional alert logging

---

### 4. Actions (1,931 L ground, 13 Rust stubs)

**Key Files:**
| File | Lines | Notes |
|------|-------|-------|
| act_alert.cc | 127 | Generate alert |
| act_drop.cc | ~100 | Drop packet |
| act_reject.cc | ~150 | Reject with RST |
| act_block.cc | ~200 | Block connection |
| act_pass.cc | ~80 | Pass without inspection |

**Rust Stub State:**
- 13 `.rs` files exist
- Some have structure (e.g., `act_alert.rs` = 141 L)
- **No functional actions**

**Sub-Phase 4: Actions (Est. 2 weeks)**
- All IPS actions
- Estimated: 1,900 L ground → 3,000 L Rust
- Deliverable: Functional action system

---

## Campaign Strategy

### Phase A: Foundation (Months 1-3)
1. **Stream processing** (Sub-Phase 2) — enables packet reassembly
2. **Actions** (Sub-Phase 4) — enables IPS response
3. **Loggers** (Sub-Phase 3) — enables alert output

### Phase B: Core Protocols (Months 4-6)
4. **Service inspectors: top 5** (Sub-Phase 1a) — DNS, HTTP, SMTP, FTP, TLS

### Phase C: Industrial + Remaining (Months 7-12)
5. **Service inspectors: industrial** (Sub-Phase 1b) — IEC 104, CIP, DCE/RPC
6. **Service inspectors: remaining** (Sub-Phase 1c) — SOCKS, SIP, MMS, wizard

---

## Dependencies

- **Live capture** (row 30) depends on:
  - DAQ message processing loop (ground `main_loop()`)
  - Analyzer/Swapper/Pig thread architecture
  - Stream reassembly (Sub-Phase 2)
  - Action system (Sub-Phase 4)

- **Protocol inspectors** depend on:
  - Stream reassembly (TCP state, reassembly)
  - Packet decoding (already landed in Tier 2)
  - Inspector dispatch (DEV-029 type surface)

---

## Recommended First Lever

**Sub-Phase 4: Actions** (2 weeks, 1,900 L ground)
- Smallest scope
- No external dependencies
- Enables basic IPS functionality
- Good warm-up for larger phases

---

## Success Metrics

- **Phase A complete:** Stream reassembly + actions + loggers functional
- **Phase B complete:** Top 5 protocols parsed correctly
- **Phase C complete:** Full ground parity (200k L ported)
- **Final goal:** `snort -v -d -e -i eth0` captures + decodes + alerts live
