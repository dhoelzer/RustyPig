pub mod base64_encoder;
pub mod ber;
pub mod buffer_data;  // row 71 — helpers/buffer_data.cc (62 L) + .h (52 L), md5 1917968368a10ddca3feec67134490d2 / 51a1a80233a395482ac902d4a70a5294
pub mod bitop;
pub mod boyer_moore;
pub mod boyer_moore_search;
pub mod event_gen;
pub mod infractions;  // row 897 dep — helpers/infractions.h (58 L), md5 e8c678856991138004ab22303c3751ef
pub mod flag_context;  // row 128 — helpers/flag_context.h (36 L), md5 56a45ae99c545efe014e1ab16afe7f74
pub mod grouped_list;
pub mod lockless_ring;
pub mod markup;  // row 99 — helpers/markup.cc (83 L) + .h (46 L), md5 4affa6b15c773ddcc269bb41c8b1c466 / 4a627467e4b6f474e202ca48e52993b6
pub mod memcap_allocator;
pub mod policy_switcher;  // row 102 — helpers/policy_switcher.cc (64 L) + .h (44 L), md5 6072b3fca7ae3f26ac8244a2b512971b / 30a4cc9079ddd327f226f4bb456251ed
pub mod scratch_allocator;  // row 74 — helpers/scratch_allocator.cc (37 L) + .h (91 L), md5 fb110dd931d85654601151ad91af646c / a95d0e834fc273dc598dd1ea3ee46940
pub mod json_stream;
pub mod ring2;
pub mod directory;   // row 23d (the Directory traversal home incl the glibc fnmatch flags-0 subset)
pub mod sha256;
pub mod md5;     // row 57 — the hashes.cc md5() EVP stand-in (helpers/sha256.rs :1371 precedent)
pub mod sha512;  // row 57 — the hashes.cc sha512() EVP stand-in
pub mod streambuf;
pub mod ring;
pub mod utf;
pub mod backtrace;
pub mod challenge_response_auth;
pub mod discovery_filter; // U88-item-1 — helpers/discovery_filter.{h,cc} (84 L + 631 L), data/list layer only; Packet-walk faces + config parsing are cite-only seams
pub mod hyper_scratch_allocator;
pub mod hyper_search;
pub mod literal_search;
pub mod primed_allocator;
pub mod sigsafe;  // row 279 — helpers/sigsafe.cc (473 L) + .h (49 L), md5 cf229b12281cf73accd8c450dbb52fa0 / fde3245aa3a1b1e88d4cb2e3205ad3cb

pub mod ring_logic; // row 1037 — helpers/ring_logic.h (105 L)
