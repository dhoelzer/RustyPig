// mpse_batch_parity_test.rs — row 1043 twin.
// Ground: framework/mpse_batch.h 168 L / 4769 B / md5 4e5133efce4ab98fce8343b2a536fae4.

use std::fs;
use std::path::Path;

fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
}

fn ground_lit_1() -> &'static str {
    static V: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    V.get_or_init(|| format!("{}/src/framework/mpse_batch.h", ground_base())).as_str()
}
fn read(p: &Path) -> Vec<u8> {
    fs::read(p).expect("read ground")
}

fn md5_hex(bytes: &[u8]) -> String {
    // house std-only MD5 (no md5 crate; the house-md5 law)
    fn md5_rust(input: &[u8]) -> [u8; 16] {
        let mut s = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
        let mut msg = input.to_vec();
        let bit_len = (msg.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&bit_len.to_le_bytes());
        const K: [u32; 64] = [
            0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
            0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
            0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
            0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
            0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
            0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
            0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
            0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
            0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
            0xeb86d391,
        ];
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for i in 0..16 {
                m[i] = u32::from_le_bytes([
                    chunk[i * 4],
                    chunk[i * 4 + 1],
                    chunk[i * 4 + 2],
                    chunk[i * 4 + 3],
                ]);
            }
            let (mut a, mut b, mut c, mut d) = (s[0], s[1], s[2], s[3]);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | ((!b) & d), i),
                    16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | (!d)), (7 * i) % 16),
                };
                let tmp = d;
                d = c;
                c = b;
                b = b
                    .wrapping_add(
                        a
                            .wrapping_add(f)
                            .wrapping_add(K[i])
                            .wrapping_add(m[g])
                            .rotate_left(S[i]),
                    );
                a = tmp;
            }
            s[0] = s[0].wrapping_add(a);
            s[1] = s[1].wrapping_add(b);
            s[2] = s[2].wrapping_add(c);
            s[3] = s[3].wrapping_add(d);
        }
        let mut out = [0u8; 16];
        for i in 0..4 {
            out[i * 4..i * 4 + 4].copy_from_slice(&s[i].to_le_bytes());
        }
        out
    }
    md5_rust(bytes)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}


#[cfg(test)]
mod tests {
    use super::*;

    /// P2p: a real FAT engine seat — a boxed `AcBnfaMpse` seated as
    /// `Box<dyn MpseBase>` (the ground-faithful `Mpse*` mirror; the engine
    /// is never dereferenced past the trait vtable). Each call mints a
    /// DISTINCT allocation, so two seats compare unequal (identity law).
    fn engine_seat() -> Option<*mut dyn snort3::framework::mpse::MpseBase> {
        use snort3::search_engines::ac_bnfa::AcBnfaMpse;
        let boxed: Box<dyn snort3::framework::mpse::MpseBase> =
            Box::new(AcBnfaMpse::new(std::ptr::null()));
        Some(Box::into_raw(boxed))
    }

    #[test]
    fn ground_header_identity() {
        let ground_path = Path::new(ground_lit_1());
        assert!(ground_path.exists(), "ground header missing");

        let bytes = read(ground_path);
        let md5 = md5_hex(&bytes);
        
        // Count lines: newlines, but don't add 1 if file ends with newline
        let newline_count = bytes.iter().filter(|&&b| b == b'\n').count();
        let line_count = if bytes.last() == Some(&b'\n') {
            newline_count
        } else {
            newline_count + 1
        };

        // Ground: mpse_batch.h 168 L / 4769 B / md5 4e5133efce4ab98fce8343b2a536fae4
        assert_eq!(md5, "4e5133efce4ab98fce8343b2a536fae4", "MD5 mismatch");
        assert_eq!(line_count, 168, "line count mismatch");
        assert_eq!(bytes.len(), 4769, "byte count mismatch");
    }

    // U9b: the mpse_batch.cc ground-identity pin (measured: 180 L / md5
    // 771544c485ab1df38658fe52b95d15b1).
    #[test]
    fn ground_cc_identity() {
        let path_str = format!("{}/src/framework/mpse_batch.cc", ground_base());
        let path = std::path::Path::new(&path_str);
        assert!(path.exists(), "ground cc missing");
        let bytes = read(path);
        assert_eq!(md5_hex(&bytes), "771544c485ab1df38658fe52b95d15b1", "mpse_batch.cc md5");
        let text = String::from_utf8_lossy(&bytes);
        assert_eq!(text.lines().count(), 180, "mpse_batch.cc line count");
    }

    #[test]
    fn mpse_group_default_ctor_both_null() {
        use snort3::framework::mpse_batch::MpseGroup;
        // ground h:35-:36: normal_mpse = nullptr; offload_mpse = nullptr;
        // + the h:66-:67 NSDMI is_dup pair false.
        let g = MpseGroup::new();
        assert!(g.get_normal_mpse().is_none());
        assert!(g.get_offload_mpse().is_none());
        assert!(!g.normal_is_dup);
        assert!(!g.offload_is_dup);
        // the Default face is the same ctor (h:35-:36).
        let g2 = MpseGroup::default();
        assert!(g2.normal_mpse.is_none());
        assert!(g2.offload_mpse.is_none());
    }

    #[test]
    fn mpse_group_with_normal_ctor() {
        use snort3::framework::mpse_batch::MpseGroup;
        // ground h:38-:39: normal_mpse = normal; offload_mpse = nullptr;
        // (the is_dup pair rides the h:66-:67 NSDMI false — the ctor
        // body does NOT touch them).
        let seat = engine_seat(); // P2p: real FAT engine seat (Box<dyn MpseBase>)
        let g = MpseGroup::with_normal(seat);
        assert_eq!(g.get_normal_mpse(), seat);
        assert!(g.get_offload_mpse() == seat, "h:52 fallback: offload None -> normal");
        assert!(!g.normal_is_dup);
        assert!(!g.offload_is_dup);
    }

    #[test]
    fn mpse_group_get_offload_fallback_logic() {
        use snort3::framework::mpse_batch::MpseGroup;
        // ground h:51-:52: offload_mpse ? offload_mpse : normal_mpse.
        let normal = engine_seat();
        let offload = engine_seat();
        let mut g = MpseGroup::with_normal(normal);
        // offload None -> normal returned (h:52).
        assert_eq!(g.get_offload_mpse(), normal);
        // offload set -> offload returned.
        g.offload_mpse = offload;
        assert_eq!(g.get_offload_mpse(), offload);
    }

    #[test]
    fn mpse_group_can_fallback() {
        use snort3::framework::mpse_batch::MpseGroup;
        // ground h:60-:61: get_offload_mpse() != normal_mpse.
        let normal = engine_seat();
        let offload = engine_seat();
        let mut g = MpseGroup::with_normal(normal);
        // offload None -> fallback returns normal -> can_fallback false.
        assert!(!g.can_fallback());
        // distinct offload -> can_fallback true.
        g.offload_mpse = offload;
        assert!(g.can_fallback());
        // offload == normal -> can_fallback false (the h:46-:50 comment
        // arm: same api -> only the normal seat is created).
        g.offload_mpse = normal;
        assert!(!g.can_fallback());
    }

    #[test]
    fn mpse_batch_key_eq() {
        use snort3::framework::mpse_batch::MpseBatchKey;
        // ground h:81-:84: buf == k.buf && len == k.len.
        let k1 = MpseBatchKey::new(0x1000, 4);
        let k2 = MpseBatchKey::new(0x1000, 4);
        let k3 = MpseBatchKey::new(0x2000, 4);
        let k4 = MpseBatchKey::new(0x1000, 5);
        assert_eq!(k1, k2);
        assert_ne!(k1, k3); // buf differs
        assert_ne!(k1, k4); // len differs
        assert_eq!(k1.buf, 0x1000);
        assert_eq!(k1.len, 4);
    }

    #[test]
    fn mpse_batch_item_ctor_faces() {
        use snort3::framework::mpse_batch::MpseBatchItem;
        // ground h:107-:108: MpseBatchItem(MpseGroup* s = nullptr) {
        // if (s) so.push_back(s); done = false; error = false; matches = 0; }
        let item = MpseBatchItem::new(None); // the `= nullptr` default arm
        assert!(item.so.is_empty());
        assert!(!item.done);
        assert!(!item.error);
        assert_eq!(item.matches, 0);

        let group = Box::into_raw(Box::new(snort3::framework::mpse_batch::MpseGroup::new()));
        let item2 = MpseBatchItem::new(Some(group));
        assert_eq!(item2.so.len(), 1);
        assert_eq!(item2.so[0], group);
        // the seat is a plain MpseGroup with null engines (no delete fires).
        unsafe { drop(Box::from_raw(group)) };
    }

    #[test]
    fn mpse_batch_default_faces() {
        use snort3::framework::mpse_batch::MpseBatch;
        // ground h:111-:115: the struct has no ctor (uninitialized); the
        // Rust zero arm nulls the seats + empties the map.
        let batch = MpseBatch::new();
        assert!(batch.mf.is_none());
        assert!(batch.context.is_null());
        assert!(batch.items.is_empty());
        // search_sync on the EMPTY map: cc:47 size guard false ->
        // searches stays false; cc:61 clear is a no-op; cc:63 false.
        let mut b2 = MpseBatch::new();
        assert!(!b2.search_sync());
        assert!(b2.items.is_empty());
        // can_fallback on the EMPTY map: the C h:163 items.begin() is
        // UB; the Rust null-safe twin answers false (cited).
        assert!(!b2.can_fallback());
    }

    #[test]
    fn mpse_batch_search_sync_non_empty_shape() {
        use snort3::framework::mpse_batch::{MpseBatch, MpseBatchItem, MpseBatchKey, MpseGroup};
        // cc:43-:64: non-empty -> searches = true; the deferred engine
        // legs ride cited no-ops; cc:61 items.clear(); return true.
        let mut batch = MpseBatch::new();
        let group = Box::into_raw(Box::new(MpseGroup::new()));
        batch.items.insert(MpseBatchKey::new(0x1000, 4), MpseBatchItem::new(Some(group)));
        assert!(!batch.items.is_empty());
        assert!(batch.search_sync(), "cc:50 searches = true on the non-empty face");
        assert!(batch.items.is_empty(), "cc:61 items.clear()");
        unsafe { drop(Box::from_raw(group)) };
    }

    #[test]
    fn mpse_batch_can_fallback_delegates_to_group() {
        use snort3::framework::mpse_batch::{MpseBatch, MpseBatchItem, MpseBatchKey, MpseGroup};
        // ground h:161-:164: items.begin()->second.so[0]->can_fallback().
        let normal = engine_seat();
        let offload = engine_seat();
        let group = MpseGroup::with_normal(normal);
        let seat = Box::into_raw(Box::new(group));
        let mut batch = MpseBatch::new();
        // offload None -> group can_fallback false -> batch false.
        batch.items.insert(MpseBatchKey::new(0x1000, 4), MpseBatchItem::new(Some(seat)));
        assert!(!batch.can_fallback());
        // distinct offload -> group can_fallback true -> batch true.
        unsafe { (*seat).offload_mpse = offload };
        assert!(batch.can_fallback());
        unsafe { drop(Box::from_raw(seat)) };
    }

    #[test]
    fn mpse_resp_type_reused_from_u9a() {
        // U9b REMOVED the Phase-1 stub's WRONG MpseRespType (Normal/
        // Offload — actually the Mpse::MpseType face); the batch legs
        // REUSE the U9a mpse.rs enum (mpse.h :56-:61 enumerators).
        use snort3::framework::mpse::MpseRespType;
        assert_eq!(MpseRespType::CompleteFail as i32, -1);
        assert_eq!(MpseRespType::NotComplete as i32, 0);
        assert_eq!(MpseRespType::CompleteSuccess as i32, 1);
        // the old forked face is GONE: mpse_batch re-exports nothing of
        // the kind (the module path no longer carries an enum named
        // MpseRespType of its own).
    }

    #[test]
    fn mpse_batch_key_hash_xor_shape() {
        use snort3::framework::mpse_batch::{MpseBatchKey, MpseBatchKeyHasher};
        use std::hash::{Hash, Hasher};
        // ground h:90-:96: h1 = hash<BUF>(k.buf); h2 = hash<LEN>(k.len);
        // return h1 ^ h2. The house law streams the composite as ONE
        // write_u64 (RssHasher law) — deterministic + XOR-sensitive.
        let k = MpseBatchKey::new(0x1000, 4);
        let mut h = MpseBatchKeyHasher::default();
        k.hash(&mut h);
        let got = h.finish();
        let want = (0x1000u64) ^ (4u64); // h:95 `return h1 ^ h2;`
        assert_eq!(got, want, "the XOR composite (h1 = ptr token, h2 = len)");
        // len sensitivity: a different len flips the composite.
        let mut h2 = MpseBatchKeyHasher::default();
        MpseBatchKey::new(0x1000, 5).hash(&mut h2);
        assert_ne!(h2.finish(), got);
    }

    // =========================================================================
    // U9c: the four MpseGroup::create_*_mpse factory legs (cc:86-:177).
    // The fixtures below are NULL-SEAT MpseApi records (every fn seat None —
    // the ground plugin registers the ones it has, mpse.h:141-:149); they
    // exercise the CONTROL FLOW only. P2p: the create legs are LANDED
    // (get_search_engine mpse_manager.rs:151-:190 + the cc:120/cc:169
    // set_api legs); with the null-ctor fixture the engine seat folds to
    // None, so the ground's true-returns still hold (the ground cc:94-:97
    // / cc:165-:170 arms return true without a null-check).
    // =========================================================================

    /// A null-seat MpseApi fixture (the cc:114/cf:139-:140 api-seat shape).
    /// NOT a concrete engine (scope: no acsmx2/ac_full/ac_bnfa).
    fn null_seat_api(name: &'static str) -> *const snort3::framework::mpse::MpseApi {
        use snort3::framework::base_api::{BaseApi, PlugType};
        use snort3::framework::mpse::MpseApi;
        Box::leak(Box::new(MpseApi {
            base: {
                let mut b = BaseApi::new(PlugType::PtSearchEngine);
                b.name = Some(name);
                b
            },
            flags: 0,
            activate: None,
            setup: None,
            start: None,
            stop: None,
            ctor: None, // the ground null arm until a plugin registers
            dtor: None,
            init: None,
            print: None,
            poll: None,
        }))
    }

    #[test]
    fn create_normal_mpse_agent_null_fp_arm() {
        use snort3::framework::mpse_batch::MpseGroup;
        // cc:88-:92: fp null -> search_api stays null; cc:99-:103 else-arm:
        // normal_mpse = nullptr; return false.
        let mut g = MpseGroup::new();
        assert!(!g.create_normal_mpse_agent(std::ptr::null(), std::ptr::null(), std::ptr::null()));
        assert!(g.get_normal_mpse().is_none());
    }

    #[test]
    fn create_normal_mpse_agent_null_seat_arm() {
        use snort3::detection::fp_config::FastPatternConfig;
        use snort3::framework::mpse_batch::MpseGroup;
        // cc:91-:92: fp non-null but get_search_api() null (the U35 seat
        // default — fp_config.rs:42); cc:99-:103 else-arm -> false.
        let fp = FastPatternConfig::new();
        let mut g = MpseGroup::new();
        assert!(!g.create_normal_mpse_agent(
            std::ptr::null(),
            &fp as *const FastPatternConfig,
            std::ptr::null(),
        ));
        assert!(g.get_normal_mpse().is_none());
    }

    #[test]
    fn create_normal_mpse_agent_api_seat_true_arm() {
        use snort3::detection::fp_config::FastPatternConfig;
        use snort3::framework::mpse_batch::MpseGroup;
        // cc:94-:97: search_api non-null -> get_search_engine (LANDED,
        // P2p, mpse_manager.rs:151-:190) -> the ground assigns the result
        // and returns TRUE without a null-check (cc:96-:97); the null-ctor
        // fixture folds the engine seat to None, so normal_mpse stays None
        // while the return is true.
        let api = null_seat_api("ac_bnfa");
        let mut fp = FastPatternConfig::new();
        fp.search_api = api;
        let mut g = MpseGroup::new();
        assert!(g.create_normal_mpse_agent(
            std::ptr::null(),
            &fp as *const FastPatternConfig,
            std::ptr::null(),
        ));
        assert!(g.get_normal_mpse().is_none(), "the null-ctor fixture folds the engine seat to None (cited)");
    }

    #[test]
    fn create_normal_mpse_type_default_and_unregistered() {
        use snort3::detection::fp_config::FastPatternConfig;
        use snort3::framework::mpse_batch::MpseGroup;
        // cc:108-:112: type null + fp null -> default "ac_bnfa"; cc:114
        // get_search_api("ac_bnfa") -> null (no plugin registered; locked by
        // mpse_manager_parity_test.rs:216-:220); cc:123-:127 -> false.
        let mut g = MpseGroup::new();
        assert!(!g.create_normal_mpse_type(std::ptr::null(), std::ptr::null(), None));
        assert!(g.get_normal_mpse().is_none());
        // cc:108-:109: fp non-null, get_search_method() null (no seat) ->
        // still the cc:112 default; same null api -> false.
        let fp = FastPatternConfig::new();
        let mut g2 = MpseGroup::new();
        assert!(!g2.create_normal_mpse_type(
            std::ptr::null(),
            &fp as *const FastPatternConfig,
            None,
        ));
        // an explicit type: same unregistered-null path.
        let mut g3 = MpseGroup::new();
        assert!(!g3.create_normal_mpse_type(
            std::ptr::null(),
            std::ptr::null(),
            Some("ac_bnfa"),
        ));
        assert!(g3.get_normal_mpse().is_none());
    }

    #[test]
    fn create_offload_mpse_agent_guard_arms() {
        use snort3::detection::fp_config::FastPatternConfig;
        use snort3::framework::mpse_batch::MpseGroup;
        // cc:136-:140: fp null -> both apis null -> cc:147-:151 false.
        let mut g = MpseGroup::new();
        assert!(!g.create_offload_mpse_agent(std::ptr::null(), std::ptr::null(), std::ptr::null()));
        assert!(g.get_offload_mpse().is_none());
        // cc:142: offload null -> guard false -> false (the h:46-:50
        // fallback-ladder arm: only the normal engine exists).
        let api = null_seat_api("ac_bnfa");
        let mut fp = FastPatternConfig::new();
        fp.search_api = api;
        let mut g2 = MpseGroup::new();
        assert!(!g2.create_offload_mpse_agent(
            std::ptr::null(),
            &fp as *const FastPatternConfig,
            std::ptr::null(),
        ));
        // cc:142: offload == search (same api) -> guard false -> false.
        fp.offload_search_api = api;
        let mut g3 = MpseGroup::new();
        assert!(!g3.create_offload_mpse_agent(
            std::ptr::null(),
            &fp as *const FastPatternConfig,
            std::ptr::null(),
        ));
        // cc:142-:145: DISTINCT offload api -> get_search_engine (LANDED,
        // P2p); the null-ctor fixture folds the seat to None, the ground-
        // shaped return stays true (no null-check, cc:144-:145).
        let api2 = null_seat_api("ac_full");
        fp.offload_search_api = api2;
        let mut g4 = MpseGroup::new();
        assert!(g4.create_offload_mpse_agent(
            std::ptr::null(),
            &fp as *const FastPatternConfig,
            std::ptr::null(),
        ));
        assert!(g4.get_offload_mpse().is_none(), "the null-ctor fixture folds the engine seat to None (cited)");
    }

    #[test]
    fn create_offload_mpse_sc_guard_and_ctor_arms() {
        use snort3::detection::fp_config::FastPatternConfig;
        use snort3::framework::mpse_batch::MpseGroup;
        // cc:159-:163: fp null -> both null -> cc:172-:176 false.
        let mut g = MpseGroup::new();
        assert!(!g.create_offload_mpse_sc(std::ptr::null(), std::ptr::null()));
        // cc:165: offload null -> false.
        let api = null_seat_api("ac_bnfa");
        let mut fp = FastPatternConfig::new();
        fp.search_api = api;
        let mut g2 = MpseGroup::new();
        assert!(!g2.create_offload_mpse_sc(std::ptr::null(), &fp as *const FastPatternConfig));
        // cc:165: offload == search -> false (same-api guard).
        fp.offload_search_api = api;
        let mut g3 = MpseGroup::new();
        assert!(!g3.create_offload_mpse_sc(std::ptr::null(), &fp as *const FastPatternConfig));
        // cc:165-:170: DISTINCT offload api -> get_module (null until
        // loaded) + the ctor seat is None -> the inert arm leaves the
        // seat None while the ground-shaped return is true (cc:170).
        let api2 = null_seat_api("ac_full");
        fp.offload_search_api = api2;
        let mut g4 = MpseGroup::new();
        assert!(g4.create_offload_mpse_sc(std::ptr::null(), &fp as *const FastPatternConfig));
        assert!(g4.get_offload_mpse().is_none(), "ctor seat None -> inert seat (cited)");
    }

    #[test]
    fn create_legs_do_not_touch_is_dup_seats() {
        use snort3::detection::fp_config::FastPatternConfig;
        use snort3::framework::mpse_batch::MpseGroup;
        // The ground create legs never assign the h:66-:67 is_dup pair (the
        // dtor cc:74/cc:80 reads it; the legs leave the NSDMI false).
        let api = null_seat_api("ac_bnfa");
        let mut fp = FastPatternConfig::new();
        fp.search_api = api;
        let mut g = MpseGroup::new();
        assert!(g.create_normal_mpse_agent(std::ptr::null(), &fp as *const FastPatternConfig, std::ptr::null()));
        assert!(!g.normal_is_dup);
        assert!(!g.offload_is_dup);
    }

    // =========================================================================
    // P2r: the batch-search driver twin — MpseBatch::search_type/search/
    // receive_responses + the search_sync legs (mpse.cc:55-:79,
    // mpse_batch.h:134-:143). A stub engine records the 5-arg search
    // call and returns a KNOWN count; the item bookkeeping is asserted.
    // =========================================================================

    use std::os::raw::{c_int, c_void};
    use std::sync::{Arc, Mutex};
    use snort3::framework::mpse::{MpseBase, MpseRespType, MpseType, PatternDescriptor};
    use snort3::search_engines::search_common::MpseMatch;

    /// The stub's recorded face (threaded through the seat so the test
    /// reads the counters WITHOUT a concrete downcast — the identity-seat
    /// law keeps the test off `dyn` casts).
    #[derive(Default)]
    struct StubRec {
        calls: i32,
        last_len: i32,
        saw_null_state: bool,
    }

    /// A stub engine seat: `search` records `(len)` + the state-pointer
    /// identity and returns the KNOWN count (3); `receive_responses` is
    /// NOT overridden (the mpse.rs:288 default CompleteSuccess answers —
    /// the ground h:94-:95 default arm).
    struct StubMpse {
        rec: Arc<Mutex<StubRec>>,
    }

    impl StubMpse {
        fn new(rec: Arc<Mutex<StubRec>>) -> Self {
            Self { rec }
        }
    }

    unsafe extern "C" fn stub_match(
        _user: *mut c_void,
        _tree: *mut c_void,
        _index: c_int,
        _context: *mut c_void,
        _list: *mut c_void,
    ) -> c_int {
        0
    }

    impl MpseBase for StubMpse {
        fn add_pattern(&mut self, _pat: *const u8, _len: u32, _desc: &PatternDescriptor, _user: *mut c_void) -> c_int {
            0
        }
        fn prep_patterns(&mut self, _sc: *mut snort3::main::snort_configp::SnortConfig) -> c_int {
            0
        }
        fn search(
            &mut self,
            _t: *const u8,
            n: c_int,
            _match_fn: MpseMatch,
            _context: *mut c_void,
            current_state: *mut c_int,
        ) -> c_int {
            let mut r = self.rec.lock().unwrap();
            r.calls += 1; // the cc:74 leg fired
            r.last_len = n; // the cc:75 `item.first.len` leg
            r.saw_null_state = current_state.is_null(); // cc:75 `&start_state` — never null
            drop(r);
            3 // the KNOWN count: cc:74 `matches += mpse->search(...)`
        }
        fn get_method(&self) -> &str {
            "stub_mpse"
        }
        fn set_verbose(&mut self, _b: Option<bool>) {}
        fn set_api(&mut self, _p: *const snort3::framework::mpse::MpseApi) {}
        fn get_api(&self) -> *const snort3::framework::mpse::MpseApi {
            std::ptr::null()
        }
    }

    /// A real FAT engine seat for the stub (the P2p `engine_seat()` shape,
    /// but the stub records the calls into `rec`).
    fn stub_seat(rec: Arc<Mutex<StubRec>>) -> Option<*mut dyn MpseBase> {
        let boxed: Box<dyn MpseBase> = Box::new(StubMpse::new(rec));
        Some(Box::into_raw(boxed))
    }

    #[test]
    fn mpse_batch_search_driver_walks_items_and_accumulates() {
        use snort3::framework::mpse_batch::{MpseBatch, MpseBatchItem, MpseBatchKey, MpseGroup};
        // mpse.cc:55-:79: iterate items; skip done; reset error/matches;
        // per group pick normal engine; matches += search(...); done = true.
        let rec = Arc::new(Mutex::new(StubRec::default()));
        let eng = stub_seat(rec.clone());
        let grp = Box::into_raw(Box::new(MpseGroup::with_normal(eng)));
        let mut batch = MpseBatch::new();
        batch.mf = Some(stub_match);
        let buf: u8 = 0x5a; // a real byte so the key address is a live pointer
        batch.items.insert(
            MpseBatchKey::new(&buf as *const u8 as usize, 4),
            MpseBatchItem::new(Some(grp)),
        );

        batch.search(); // h:134-:137 -> the cc:55-:79 driver, MPSE_TYPE_NORMAL

        // The item bookkeeping: cc:64-:65 reset, cc:74 accumulate, cc:77 done.
        let item = batch.items.values().next().unwrap();
        assert!(item.done, "cc:77 done = true");
        assert!(!item.error, "cc:64 error = false");
        assert_eq!(item.matches, 3, "cc:74 matches += the engine's KNOWN count");
        // The engine leg actually fired (the stub recorded it).
        {
            let r = rec.lock().unwrap();
            assert_eq!(r.calls, 1, "the cc:74 search leg fired once");
            assert_eq!(r.last_len, 4, "cc:75 item.first.len = 4");
            assert!(!r.saw_null_state, "cc:75 &start_state is never null");
        }

        // A SECOND pass skips the done item (cc:61-:62 continue).
        batch.search();
        assert_eq!(rec.lock().unwrap().calls, 1, "cc:61-:62 done items skip the engine");

        // mpse_type = Offload picks get_offload_mpse() (cc:71-:72); the
        // item is done, so the offload pass still skips it (cc:61-:62).
        batch.search_type(MpseType::Offload);
        assert_eq!(rec.lock().unwrap().calls, 1, "done skip outranks the type pick");

        unsafe { drop(Box::from_raw(grp)) };
    }

    #[test]
    fn mpse_batch_search_mf_none_fold_skips_engine_call() {
        use snort3::framework::mpse_batch::{MpseBatch, MpseBatchItem, MpseBatchKey, MpseGroup};
        // The mf-None fold (cited on search_type): the ground leaves mf
        // uninitialized (h:113); the None arm skips the engine call while
        // keeping the ground-shaped bookkeeping (reset + done latch).
        let rec = Arc::new(Mutex::new(StubRec::default()));
        let eng = stub_seat(rec.clone());
        let grp = Box::into_raw(Box::new(MpseGroup::with_normal(eng)));
        let mut batch = MpseBatch::new();
        assert!(batch.mf.is_none(), "the None arm is the faithful null fold");
        let buf: u8 = 0xa5;
        batch.items.insert(MpseBatchKey::new(&buf as *const u8 as usize, 2), MpseBatchItem::new(Some(grp)));
        batch.search();
        let item = batch.items.values().next().unwrap();
        assert!(item.done, "cc:77 done still latches on the None-mf arm");
        assert_eq!(item.matches, 0, "the engine call is skipped (no null fn called)");
        assert_eq!(rec.lock().unwrap().calls, 0, "the mf-None arm never calls the engine");
        unsafe { drop(Box::from_raw(grp)) };
    }

    #[test]
    fn mpse_batch_receive_responses_answers_engine_default() {
        use snort3::framework::mpse_batch::{MpseBatch, MpseBatchItem, MpseBatchKey, MpseGroup};
        // h:139-:143: the first bucket's first group's normal engine
        // answers receive_responses(MPSE_TYPE_NORMAL) — the stub does NOT
        // override it, so the mpse.rs:288 default CompleteSuccess answers.
        let rec = Arc::new(Mutex::new(StubRec::default()));
        let eng = stub_seat(rec.clone());
        let grp = Box::into_raw(Box::new(MpseGroup::with_normal(eng)));
        let mut batch = MpseBatch::new();
        let buf: u8 = 0x3c;
        batch.items.insert(MpseBatchKey::new(&buf as *const u8 as usize, 1), MpseBatchItem::new(Some(grp)));
        assert_eq!(
            batch.receive_responses(),
            MpseRespType::CompleteSuccess,
            "the engine default answers (h:94-:95)"
        );
        // Null-safe arms: empty map + empty so answer CompleteSuccess (the
        // C items.begin()/so[0] UB folds, cited on receive_responses).
        let mut empty = MpseBatch::new();
        assert_eq!(empty.receive_responses(), MpseRespType::CompleteSuccess);
        let null_grp = Box::into_raw(Box::new(MpseGroup::new())); // null engines
        empty.items.insert(MpseBatchKey::new(0x1000, 1), MpseBatchItem::new(Some(null_grp)));
        assert_eq!(empty.receive_responses(), MpseRespType::CompleteSuccess, "the None engine seat folds to the default");
        unsafe { drop(Box::from_raw(null_grp)) };
        unsafe { drop(Box::from_raw(grp)) };
    }

    #[test]
    fn mpse_batch_search_sync_fires_real_legs() {
        use snort3::framework::mpse_batch::{MpseBatch, MpseBatchItem, MpseBatchKey, MpseGroup};
        // cc:43-:64 with the LANDED legs: search() fires the engine, the
        // do-while runs receive_responses (CompleteSuccess -> one pass),
        // items.clear() empties the map. The PRE-clear bookkeeping is
        // observed via the stub (the item is cleared away by cc:61).
        let rec = Arc::new(Mutex::new(StubRec::default()));
        let eng = stub_seat(rec.clone());
        let grp = Box::into_raw(Box::new(MpseGroup::with_normal(eng)));
        let mut batch = MpseBatch::new();
        batch.mf = Some(stub_match);
        let buf: u8 = 0x7e;
        batch.items.insert(MpseBatchKey::new(&buf as *const u8 as usize, 3), MpseBatchItem::new(Some(grp)));
        assert!(batch.search_sync(), "cc:50 searches = true");
        assert!(batch.items.is_empty(), "cc:61 items.clear()");
        let r = rec.lock().unwrap();
        assert_eq!(r.calls, 1, "cc:52 search() fired the engine leg");
        assert_eq!(r.last_len, 3, "cc:75 the len leg rode through search_sync");
        unsafe { drop(Box::from_raw(grp)) };
    }

    #[test]
    fn mpse_batch_search_empty_map_is_null_safe() {
        use snort3::framework::mpse_batch::MpseBatch;
        // The C h:136 items.begin() on an EMPTY map is UB (end() deref);
        // the Rust driver answers nothing (the null-safe twin, cited).
        let mut batch = MpseBatch::new();
        batch.mf = Some(stub_match);
        batch.search(); // must not panic
        batch.search_type(MpseType::Offload);
        assert_eq!(batch.receive_responses(), MpseRespType::CompleteSuccess);
        assert!(batch.items.is_empty());
    }
}
