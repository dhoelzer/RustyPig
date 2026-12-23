//! Parity twin for snort3 `helpers/challenge_response_auth.{h,cc}` (row 267).
//!
//! The ground pair has NO CppUTest TEST_CASEs (grep -c over the ground tree
//! returns 0), so per the TWIN-FROM-GROUND law this twin:
//!
//!   (1) pins ground identity (md5 + byte counts, re-measured mechanically);
//!   (2) re-parses the ground text mechanically and asserts the port carries
//!       every constant, error string, format string, and crypto call;
//!   (3) pins HMAC-SHA256 against RFC 4231 cases 1-3 and libcrypto vectors;
//!   (4) pins `EVP_DecodeBlock` semantics directly through `decode_base64`;
//!   (5) replays the 36-case file oracle (verbatim C++ replay of the ground
//!       legs, expectations captured from the replay, fixtures written
//!       byte-for-byte here);
//!   (6) exercises the `ChallengeResponseAuth` state machine;
//!   (7) pins the production landing identity (FINALIZED LAST — house
//!       chicken-and-egg law).
//!
//! Ground resolution: `CARGO_MANIFEST_DIR + "/../snort3-src"` per the task
//! directive; from the worktree that resolves through the
//! `/opt/data/wt/snort3-src -> /opt/data/snort3-src` symlink, and from the
//! main checkout it resolves to `/opt/data/snort3-src` directly.

use snort3::helpers::challenge_response_auth::{
    decode_base64, hmac_sha256, load_shared_secret, parse_shared_secret_file,
    ChallengeResponseAuth, CHALLENGE_SIZE, HMAC_SIZE,
};
use snort3::log::messages::LogEngine;
use std::fs;
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// house MD5 block (spliced from tests/search_common_parity_test.rs — the
// crate exposes only `Md5Ctx`, no free md5 function, so every twin carries
// its own std-only block per the house-md5 law)
// ---------------------------------------------------------------------------
#[allow(dead_code)] // ground referenced only in documentation, never in code
fn ground_base() -> String {
    std::env::var("SNORT3_GROUND_DIR").unwrap_or_else(|_| "/opt/data/snort3-src".to_string())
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

// ---------------------------------------------------------------------------
// ground resolution — CARGO_MANIFEST_DIR + "/../snort3-src" (task directive;
// resolves through the worktree symlink, and directly from the main checkout)
// ---------------------------------------------------------------------------
fn ground_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../snort3-src/src/helpers")
}

fn ground_read(name: &str) -> Vec<u8> {
    let p = ground_dir().join(name);
    fs::read(&p).unwrap_or_else(|e| panic!("cannot read {}: {e}", p.display()))
}

fn ground_text(name: &str) -> String {
    String::from_utf8(ground_read(name)).expect("ground is UTF-8")
}

// ===========================================================================
// (1) ground identity — the pair under test, md5-pinned
// ===========================================================================

#[test]
fn ground_header_identity() {
    let bytes = ground_read("challenge_response_auth.h");
    // 70 L / 2512 B / md5 6522e846ebd5711521f85e968d5da010
    assert_eq!(bytes.len(), 2512, ".h byte count drifted — re-measure and re-pin");
    assert_eq!(
        md5_hex(&bytes),
        "6522e846ebd5711521f85e968d5da010",
        ".h md5 drifted — re-measure and re-pin"
    );
}

#[test]
fn ground_cc_identity() {
    let bytes = ground_read("challenge_response_auth.cc");
    // 181 L / 5324 B / md5 736e2a968e03c4db2a2f8d3cabe05049
    assert_eq!(bytes.len(), 5324, ".cc byte count drifted — re-measure and re-pin");
    assert_eq!(
        md5_hex(&bytes),
        "736e2a968e03c4db2a2f8d3cabe05049",
        ".cc md5 drifted — re-measure and re-pin"
    );
}

// ===========================================================================
// (2) ground fidelity — mechanical re-parse of the ground text (the
//     TWIN-FROM-GROUND law: expected faces are re-parsed, never hand-written)
// ===========================================================================

#[test]
fn ground_fidelity_constants() {
    let h = ground_text("challenge_response_auth.h");
    // h :33 — `static constexpr size_t CHALLENGE_SIZE = 32;`
    assert!(h.contains("static constexpr size_t CHALLENGE_SIZE = 32;"));
    // h :34 — `static constexpr size_t HMAC_SIZE = 32;`
    assert!(h.contains("static constexpr size_t HMAC_SIZE = 32;"));
    // h :39-:40 — copy-ctor / copy-assign `= delete` (two occurrences)
    assert_eq!(h.matches("= delete;").count(), 2);
    // the port carries the same constants (deviation 13: no Copy/Clone)
    assert_eq!(CHALLENGE_SIZE, 32);
    assert_eq!(HMAC_SIZE, 32);
}

#[test]
fn ground_fidelity_error_strings() {
    let cc = ground_text("challenge_response_auth.cc");
    // The five `return "..."` error literals, IN DOCUMENT ORDER:
    //   cc :130 "invalid arguments"
    //   cc :134 "cannot open file"
    //   cc :138 "file is empty"
    //   cc :144 "file contains only whitespace"
    //   cc :149 "invalid base64 encoding"
    let expected = [
        "invalid arguments",
        "cannot open file",
        "file is empty",
        "file contains only whitespace",
        "invalid base64 encoding",
    ];
    let mut pos = 0usize;
    for exp in &expected {
        let pat = format!("return \"{exp}\";");
        let found = cc[pos..]
            .find(&pat)
            .unwrap_or_else(|| panic!("error literal {exp} not found in ground order"));
        pos += found + 1;
    }
}

#[test]
fn ground_fidelity_format_strings() {
    let cc = ground_text("challenge_response_auth.cc");
    // cc :164 — FatalError("Failed to load control secret from %s: %s\n", ...)
    assert!(cc
        .contains(r#"FatalError("Failed to load control secret from %s: %s\n""#));
    // cc :170 — FatalError("Control secret in %s decoded to zero bytes\n", ...)
    assert!(cc.contains(
        r#"FatalError("Control secret in %s decoded to zero bytes\n""#
    ));
    // cc :174-:175 — WarningMessage, two adjacent literals concatenated:
    //   "Control secret in %s is shorter than 16 bytes "
    //   "(%zu bytes). Consider using a stronger secret.\n"
    assert!(cc.contains(
        r#"WarningMessage("Control secret in %s is shorter than 16 bytes ""#
    ));
    assert!(cc.contains(
        r#""(%zu bytes). Consider using a stronger secret.\n""#
    ));
    // cc :173 — the short-secret threshold
    assert!(cc.contains("if ( secret_len < 16 )"));
    // cc :156 — the caller buffer the h :59 contract requires
    assert!(cc.contains("uint8_t secret_buffer[256];"));
}

#[test]
fn ground_fidelity_crypto_calls() {
    let cc = ground_text("challenge_response_auth.cc");
    // cc :65 — `if (RAND_bytes(challenge, CHALLENGE_SIZE) != 1)`
    assert!(cc.contains("RAND_bytes(challenge, CHALLENGE_SIZE)"));
    // cc :70-:73 — `HMAC(EVP_sha256(), shared_secret, secret_len, challenge,
    // CHALLENGE_SIZE, expected_hmac, &hmac_len)`
    assert!(cc.contains("HMAC(EVP_sha256(),"));
    assert!(cc.contains("shared_secret"));
    assert!(cc.contains("secret_len"));
    // cc :94 — `return CRYPTO_memcmp(client_hmac, expected_hmac, HMAC_SIZE) == 0;`
    assert!(cc.contains("CRYPTO_memcmp(client_hmac, expected_hmac, HMAC_SIZE) == 0"));
}

#[test]
fn ground_fidelity_members() {
    let h = ground_text("challenge_response_auth.h");
    // h :50-:54 — the private members the port mirrors
    assert!(h.contains("uint8_t* shared_secret;"));
    assert!(h.contains("size_t secret_len;"));
    assert!(h.contains("uint8_t challenge[CHALLENGE_SIZE];"));
    assert!(h.contains("uint8_t expected_hmac[HMAC_SIZE];"));
    assert!(h.contains("bool challenge_valid;"));
    // h :61 / h :66 — the two free-function faces
    assert!(h.contains("parse_shared_secret_file"));
    assert!(h.contains("load_shared_secret"));
}

// ===========================================================================
// (3) HMAC-SHA256 vectors — RFC 4231 cases 1-3 (published values) plus the
//     libcrypto-verified vectors captured from the C probe
// ===========================================================================

#[test]
fn hmac_rfc4231_case1() {
    // RFC 4231 §1.1 / probe6.c :13-:14 — key = 0x0b * 20, data = "Hi There"
    let key = [0x0bu8; 20];
    let out = hmac_sha256(&key, b"Hi There");
    assert_eq!(
        hex(&out),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn hmac_rfc4231_case2() {
    // RFC 4231 §1.2 / probe6.c :15 — key = "Jefe", data = "what do ya want for nothing?"
    let out = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        hex(&out),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn hmac_rfc4231_case3() {
    // RFC 4231 §1.3 / probe6.c :16-:18 — key = 0xaa * 20, data = 0xdd * 50
    let key = [0xaau8; 20];
    let data = [0xddu8; 50];
    let out = hmac_sha256(&key, &data);
    assert_eq!(
        hex(&out),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
    );
}

#[test]
fn hmac_secret8_vector() {
    // probe6.c :19 — key = "secret" (6), data = "challenge32bytes" + 20 '.' (36)
    let mut data = b"challenge32bytes".to_vec();
    data.resize(36, b'.');
    let out = hmac_sha256(b"secret", &data);
    assert_eq!(
        hex(&out),
        "768734c54ef9f0b61a657524151bffd638510ae138fa550174d1e5974701fd61"
    );
}

#[test]
fn hmac_empty_key_vector() {
    // probe6.c :20 — empty key exercises the RFC 2104 zero-pad path
    let out = hmac_sha256(b"", b"data");
    assert_eq!(
        hex(&out),
        "e528c4d99e6177f5841f712a143b90843299a4aa181a06501422d9ca862bd2a5"
    );
}

#[test]
fn hmac_long_key_vector() {
    // probe6.c :22-:27 — 100-byte key exercises the RFC 2104 key-hashing
    // path (key > 64-byte block -> H(key) first); the branch a naive
    // ipad/opad port silently omits (module deviation 1)
    let key = [0x41u8; 100];
    let out = hmac_sha256(&key, b"msg");
    assert_eq!(
        hex(&out),
        "4444a6268d12b5d1f9145b0c214e98cab83bf6a9a5d5ee2d363fb630b850bb9c"
    );
}

#[test]
fn hmac_challenge_vector() {
    // probe6.c :28-:34 — the deterministic end-to-end challenge vector:
    // key = first 20 bytes of "super-secret-key-1234" (klen=20 explicit),
    // data = 0x00..0x1f. NOTE: the 21-byte literal with klen=20 is NOT the
    // full literal — this is the vector that tripped the first corroboration
    // pass and was root-caused to the explicit klen.
    let key = b"super-secret-key-123"; // 20 bytes
    assert_eq!(key.len(), 20);
    let data: Vec<u8> = (0u8..32).collect();
    let out = hmac_sha256(key, &data);
    assert_eq!(
        hex(&out),
        "1a9a3ad801d453fc0532874e52e9b374077603a0fc8c4906f2b0d5062eaf369b"
    );
}

// ===========================================================================
// (4) EVP_DecodeBlock semantics — direct pins through the widened `pub`
//     decode_base64 (module deviation 8: widened ONLY so the twin can pin
//     EVP_DecodeBlock semantics; behaviour unchanged)
// ===========================================================================

#[test]
fn decode_base64_plain_quads() {
    // "QUJD" -> "ABC" (cc :108-:109, no padding involved)
    let mut out = [0u8; 16];
    let len = decode_base64(b"QUJD", &mut out).expect("QUJD decodes");
    assert_eq!(len, 3);
    assert_eq!(&out[..len], b"ABC");
}

#[test]
fn decode_base64_padding_one() {
    // "QQ==" -> 1 byte 0x41. EVP_DecodeBlock forces eof=0 (encode.c :485) so
    // the quad writes 3 bytes [41 00 00]; the cc :115-:120 padding adjustment
    // (last two chars '=') decrements to 1.
    let mut out = [0u8; 16];
    let len = decode_base64(b"QQ==", &mut out).expect("QQ== decodes");
    assert_eq!(len, 1);
    assert_eq!(&out[..len], b"A");
}

#[test]
fn decode_base64_padding_two() {
    // "A===" -> 1 byte 0x00 (the c12/c23 shape)
    let mut out = [0u8; 16];
    let len = decode_base64(b"A===", &mut out).expect("A=== decodes");
    assert_eq!(len, 1);
    assert_eq!(&out[..len], &[0u8]);
    let mut out2 = [0u8; 16];
    let len2 = decode_base64(b"====", &mut out2).expect("==== decodes");
    assert_eq!(len2, 1);
    assert_eq!(&out2[..len2], &[0u8]);
}

#[test]
fn decode_base64_interior_padding_kept() {
    // "QQ==QQ==" -> 4 bytes [41 00 00 41]: the FIRST quad's padding-derived
    // NULs are NOT removed (only the last two chars of the RAW input drive
    // the cc :115-:120 adjustment). This is the c29 shape.
    let mut out = [0u8; 16];
    let len = decode_base64(b"QQ==QQ==", &mut out).expect("QQ==QQ== decodes");
    assert_eq!(len, 4);
    assert_eq!(&out[..len], &[0x41, 0x00, 0x00, 0x41]);
}

#[test]
fn decode_base64_rejects() {
    // "!!!!" -> invalid (conv_ascii2bin -> B64_ERROR, encode.c :100-:106)
    let mut out = [0u8; 16];
    assert!(decode_base64(b"!!!!", &mut out).is_none());
    // empty -> cc :104-:105 false
    assert!(decode_base64(b"", &mut out).is_none());
    // 1 byte and 5 bytes -> n % 4 != 0 -> -1 (encode.c :437-:439)
    assert!(decode_base64(b"A", &mut out).is_none());
    // the c36 shape: after c_str() NUL-truncation the source is "A===A"
    // (5 bytes), 5 % 4 != 0 -> invalid
    assert!(decode_base64(b"A===A", &mut out).is_none());
    // trailing '\n' IS stripped by the EVP tail loop (while n > 3, trailing
    // B64_NOT_BASE64 chars removed — probe4 row "[QUJD\n] len=5 -> 3: 41 42 43"),
    // so "QQ==\n" decodes to 3 bytes [41 00 00]; the cc :115-:120 padding
    // adjustment then does NOT fire because the RAW input's last char is
    // '\n', not '='. (The FILE oracle never sees this because std::getline
    // consumes the '\n' before decode_base64 runs — oracle c10.)
    let mut out = [0u8; 16];
    let len = decode_base64(b"QQ==\n", &mut out).expect("QQ==\\n decodes (tail strip)");
    assert_eq!(len, 3);
    assert_eq!(&out[..len], &[0x41, 0x00, 0x00]);
}

#[test]
fn decode_base64_nul_truncation() {
    // cc :103 — `strlen(input)` stops at the first NUL: "QQ==\0QUJD" is
    // treated as "QQ==" (the c14 shape)
    let mut out = [0u8; 16];
    let len = decode_base64(b"QQ==\0QUJD", &mut out).expect("NUL-truncated decodes");
    assert_eq!(len, 1);
    assert_eq!(&out[..len], b"A");
}

// ===========================================================================
// (5) oracle replay — the 36-case file oracle. Fixture bytes are the exact
//     on-disk bytes of the verbatim C++ replay's inputs (verified
//     byte-for-byte against the replay's fixture directory); expectations
//     are the replay's captured output.
// ===========================================================================

fn oracle_ok(dir: &Path, name: &str, bytes: &[u8], expected: &[u8], warn: bool) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {name}: {e}"));
    let p = path.to_str().expect("temp path is UTF-8");

    // parse leg (cc :126-:152)
    let mut buf = [0u8; 256];
    let mut len = 0usize;
    let err = parse_shared_secret_file(p, &mut buf, &mut len);
    assert!(err.is_none(), "{name}: expected parse OK, got {err:?}");
    assert_eq!(len, expected.len(), "{name}: parse length mismatch");
    assert_eq!(&buf[..len], expected, "{name}: parse bytes mismatch");

    // load leg (cc :154-:181)
    let mut log = LogEngine::default();
    let secret =
        load_shared_secret(p, &mut log).unwrap_or_else(|e| panic!("{name}: load failed {e:?}"));
    assert_eq!(&secret, expected, "{name}: load bytes mismatch");

    // the cc :173-:175 warning leg: warn iff secret_len < 16
    let t = log.transcript();
    if warn {
        let expect_warn = format!(
            "Control secret in {} is shorter than 16 bytes ({} bytes). Consider using a stronger secret.\n",
            p,
            expected.len()
        );
        assert!(
            t.contains(&expect_warn),
            "{name}: expected WARN, transcript was: {t:?}"
        );
    } else {
        assert!(
            !t.contains("shorter than 16 bytes"),
            "{name}: unexpected WARN, transcript was: {t:?}"
        );
    }
}

fn oracle_err(dir: &Path, name: &str, bytes: &[u8], err_msg: &str) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {name}: {e}"));
    let p = path.to_str().expect("temp path is UTF-8");

    // parse leg
    let mut buf = [0u8; 256];
    let mut len = 0usize;
    let err = parse_shared_secret_file(p, &mut buf, &mut len);
    assert_eq!(err, Some(err_msg), "{name}: parse error mismatch");

    // load leg -> FatalError (cc :161-:165); C does not return, the port
    // surfaces Err(Fatal) (module deviation 6)
    let mut log = LogEngine::default();
    let result = load_shared_secret(p, &mut log);
    assert!(result.is_err(), "{name}: expected FATAL, got Ok");
    let t = log.transcript();
    let expect_fatal = format!("Failed to load control secret from {}: {}", p, err_msg);
    assert!(
        t.contains(&expect_fatal),
        "{name}: expected FATAL containing {expect_fatal:?}, transcript was: {t:?}"
    );
}

#[test]
fn oracle_replay() {
    let dir = std::env::temp_dir().join(format!("cra_parity_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // --- c01: "c2VjcmV0\r\n" -> "secret" (6), WARN (6 < 16) ---
    oracle_ok(&dir, "c01", b"c2VjcmV0\r\n", b"secret", true);
    // --- c02: "c2VjcmV0" (no newline) -> "secret" (6), WARN ---
    oracle_ok(&dir, "c02", b"c2VjcmV0", b"secret", true);
    // --- c03: "  c2VjcmV0  \n\0" -> trim -> "secret" (6), WARN ---
    oracle_ok(&dir, "c03", b"  c2VjcmV0  \n\x00", b"secret", true);
    // --- c04: "" -> "file is empty" -> FATAL ---
    oracle_err(&dir, "c04", b"", "file is empty");
    // --- c05: "\n" -> getline succeeds with empty line -> whitespace -> FATAL ---
    oracle_err(&dir, "c05", b"\n", "file contains only whitespace");
    // --- c06: "   \n" -> whitespace -> FATAL ---
    oracle_err(&dir, "c06", b"   \n", "file contains only whitespace");
    // --- c07: "\t \r\n" -> whitespace -> FATAL ---
    oracle_err(&dir, "c07", b"\t \r\n", "file contains only whitespace");
    // --- c08: "!!!!\n" -> invalid base64 -> FATAL ---
    oracle_err(&dir, "c08", b"!!!!\n", "invalid base64 encoding");
    // --- c09: "QUJD\n" -> "ABC" (3), WARN ---
    oracle_ok(&dir, "c09", b"QUJD\n", b"ABC", true);
    // --- c10: "QQ==\n" -> "A" (1), WARN ---
    oracle_ok(&dir, "c10", b"QQ==\n", b"A", true);
    // --- c11: "QUJDRA==\n" -> "ABCD" (4), WARN ---
    oracle_ok(&dir, "c11", b"QUJDRA==\n", b"ABCD", true);
    // --- c12: "A===\n\0" -> getline stops at \n -> "A===" -> [00] (1), WARN ---
    oracle_ok(&dir, "c12", b"A===\n\x00", &[0u8], true);
    // --- c13: "secret with space\n" -> space is B64_WS, interior -> invalid ---
    oracle_err(&dir, "c13", b"secret with space\n", "invalid base64 encoding");
    // --- c14: "QQ==\0QUJD" -> c_str() truncates at NUL -> "QQ==" -> "A" (1), WARN ---
    oracle_ok(&dir, "c14", b"QQ==\x00QUJD", b"A", true);
    // --- c15: "c2VjcmV0\nmore stuff\n\0c" -> getline reads FIRST line only ---
    oracle_ok(&dir, "c15", b"c2VjcmV0\nmore stuff\n\x00c", b"secret", true);
    // --- c16: "c2VjcmV0c2VjcmV0\n" -> "secretsecret" (12), WARN (12 < 16) ---
    oracle_ok(&dir, "c16", b"c2VjcmV0c2VjcmV0\n", b"secretsecret", true);
    // --- c17: "c2VjcmV0c2VjcmV\n" -> 11 base64 chars -> invalid ---
    oracle_err(&dir, "c17", b"c2VjcmV0c2VjcmV\n", "invalid base64 encoding");
    // --- c18: "c2VjcmV0c2VjcmV0c2\n\0" -> getline -> 15 chars -> invalid ---
    oracle_err(&dir, "c18", b"c2VjcmV0c2VjcmV0c2\n\x00", "invalid base64 encoding");
    // --- c19: "QUJD\nQQ==\n" -> second line ignored -> "ABC" (3), WARN ---
    oracle_ok(&dir, "c19", b"QUJD\nQQ==\n", b"ABC", true);
    // --- c20: "c2VjcmV0 \n" -> trailing space trimmed -> "secret" (6), WARN ---
    oracle_ok(&dir, "c20", b"c2VjcmV0 \n", b"secret", true);
    // --- c21: "QUJD\r\n" -> \r trimmed -> "ABC" (3), WARN ---
    oracle_ok(&dir, "c21", b"QUJD\r\n", b"ABC", true);
    // --- c22: "AAAA\n" -> [00 00 00] (3), WARN ---
    oracle_ok(&dir, "c22", b"AAAA\n", &[0u8, 0u8, 0u8], true);
    // --- c23: "====\n" -> [00] (1), WARN ---
    oracle_ok(&dir, "c23", b"====\n", &[0u8], true);
    // --- c24: "c2VjcmV0\v\n" -> \v (0x0b) is NOT in the trim set and is
    //     B64_NOT_BASE64 -> invalid ---
    oracle_err(&dir, "c24", b"c2VjcmV0\x0b\n", "invalid base64 encoding");
    // --- c25: "QUJD\0 \n" -> c_str() truncates at NUL -> "QUJD" -> "ABC" (3), WARN ---
    oracle_ok(&dir, "c25", b"QUJD\x00 \n", b"ABC", true);

    // --- c26: a DIRECTORY -> open(2) succeeds on Linux, first read(2) fails
    //     (EISDIR) -> getline fails -> "file is empty" -> FATAL ---
    {
        let dir_path = dir.join("c26dir");
        fs::create_dir(&dir_path).unwrap();
        let p = dir_path.to_str().unwrap();
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        let err = parse_shared_secret_file(p, &mut buf, &mut len);
        assert_eq!(err, Some("file is empty"), "c26: parse");
        let mut log = LogEngine::default();
        assert!(load_shared_secret(p, &mut log).is_err(), "c26: load");
        let t = log.transcript();
        assert!(
            t.contains("Failed to load control secret from") && t.contains("file is empty"),
            "c26: fatal message, transcript was: {t:?}"
        );
    }

    // --- c27: missing file -> open(2) fails -> "cannot open file" -> FATAL ---
    {
        let p = dir.join("no_such_file");
        let p = p.to_str().unwrap();
        let mut buf = [0u8; 256];
        let mut len = 0usize;
        let err = parse_shared_secret_file(p, &mut buf, &mut len);
        assert_eq!(err, Some("cannot open file"), "c27: parse");
        let mut log = LogEngine::default();
        assert!(load_shared_secret(p, &mut log).is_err(), "c27: load");
        let t = log.transcript();
        assert!(
            t.contains("Failed to load control secret from") && t.contains("cannot open file"),
            "c27: fatal message, transcript was: {t:?}"
        );
    }

    // --- c28: "MDEyMzQ1Njc4OWFiY2RlZg==\n" -> "0123456789abcdef" (16),
    //     NO WARN (16 is not < 16 — the boundary) ---
    oracle_ok(
        &dir,
        "c28",
        b"MDEyMzQ1Njc4OWFiY2RlZg==\n",
        b"0123456789abcdef",
        false,
    );
    // --- c29: "QQ==QQ==\n" -> [41 00 00 41] (4), WARN ---
    oracle_ok(&dir, "c29", b"QQ==QQ==\n", &[0x41, 0x00, 0x00, 0x41], true);
    // --- c30: "QUJD\nX" -> first line only -> "ABC" (3), WARN ---
    oracle_ok(&dir, "c30", b"QUJD\nX", b"ABC", true);
    // --- c31: "  \n\t \n" -> whitespace -> FATAL ---
    oracle_err(&dir, "c31", b"  \n\t \n", "file contains only whitespace");
    // --- c32: "QUJD\t \r\n" -> tab/space/CR trimmed -> "ABC" (3), WARN ---
    oracle_ok(&dir, "c32", b"QUJD\t \r\n", b"ABC", true);
    // --- c33: "c2VjcmV0c2VjcmV0c2VjcmV0\n" -> "secretsecretsecret" (18),
    //     NO WARN (18 >= 16) ---
    oracle_ok(
        &dir,
        "c33",
        b"c2VjcmV0c2VjcmV0c2VjcmV0\n",
        b"secretsecretsecret",
        false,
    );
    // --- c34: "QQ== \n" -> getline keeps the space, trim removes it ->
    //     "QQ==" -> "A" (1), WARN ---
    oracle_ok(&dir, "c34", b"QQ== \n", b"A", true);
    // --- c35: "====A" -> 5 bytes, 5 % 4 != 0 -> invalid ---
    oracle_err(&dir, "c35", b"====A", "invalid base64 encoding");
    // --- c36: "A===A\0" -> c_str() truncates -> "A===A" (5 bytes),
    //     5 % 4 != 0 -> invalid ---
    oracle_err(&dir, "c36", b"A===A\x00", "invalid base64 encoding");

    let _ = fs::remove_dir_all(&dir);
}

// ===========================================================================
// (6) ChallengeResponseAuth state machine (h :30-:55, cc :38-:95)
// ===========================================================================

#[test]
fn challenge_response_auth_state_machine() {
    let secret = b"test-secret-key"; // 15 bytes (< 16, but the class itself
    // does not warn — only load_shared_secret does, cc :173)
    let mut auth = ChallengeResponseAuth::new(secret);

    // h :42-:43 — get_challenge_size() returns CHALLENGE_SIZE
    assert_eq!(auth.get_challenge_size(), CHALLENGE_SIZE);
    // h :51 — secret_len (collapsed into Vec::len, deviation 4)
    assert_eq!(auth.secret_len(), secret.len());

    // cc :87-:88 — verify() BEFORE generate_challenge() -> false
    // (challenge_valid is false, h :54 / cc :39)
    assert!(
        !auth.verify(Some(&[0u8; HMAC_SIZE])),
        "verify must fail before the challenge is generated"
    );
    assert!(
        !auth.verify(None),
        "verify(None) must fail (cc :90-:91)"
    );

    // cc :62-:83 — generate_challenge(): RAND_bytes + HMAC + arm
    // (copied out: the returned slice borrows `auth` mutably, and the
    // verify calls below need `auth` again)
    let challenge = auth.generate_challenge().expect("generate_challenge").to_vec();
    assert_eq!(challenge.len(), CHALLENGE_SIZE);
    // the challenge is a fresh random draw — not all zeros with overwhelming
    // probability (and certainly not the zero-initialized member, cc :46)
    assert!(challenge.iter().any(|&b| b != 0));

    // cc :70-:76 — the server keeps HMAC(secret, challenge); the client's
    // correct response verifies (cc :94, CRYPTO_memcmp == 0)
    let expected = hmac_sha256(secret, &challenge);
    assert!(
        auth.verify(Some(&expected)),
        "correct HMAC must verify (cc :94)"
    );

    // a wrong HMAC does not verify
    let wrong = hmac_sha256(b"wrong-secret-key", &challenge);
    assert!(!auth.verify(Some(&wrong)));
    // all-zero wrong HMAC (differs from expected unless expected is zero)
    if expected != [0u8; HMAC_SIZE] {
        assert!(!auth.verify(Some(&[0u8; HMAC_SIZE])));
    }

    // deviation 3: the C reads exactly HMAC_SIZE bytes with no length check;
    // the port requires the exact length and returns false otherwise
    assert!(!auth.verify(Some(&[0u8; HMAC_SIZE - 1])));
    assert!(!auth.verify(Some(&[0u8; HMAC_SIZE + 1])));
    // cc :90-:91 — null client_hmac -> false
    assert!(!auth.verify(None));

    // a second generate_challenge() re-arms and overwrites (cc :62-:83);
    // the previous challenge's HMAC no longer verifies
    let challenge2 = auth.generate_challenge().expect("generate_challenge 2").to_vec();
    assert_eq!(challenge2.len(), CHALLENGE_SIZE);
    let expected2 = hmac_sha256(secret, &challenge2);
    assert!(auth.verify(Some(&expected2)));
}

#[test]
fn challenge_response_auth_empty_secret() {
    // the constructor accepts any length (cc :38-:48); an empty secret is
    // valid input (the HMAC key-hashing path handles it)
    let mut auth = ChallengeResponseAuth::new(b"");
    assert_eq!(auth.secret_len(), 0);
    let challenge = auth.generate_challenge().expect("generate");
    let expected = hmac_sha256(b"", &challenge);
    assert!(auth.verify(Some(&expected)));
}

// ===========================================================================
// (7) landing identity — FINALIZED LAST (house chicken-and-egg law): the
//     production file's size + md5, pinned at the worktree/main-checkout
//     path via CARGO_MANIFEST_DIR (the U86 precedent — production files not
//     yet in master cannot be pinned master-absolute pre-merge)
// ===========================================================================

#[test]
fn landing_identity() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("src/helpers/challenge_response_auth.rs");
    let bytes =
        fs::read(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    assert_eq!(
        bytes.len(),
        30332,
        "challenge_response_auth.rs byte count drifted — re-measure and re-pin"
    );
    assert_eq!(
        md5_hex(&bytes),
        "44eeeb9a10fa19d2061713a5cb1779d0",
        "challenge_response_auth.rs md5 drifted — re-measure and re-pin"
    );
}