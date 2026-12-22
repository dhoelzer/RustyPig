//! Port of snort3 `src/helpers/challenge_response_auth.{h,cc}`.
//!
//! Ground: `/opt/data/snort3-src/src/helpers/challenge_response_auth.h` (70 L,
//! md5 `6522e846ebd5711521f85e968d5da010`) and
//! `/opt/data/snort3-src/src/helpers/challenge_response_auth.cc` (181 L, md5
//! `736e2a968e03c4db2a2f8d3cabe05049`). The `.cc` EXISTS — this is a
//! header+source pair, not a header-only helper.
//!
//! Challenge/response authentication for the control channel: the server side
//! hands out a random 32-byte challenge, keeps `HMAC-SHA256(shared_secret,
//! challenge)` to itself, and later verifies the client's 32-byte response.
//! Shared secrets are read from a base64-encoded file.
//!
//! Consumers (ground): `main/snort_config.cc:344` loads the secret, and
//! `control/control_mgmt.cc:418/:420/:436/:465` drives the challenge/verify
//! leg.
//!
//! Deviations (cited; see also KNOWN DEVIATIONS.md row 267):
//!
//! 1. `HMAC(EVP_sha256(), ...)` (cc :70-:73) — there is no HMAC face anywhere
//!    in the crate and NO new dependencies are permitted (Cargo.toml carries
//!    only `libc = "0.2.191"`). The HMAC-SHA256 core is therefore hand-rolled
//!    on `helpers::sha256::Sha256Ctx` — the landed `EVP_DigestInit_ex` /
//!    `EVP_DigestUpdate` / `EVP_DigestFinal_ex` twin (sha256.rs :51-:131) —
//!    following RFC 2104, INCLUDING the key-hashing path for keys longer than
//!    the 64-byte block (which OpenSSL takes and a naive ipad/opad port would
//!    silently skip). The twin pins it against RFC 4231 cases 1-3.
//! 2. `RAND_bytes(challenge, CHALLENGE_SIZE)` (cc :65) — the crate has no
//!    CSPRNG dependency, so the draw rides `/dev/urandom` exactly the way the
//!    only other random face in the port does (`utils::util::get_random_seed()`,
//!    util.rs :12-:29). An open/read failure maps to the C `!= 1` arm ->
//!    `None`.
//! 3. `CRYPTO_memcmp(client_hmac, expected_hmac, HMAC_SIZE)` (cc :94) — no
//!    constant-time compare exists in the crate, so it is hand-rolled as an
//!    XOR accumulator (branch-free per byte, same data-independent latency
//!    shape). ALSO: the C reads exactly `HMAC_SIZE` bytes from `client_hmac`
//!    with no length check; every in-contract caller passes a
//!    `uint8_t client_hmac[ChallengeResponseAuth::HMAC_SIZE]`
//!    (control_mgmt.cc :436), so the port requires
//!    `client_hmac.len() == HMAC_SIZE` and returns `false` otherwise instead of
//!    reproducing an out-of-bounds read.
//! 4. `new uint8_t[secret_len]` / `delete[]` (cc :42, :56) — `Vec<u8>` owns
//!    the buffer, and `secret_len` (h :51) collapses into `Vec::len()`. The
//!    destructor's zero-sensitive-memory-before-free (cc :53-:59) is preserved
//!    verbatim in `impl Drop`.
//! 5. The nullable raw pointers `const uint8_t*` / `const char*` (h :45, :61,
//!    :66) become `Option<&[u8]>` / `Option<&'static str>`. Note the
//!    INVERSION on `parse_shared_secret_file`: C returns `nullptr` on SUCCESS
//!    and a static error string on failure (h :58), so the Rust face returns
//!    `None` on success and `Some(msg)` on failure.
//! 6. `FatalError` (cc :164, :170) does not return in C — it runs the shutdown
//!    sequence and exits. The port takes `&mut LogEngine` and returns
//!    `Err(log.fatal_error(...))`, the landed house posture for a non-returning
//!    C fatal (`packet_io/trough.rs:382/:387`, "the Err arm REUSES the landed
//!    log::messages Fatal home ... NEVER abort in lib code"). The exit stays
//!    the embedding binary's responsibility (messages.rs :353-:356).
//! 7. `WarningMessage` (cc :174-:175) rides `LogEngine::warning_message`
//!    (messages.rs :390), the landed Rust twin of the global, so the warning
//!    is captured in the engine transcript for the parity replay.
//! 8. `decode_base64` (cc :98-:124) is `static` in C; it is widened to `pub`
//!    here ONLY so the twin can pin `EVP_DecodeBlock` semantics directly
//!    (the 36-case file oracle). Visibility change; behavior unchanged.
//! 9. `evp_decodeblock_int` / `conv_ascii2bin` and the `data_ascii2bin[128]`
//!    table (OpenSSL `crypto/evp/encode.c` :403-:481, :100-:106, :69-:84 @
//!    3.5.9) are ported verbatim, because the ground's padding adjustment
//!    (cc :115-:120) is defined in terms of the EXACT `EVP_DecodeBlock` return
//!    value. `EVP_DecodeBlock` forces `eof = 0` (encode.c :485), so every
//!    final quad writes 3 bytes and the decoded length is ALWAYS a multiple of
//!    3 — the padding-derived NULs are removed ONLY by cc :115-:120.
//! 10. The null-argument guard (cc :129-:130, `"invalid arguments"`) is
//!     structurally unreachable in Rust: references are non-null, so the
//!     three pointers can never be null. The ground string is kept as a
//!     documented constant rather than emitting a dead branch.
//! 11. C performs NO bounds check when writing through `secret_out` — a
//!     secret decoding past the 256-byte buffer smashes the stack (ground h
//!     :59 only documents the contract; cc :156 is the actual buffer). The
//!     port bounds-checks and reports `"invalid base64 encoding"` instead of
//!     reproducing undefined behavior.
//! 12. `load_shared_secret`'s `size_t& secret_len` out-param (h :66) collapses
//!     into the returned `Vec<u8>`'s length; the ground uses it only to size
//!     the allocation and the copy (cc :177-:178).
//! 13. `ChallengeResponseAuth` copy-ctor / copy-assign are `= delete` (h
//!     :39-:40); the Rust struct derives neither `Copy` nor `Clone`.
//! 14. `lib.rs`-style `using namespace snort` (cc :36) is implicit in the Rust
//!     module path (`helpers::challenge_response_auth`).

use crate::log::messages::{Fatal, LogEngine};
use crate::utils::cfmt::Arg;

use std::fs::File;
use std::io::Read;

/// `CHALLENGE_SIZE` (h :33) — `static constexpr size_t CHALLENGE_SIZE = 32;`
pub const CHALLENGE_SIZE: usize = 32;
/// `HMAC_SIZE` (h :34) — `static constexpr size_t HMAC_SIZE = 32;`
pub const HMAC_SIZE: usize = 32;

/// SHA-256's block size in bytes — the HMAC key/IPad/Opad block
/// (FIPS 198-1 / RFC 2104 §2; OpenSSL's `EVP_MD_BLOCK_LENGTH` for SHA-256).
const HMAC_BLOCK: usize = 64;

/// The C `"invalid arguments"` error string (cc :130). Unreachable in Rust —
/// see deviation 10. Kept so the twin can pin the ground string.
#[allow(dead_code)]
const ERR_INVALID_ARGS: &str = "invalid arguments";
/// cc :134.
const ERR_CANNOT_OPEN: &str = "cannot open file";
/// cc :138.
const ERR_EMPTY: &str = "file is empty";
/// cc :144.
const ERR_WHITESPACE: &str = "file contains only whitespace";
/// cc :149.
const ERR_BAD_BASE64: &str = "invalid base64 encoding";

// ===========================================================================
// OpenSSL evp/encode.c:403-481 — EVP_DecodeBlock, ported verbatim.
// ===========================================================================

/// `B64_EOLN` / `B64_CR` / `B64_EOF` / `B64_WS` / `B64_ERROR`
/// (encode.c :61-:65). `B64_EOLN`/`B64_CR` are documentation-only here (the
/// leading trim tests `== B64_WS` and the trailing strip tests
/// `b64_not_base64`); kept for ground fidelity.
#[allow(dead_code)]
const B64_EOLN: u8 = 0xF0;
#[allow(dead_code)]
const B64_CR: u8 = 0xF1;
#[allow(dead_code)] // encode.c :63 — kept for table legibility
const B64_EOF: u8 = 0xF2;
const B64_WS: u8 = 0xE0;
const B64_ERROR: u8 = 0xFF;

/// `#define B64_NOT_BASE64(a) (((a) | 0x13) == 0xF3)` (encode.c :66).
/// Matches exactly the marker values {0xE0..0xE3, 0xF0..0xF3}; note `=`
/// maps to 0x00 and `0x00 | 0x13 == 0x13 != 0xF3`, so PADDING IS NOT
/// STRIPPED by this macro (encode.c :66 + the `data_ascii2bin` table below).
const fn b64_not_base64(a: u8) -> bool {
    (a | 0x13) == 0xF3
}

/// `data_ascii2bin[128]` (encode.c :69-:84), transcribed mechanically from the
/// OpenSSL 3.5.9 source — NOT hand-computed. Covers ASCII 0..127 only; bytes
/// >= 0x80 never reach this table (see `conv_ascii2bin`).
const ASCII2BIN: [u8; 128] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xE0, 0xF0, 0xFF, 0xFF, 0xF1, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xE0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0x3E, 0xFF, 0xF2, 0xFF, 0x3F,
    0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B,
    0x3C, 0x3D, 0xFF, 0xFF, 0xFF, 0x00, 0xFF, 0xFF,
    0xFF, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
    0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
    0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16,
    0x17, 0x18, 0x19, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20,
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
    0x31, 0x32, 0x33, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

/// `conv_ascii2bin(unsigned char a, const unsigned char *table)`
/// (encode.c :100-:106, the non-EBCDIC arm): any byte with the high bit set
/// is `B64_ERROR` WITHOUT a table lookup, so the table needs only 128 entries.
const fn conv_ascii2bin(a: u8) -> u8 {
    if a & 0x80 != 0 {
        B64_ERROR
    } else {
        ASCII2BIN[a as usize]
    }
}

/// `evp_decodeblock_int` (encode.c :403-:481) with `ctx == NULL` and the SRP
/// alphabet unreachable — i.e. exactly what `EVP_DecodeBlock`
/// (encode.c :483-:486) calls. `eof` is parameterized only because
/// `EVP_DecodeFinal` (encode.c :488-:494) passes `-1`; the ground's
/// `decode_base64` (cc :108) goes through `EVP_DecodeBlock`, which forces 0.
///
/// `input` is the (possibly NUL-truncated) source bytes; `output` receives the
/// decoded bytes; the return mirrors the C `int` (`-1` on error, else the
/// number of bytes written — ALWAYS a multiple of 3, since `eof == 0` makes
/// every quad write 3).
fn evp_decodeblock_int(input: &[u8], output: &mut [u8], eof: i32) -> i32 {
    let mut ret: i32 = 0;
    let mut f = 0usize; // the C `f` pointer, as an offset
    let mut n = input.len();

    // "trim whitespace from the start of the line." (encode.c :424-:428)
    // ONLY `B64_WS` (space, tab) is skipped here — `\n` is `B64_EOLN` and
    // `\r` is `B64_CR`, neither of which is trimmed at the start.
    while n > 0 && conv_ascii2bin(input[f]) == B64_WS {
        f += 1;
        n -= 1;
    }

    // "strip off stuff at the end of the line" (encode.c :430-:435): any
    // `B64_NOT_BASE64` char while `n > 3`.
    while n > 3 && b64_not_base64(conv_ascii2bin(input[f + n - 1])) {
        n -= 1;
    }

    if n % 4 != 0 {
        return -1;
    }
    if n == 0 {
        return 0;
    }

    let mut t = 0usize; // the C `t` pointer, as an offset

    // "all 4-byte blocks except the last one do not have padding."
    // (encode.c :446-:461) — `i < n - 4` is safe: `n >= 4` here.
    let mut i = 0usize;
    while i < n - 4 {
        let a = conv_ascii2bin(input[f]);
        let b = conv_ascii2bin(input[f + 1]);
        let c = conv_ascii2bin(input[f + 2]);
        let d = conv_ascii2bin(input[f + 3]);
        f += 4;
        i += 4;
        if (a | b | c | d) & 0x80 != 0 {
            return -1;
        }
        let l = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);
        output[t] = ((l >> 16) & 0xff) as u8;
        output[t + 1] = ((l >> 8) & 0xff) as u8;
        output[t + 2] = (l & 0xff) as u8;
        t += 3;
        ret += 3;
    }

    // "process the last block that may have padding." (encode.c :463-:480)
    let a = conv_ascii2bin(input[f]);
    let b = conv_ascii2bin(input[f + 1]);
    let c = conv_ascii2bin(input[f + 2]);
    let d = conv_ascii2bin(input[f + 3]);
    if (a | b | c | d) & 0x80 != 0 {
        return -1;
    }
    let l = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | (d as u32);

    // `EVP_DecodeBlock` forces `eof = 0`, so this is the `case 0:` arm: all
    // three bytes are written and padding is NOT dropped.
    let eof = if eof == -1 { ((c == b'=') as i32) + ((d == b'=') as i32) } else { eof };
    match eof {
        2 => {
            output[t] = ((l >> 16) & 0xff) as u8;
        }
        1 => {
            output[t] = ((l >> 16) & 0xff) as u8;
            output[t + 1] = ((l >> 8) & 0xff) as u8;
        }
        _ => {
            output[t] = ((l >> 16) & 0xff) as u8;
            output[t + 1] = ((l >> 8) & 0xff) as u8;
            output[t + 2] = (l & 0xff) as u8;
        }
    }
    ret += 3 - eof;

    ret
}

/// `EVP_DecodeBlock(t, f, n)` (encode.c :483-:486) — the exact call the ground
/// makes at cc :108-:109. `eof` is hardcoded 0, as in the C.
fn evp_decode_block(input: &[u8], output: &mut [u8]) -> i32 {
    evp_decodeblock_int(input, output, 0)
}

/// `decode_base64(const char* input, uint8_t* output, size_t* output_len)`
/// (cc :98-:124), verbatim.
///
/// The C `strlen` semantics are preserved: `input` is treated as NUL-terminated,
/// so a byte string containing an interior NUL is truncated at that NUL (this
/// is what makes the cc :14 `"QQ==\0QUJD"` fixture decode as `"QQ=="`).
///
/// `None` mirrors the C `false`. On `Some(len)`, `output[..len]` holds the
/// decoded bytes. Deviation 11: the C writes through the raw pointer with no
/// bounds check; the port bounds-checks against `output.len()`.
pub fn decode_base64(input: &[u8], output: &mut [u8]) -> Option<usize> {
    // cc :103 — `size_t input_len = strlen(input);` (stops at the first NUL)
    let end = input.iter().position(|&b| b == 0).unwrap_or(input.len());
    let input = &input[..end];

    // cc :104-:105 — `if (input_len == 0) return false;`
    if input.is_empty() {
        return None;
    }

    // cc :108-:109 — `int decoded_len = EVP_DecodeBlock(output, ..., input_len);`
    // Deviation 11 guard: the C writes `input_len / 4 * 3` bytes through the
    // raw pointer with NO bounds check (cc :156's buffer is 256). The port
    // refuses rather than reproducing UB: a source that would decode past the
    // caller's buffer reports failure (-> "invalid base64 encoding" at
    // cc :149), never a panic.
    if input.len() / 4 * 3 > output.len() {
        return None;
    }
    let decoded_len = evp_decode_block(input, output);

    // cc :111-:112 — `if (decoded_len < 0) return false;`
    if decoded_len < 0 {
        return None;
    }
    let mut decoded_len = decoded_len as usize;

    // Deviation 11 — the C would write past `output`; the port refuses.
    if decoded_len > output.len() {
        return None;
    }

    // cc :115-:120 — "Handle padding". NOTE the adjustment reads the RAW
    // strlen'd input's last two bytes, so a trailing whitespace char (which
    // `evp_decode_block` stripped) BLOCKS the decrement. This is the ONLY
    // place the padding-derived NULs are removed.
    let input_len = input.len();
    if input_len > 0 && input[input_len - 1] == b'=' {
        decoded_len -= 1;
        if input_len > 1 && input[input_len - 2] == b'=' {
            decoded_len -= 1;
        }
    }

    // cc :122 — `*output_len = decoded_len;`
    Some(decoded_len)
}

// ===========================================================================
// OpenSSL hmac.h — HMAC-SHA256 (deviation 1).
// ===========================================================================

/// `HMAC(EVP_sha256(), key, key_len, data, data_len, md, &md_len)`
/// (cc :70-:73), hand-rolled per RFC 2104 on the landed SHA-256 twin
/// (`helpers::sha256::Sha256Ctx`).
///
/// The key path is the full RFC 2104 one: a key longer than the 64-byte block
/// is first hashed down to 32 bytes and then zero-padded to the block (the
/// branch OpenSSL takes and a naive ipad/opad port silently omits); a shorter
/// key is zero-padded as-is.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; HMAC_BLOCK];
    if key.len() > HMAC_BLOCK {
        // RFC 2104 §2: "if key_len > B, then key = H(key)".
        let mut ctx = crate::helpers::sha256::Sha256Ctx::new();
        ctx.update(key);
        let hashed = ctx.finalize();
        k[..hashed.len()].copy_from_slice(&hashed);
    } else {
        k[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; HMAC_BLOCK];
    let mut opad = [0x5cu8; HMAC_BLOCK];
    for i in 0..HMAC_BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }

    // inner = H((key ^ ipad) || msg); outer = H((key ^ opad) || inner)
    let mut inner = crate::helpers::sha256::Sha256Ctx::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = crate::helpers::sha256::Sha256Ctx::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// `CRYPTO_memcmp(a, b, len)` — constant-time equality (cc :94). No such face
/// exists in the crate, so it is hand-rolled (deviation 3): an XOR accumulator
/// over every byte, compared once at the end, so the branch taken does not
/// depend on WHERE (or whether) the first difference occurs.
///
/// Returns `0` for equal, `1` for unequal — the C's contract.
fn crypto_memcmp(a: &[u8], b: &[u8]) -> i32 {
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    if diff == 0 {
        0
    } else {
        1
    }
}

/// `RAND_bytes(challenge, CHALLENGE_SIZE)` (cc :65) — the crate has no CSPRNG
/// dependency, so the draw rides `/dev/urandom` exactly like the only other
/// random face in the port (`utils::util::get_random_seed()`, util.rs :12-:29).
/// `false` mirrors the C `!= 1` failure arm (deviation 2).
fn rand_bytes(out: &mut [u8]) -> bool {
    match File::open("/dev/urandom") {
        Ok(mut f) => f.read_exact(out).is_ok(),
        Err(_) => false,
    }
}

// ===========================================================================
// ChallengeResponseAuth (h :30-:55, cc :38-:95)
// ===========================================================================

/// `class ChallengeResponseAuth` (h :30-:55).
///
/// Copy-ctor / copy-assign are `= delete` in the ground (h :39-:40); this
/// struct derives neither `Copy` nor `Clone` (deviation 13).
pub struct ChallengeResponseAuth {
    /// `uint8_t* shared_secret` (h :50) — `new uint8_t[secret_len]` + memcpy
    /// (cc :42-:43). `secret_len` (h :51) collapses into `Vec::len()`
    /// (deviation 4).
    shared_secret: Vec<u8>,
    /// `uint8_t challenge[CHALLENGE_SIZE]` (h :52) — a fixed 32-byte member.
    challenge: [u8; CHALLENGE_SIZE],
    /// `uint8_t expected_hmac[HMAC_SIZE]` (h :53) — a fixed 32-byte member.
    expected_hmac: [u8; HMAC_SIZE],
    /// `bool challenge_valid` (h :54) — armed by `generate_challenge()` only.
    challenge_valid: bool,
}

impl ChallengeResponseAuth {
    /// `ChallengeResponseAuth(const uint8_t* secret, size_t secret_len)`
    /// (h :36, cc :38-:48).
    pub fn new(secret: &[u8]) -> Self {
        ChallengeResponseAuth {
            // cc :42-:43 — `shared_secret = new uint8_t[secret_len];
            // memcpy(shared_secret, secret, secret_len);`
            shared_secret: secret.to_vec(),
            // cc :46 — `memset(challenge, 0, sizeof(challenge));`
            challenge: [0u8; CHALLENGE_SIZE],
            // cc :47 — `memset(expected_hmac, 0, sizeof(expected_hmac));`
            expected_hmac: [0u8; HMAC_SIZE],
            // cc :39 — `challenge_valid(false)`
            challenge_valid: false,
        }
    }

    /// `size_t get_challenge_size() const { return CHALLENGE_SIZE; }`
    /// (h :42-:43).
    pub fn get_challenge_size(&self) -> usize {
        CHALLENGE_SIZE
    }

    /// The shared-secret length the C kept in `secret_len` (h :51).
    pub fn secret_len(&self) -> usize {
        self.shared_secret.len()
    }

    /// `const uint8_t* generate_challenge()` (h :45, cc :62-:83).
    ///
    /// `None` mirrors the C's `nullptr` returns (cc :66, :75, :79); on
    /// `Some(..)` the slice is the member `challenge` array, exactly as the C
    /// returns a pointer into it.
    pub fn generate_challenge(&mut self) -> Option<&[u8]> {
        // cc :65-:66 — `if (RAND_bytes(challenge, CHALLENGE_SIZE) != 1)
        // return nullptr;`
        if !rand_bytes(&mut self.challenge) {
            return None;
        }

        // cc :68-:76 — `HMAC(EVP_sha256(), shared_secret, secret_len,
        // challenge, CHALLENGE_SIZE, expected_hmac, &hmac_len)`; the C's
        // NULL-return arm (cc :74-:76) is unreachable for SHA-256, which has
        // no dynamic failure mode, so the Rust core cannot fail.
        let hmac = hmac_sha256(&self.shared_secret, &self.challenge);

        // cc :78-:79 — `if (hmac_len != HMAC_SIZE) return nullptr;`. The C
        // guard exists because EVP's `md_len` is a dynamic out-param; a
        // SHA-256 digest is always 32 bytes, so this never fires here. Kept
        // for ground fidelity.
        if hmac.len() != HMAC_SIZE {
            return None;
        }
        self.expected_hmac = hmac;

        // cc :81 — `challenge_valid = true;`
        self.challenge_valid = true;

        // cc :82 — `return challenge;`
        Some(&self.challenge)
    }

    /// `bool verify(const uint8_t* client_hmac)` (h :47, cc :85-:95).
    ///
    /// `None` mirrors the C's null `client_hmac` (cc :90-:91 -> false).
    /// Deviation 3: the C reads exactly `HMAC_SIZE` bytes with no length
    /// check, so a wrong-length slice would be an out-of-bounds read; the port
    /// requires the exact length and returns `false` otherwise.
    pub fn verify(&self, client_hmac: Option<&[u8]>) -> bool {
        // cc :87-:88 — `if (!challenge_valid) return false;`
        if !self.challenge_valid {
            return false;
        }

        // cc :90-:91 — `if (!client_hmac) return false;`
        let Some(client_hmac) = client_hmac else {
            return false;
        };

        // cc :94 — `return CRYPTO_memcmp(client_hmac, expected_hmac,
        // HMAC_SIZE) == 0;`
        if client_hmac.len() != HMAC_SIZE {
            return false;
        }
        crypto_memcmp(client_hmac, &self.expected_hmac) == 0
    }
}

impl Drop for ChallengeResponseAuth {
    /// `~ChallengeResponseAuth()` (h :37, cc :50-:60) — zero the sensitive
    /// memory BEFORE releasing it (cc :52-:59). `Vec`'s own drop performs the
    /// `delete[]` (deviation 4); the zeroing is the security-relevant half and
    /// is preserved verbatim.
    fn drop(&mut self) {
        // cc :53-:57 — `if (shared_secret) { memset(shared_secret, 0,
        // secret_len); delete[] shared_secret; }`
        for b in self.shared_secret.iter_mut() {
            *b = 0;
        }
        // cc :58 — `memset(challenge, 0, sizeof(challenge));`
        for b in self.challenge.iter_mut() {
            *b = 0;
        }
        // cc :59 — `memset(expected_hmac, 0, sizeof(expected_hmac));`
        for b in self.expected_hmac.iter_mut() {
            *b = 0;
        }
    }
}

// ===========================================================================
// Free functions (h :61, h :66)
// ===========================================================================

/// `parse_shared_secret_file(const char* filename, uint8_t* secret_out,
/// size_t* secret_len_out)` (h :61, cc :126-:152).
///
/// **The C convention is INVERTED in Rust**: the ground returns `nullptr` on
/// SUCCESS and a static error-message string on failure (h :58). Here `None`
/// means success and `Some(msg)` carries the ground's error string.
///
/// On success `*secret_len_out` receives the decoded length (cc :122) and
/// `secret_out[..len]` the decoded bytes. Per h :59 the caller's buffer "must
/// be at least 256 bytes"; `load_shared_secret` (cc :156) uses exactly that.
///
/// Deviation 10: the cc :129-:130 null-argument guard (`ERR_INVALID_ARGS`) is
/// unreachable because Rust references are non-null.
pub fn parse_shared_secret_file(
    filename: &str,
    secret_out: &mut [u8],
    secret_len_out: &mut usize,
) -> Option<&'static str> {
    // cc :129-:130 — `if (!filename || !secret_out || !secret_len_out)
    // return "invalid arguments";` — unreachable (deviation 10).

    // cc :132-:134 — `std::ifstream file(filename); if (!file.is_open())
    // return "cannot open file";`. On Linux the open(2) of a directory SUCCEEDS
    // (openat O_RDONLY on a dir is legal), so the ground's c26 case reaches the
    // getline arm, not this one. `is_open()` only reflects the open(2), hence a
    // directory passes here and fails at the first read below (read(2) -> EISDIR
    // -> getline fail -> "file is empty"). A missing path fails the open(2) ->
    // "cannot open file" (ground c27).
    let mut file = match File::open(filename) {
        Ok(f) => f,
        Err(_) => return Some(ERR_CANNOT_OPEN),
    };
    // getline is byte-based and reads only up to the first '\n', so the port
    // reads ONE byte at a time (matching `std::getline`'s stream semantics) and
    // never slurps the whole file. A DIRECTORY read errors (EISDIR) — ground
    // c26 reaches "file is empty" through this path, mirroring ifstream's
    // first-getline failure; a plain read error does too. An empty file returns
    // Ok with nothing extracted -> getline fail -> "file is empty" (c04).
    let mut raw: Vec<u8> = Vec::new();
    let mut saw_eof = false;
    let mut read_failed = false;
    let mut buf = [0u8; 1];
    loop {
        match file.read(&mut buf) {
            Ok(0) => {
                saw_eof = true;
                break;
            }
            Ok(1) => {
                if buf[0] == b'\n' {
                    // getline stops at and consumes the first '\n'.
                    break;
                }
                raw.push(buf[0]);
            }
            Ok(_) => unreachable!("single-byte read returns 0 or 1"),
            Err(_) => {
                // read(2) failure (e.g. EISDIR on a directory) -> getline fails.
                read_failed = true;
                break;
            }
        }
    }
    // getline FAILS only when it extracted nothing AND hit EOF or an error
    // (cc :137-:138). A leading '\n' yields an empty but SUCCESSFUL getline
    // (ground c05 -> the whitespace error below, not this arm).
    if raw.is_empty() && (saw_eof || read_failed) {
        return Some(ERR_EMPTY);
    }
    let line: &[u8] = &raw;

    // cc :140-:144 — trim `find_first_not_of(" \t\r\n")` /
    // `find_last_not_of(" \t\r\n")`; all-whitespace -> error. Byte-based, as
    // in C++ `std::string`.
    const WS: &[u8] = b" \t\r\n";
    let start = line.iter().position(|b| !WS.contains(b));
    let end = line.iter().rposition(|b| !WS.contains(b));
    let Some(start) = start else {
        return Some(ERR_WHITESPACE);
    };
    let Some(end) = end else {
        return Some(ERR_WHITESPACE);
    };
    // cc :146 — `std::string secret_b64 = line.substr(start, end - start + 1);`
    let secret_b64 = &line[start..=end];

    // cc :148-:149 — `if (!decode_base64(secret_b64.c_str(), secret_out,
    // secret_len_out)) return "invalid base64 encoding";`
    match decode_base64(secret_b64, secret_out) {
        Some(len) => {
            // cc :122 (via cc :148) — `*output_len = decoded_len;`
            *secret_len_out = len;
            // cc :151 — `return nullptr;`
            None
        }
        None => Some(ERR_BAD_BASE64),
    }
}

/// `load_shared_secret(const char* filename, size_t& secret_len)`
/// (h :66, cc :154-:181).
///
/// Returns the decoded secret; `Err(Fatal)` mirrors the two ground
/// `FatalError` legs (cc :164, :170), which in C do not return (deviation 6).
/// On `Err`, `secret_len` is left 0 exactly as the ground leaves it
/// (cc :157 sets `secret_len = 0` before parsing, and neither fatal leg
/// touches it again).
///
/// Deviation 12: the `size_t&` out-param collapses into the `Vec`'s length.
pub fn load_shared_secret(filename: &str, log: &mut LogEngine) -> Result<Vec<u8>, Fatal> {
    // cc :156-:157 — `uint8_t secret_buffer[256]; secret_len = 0;`
    let mut secret_buffer = [0u8; 256];
    let mut secret_len = 0usize;

    // cc :159 — `const char* err = parse_shared_secret_file(filename,
    // secret_buffer, &secret_len);`
    let err = parse_shared_secret_file(filename, &mut secret_buffer, &mut secret_len);

    // cc :161-:165 — `if (err) { memset(secret_buffer, 0, sizeof(secret_buffer));
    // FatalError("Failed to load control secret from %s: %s\n", filename, err); }`
    if let Some(err) = err {
        for b in secret_buffer.iter_mut() {
            *b = 0;
        }
        let f = log.fatal_error(
            "Failed to load control secret from %s: %s\n",
            &[Arg::S(Some(filename.into())), Arg::S(Some(err.into()))],
        );
        // C does not return here (the process exits); the port surfaces the
        // typed Fatal so the caller controls flow (deviation 6).
        return Err(f);
    }

    // cc :167-:171 — `if (secret_len == 0) { memset(...);
    // FatalError("Control secret in %s decoded to zero bytes\n", filename); }`
    if secret_len == 0 {
        for b in secret_buffer.iter_mut() {
            *b = 0;
        }
        let f = log.fatal_error(
            "Control secret in %s decoded to zero bytes\n",
            &[Arg::S(Some(filename.into()))],
        );
        return Err(f);
    }

    // cc :173-:175 — `if (secret_len < 16) WarningMessage("Control secret in
    // %s is shorter than 16 bytes (%zu bytes). Consider using a stronger
    // secret.\n", filename, secret_len);`
    // NOTE the two adjacent string literals concatenate in C, and `%zu` takes
    // the full 64-bit slot (cfmt.rs :232 accepts `z`, and `mask_u`'s fall-through
    // at :68-:79 passes `u64` through unmasked).
    if secret_len < 16 {
        log.warning_message(
            "Control secret in %s is shorter than 16 bytes (%zu bytes). Consider using a stronger secret.\n",
            &[Arg::S(Some(filename.into())), Arg::U(secret_len as u64)],
        );
    }

    // cc :177-:178 — `uint8_t* secret = new uint8_t[secret_len];
    // memcpy(secret, secret_buffer, secret_len);`
    let secret = secret_buffer[..secret_len].to_vec();
    // cc :179 — `memset(secret_buffer, 0, sizeof(secret_buffer));`
    for b in secret_buffer.iter_mut() {
        *b = 0;
    }
    // cc :180 — `return secret;`
    Ok(secret)
}