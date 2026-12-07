//! Row 53 companion — the ground `ips_options/sd_credit_card.cc` (136 L,
//! md5 `cf853588b8a8fd74f3c86e69820b7dc7`, header `sd_credit_card.h` :27
//! `int SdLuhnAlgorithm(const uint8_t *buf, unsigned long long buflen);`)
//! transcribed LITERALLY per the porting law (NEXT.md / ORCHESTRATOR_PROMPT
//! — byte-carrying payload strings ride Vec<u8>; no special-casing;
//! deviations only when structurally forced).
//!
//! Ground facts (all line cites are `sd_credit_card.cc` unless noted):
//!   * cc:20 `// sd_credit_card.cc author Ryan Jordan`.
//!   * cc:31 `#define ISSUER_SIZE     4`
//!   * cc:32 `#define CC_COPY_BUF_LEN 20 /* 16 digits + 3 spaces/dashes +
//!     null */`
//!   * cc:33 `#define MIN_CC_BUF_LEN  15 /* 13 digits + 2 surrounding
//!     non-digits */`
//!   * cc:35-:61 `static inline int CheckIssuers(const uint8_t *cardnum,
//!     uint32_t buflen)` — the issuer-IID gate: null or buflen < ISSUER_SIZE
//!     -> 0; Visa cardnum[0]=='4' -> 1; Mastercard '5' + cardnum[1] in
//!     ('1'..'5') -> 1; Amex '3' + cardnum[1] '4'|'7' -> 1; Discover
//!     "6011" -> 1; else 0. Lands literally (private, file-local in C;
//!     the Rust face is a private fn).
//!   * cc:63-:136 `int SdLuhnAlgorithm(const uint8_t *buf, unsigned long
//!     long buflen)` — the public validate face: the cc:74 `assert(buf)`
//!     rides a presence cite (Rust refs cannot be null); the cc:76-:77
//!     buflen < MIN_CC_BUF_LEN -> 0 gate, the cc:81-:82 first-digit gate
//!     (!isdigit || > '6' -> 0), the cc:85-:86 CheckIssuers gate, the
//!     cc:89-:90 buflen cap at CC_COPY_BUF_LEN - 1, the cc:92-:106 digit
//!     strip loop (spaces/dashes skipped, any OTHER non-digit BREAKS), the
//!     cc:109-:110 length/break gate (digits < 13 || digits > 16 || j <
//!     buflen -> 0), the cc:117-:130 Luhn loop (alternate doubling from
//!     the right, val > 9 -> val -= 9), the cc:132-:133 sum % 10 gate.
//!     Lands literally. The C `char cc_digits[20]` normalised-string seat
//!     rides a `Vec<u8>` (the byte-carrying-string law).
//!
//! Deviations (cited in KNOWN DEVIATIONS.md):
//!   * the cc:74 `assert(buf)` rides a presence cite (Rust & refs are
//!     non-null by construction);
//!   * the C `isdigit((int)c)` rides `c.is_ascii_digit()` (the bytes are
//!     ASCII digits/space/dash by contract);
//!   * `SdLuhnAlgorithm` returns bool (1 -> true, 0 -> false) — the
//!     ground's int return is a boolean per the cc:63-:67 header comment
//!     ("Returns: 1 on match, 0 otherwise").
//!
//! This module is the cc:429 `config.validate = SdLuhnAlgorithm;` seat of
//! `ips_sd_pattern.rs` (row 53 main module).

/// cc:31 `#define ISSUER_SIZE     4` — the issuer-IID width gate.
pub const ISSUER_SIZE: u32 = 4;
/// cc:32 `#define CC_COPY_BUF_LEN 20 /* 16 digits + 3 spaces/dashes + null
/// */` — the normalised-copy cap.
pub const CC_COPY_BUF_LEN: usize = 20;
/// cc:33 `#define MIN_CC_BUF_LEN  15 /* 13 digits + 2 surrounding
/// non-digits */` — the minimum input length.
pub const MIN_CC_BUF_LEN: u64 = 15;

/// cc:35-:61 `static inline int CheckIssuers(const uint8_t *cardnum, uint32_t
/// buflen)` — the issuer-IID gate. C private/static; rides a private Rust fn.
/// Returns true when the first bytes identify Visa / Mastercard / Amex /
/// Discover.
fn check_issuers(cardnum: &[u8], buflen: u32) -> bool {
    if buflen < ISSUER_SIZE {
        // cc:38-:39 `if (cardnum == nullptr || buflen < ISSUER_SIZE) return
        //   0;` — the null arm rides a presence cite (Rust slices are
        //   non-null); the length arm lands literally.
        return false;
    }

    // cc:41-:43 `/* Visa */ if (cardnum[0] == '4') return 1;`
    if cardnum[0] == b'4' {
        return true;
    }

    // cc:45-:49 `/* Mastercard */ if ((cardnum[0] == '5') && (cardnum[1] >
    //   '0') && (cardnum[1] < '6')) return 1;`
    if cardnum[0] == b'5' && cardnum[1] > b'0' && cardnum[1] < b'6' {
        return true;
    }

    // cc:51-:54 `/* Amex */ if ((cardnum[0] == '3') && (cardnum[1] == '4' ||
    //   cardnum[1] == '7')) return 1;`
    if cardnum[0] == b'3' && (cardnum[1] == b'4' || cardnum[1] == b'7') {
        return true;
    }

    // cc:56-:58 `/* Discover */ if (cardnum[0] == '6' && cardnum[1] == '0'
    //   && cardnum[2] == '1' && cardnum[3] == '1') return 1;`
    if cardnum[0] == b'6' && cardnum[1] == b'0' && cardnum[2] == b'1' && cardnum[3] == b'1' {
        return true;
    }

    false // cc:60 `return 0;`
}

/// cc:63-:136 `int SdLuhnAlgorithm(const uint8_t *buf, unsigned long long
/// buflen)` — the credit-card validate face. Returns true (C 1) when buf is
/// a valid credit-card number (may contain spaces/dashes), false (C 0)
/// otherwise.
pub fn sd_luhn_algorithm(buf: &[u8], buflen: u64) -> bool {
    // cc:74 `assert(buf);` — rides a presence cite (Rust & refs cannot be
    // null).
    // cc:76-:77 `if (buflen < MIN_CC_BUF_LEN) return 0;`
    if buflen < MIN_CC_BUF_LEN {
        return false;
    }

    // cc:81-:82 `if (!isdigit((int)buf[0]) || buf[0] > '6') return 0;` —
    // the first-digit gate (the C isdigit rides is_ascii_digit; the bytes
    // are ASCII by contract).
    if !buf[0].is_ascii_digit() || buf[0] > b'6' {
        return false;
    }

    // cc:85-:86 `if (CheckIssuers(buf, buflen) == 0) return 0;` — the
    // issuer gate (the C buflen is unsigned long long; the gate reads
    // uint32_t, rides the truncating cast face).
    if !check_issuers(buf, buflen as u32) {
        return false;
    }

    // cc:89-:90 `if (buflen >= CC_COPY_BUF_LEN) buflen = CC_COPY_BUF_LEN -
    //   1;` — cap the scan length at 19.
    let mut buflen = buflen;
    if buflen >= CC_COPY_BUF_LEN as u64 {
        buflen = (CC_COPY_BUF_LEN - 1) as u64;
    }

    // cc:92-:106 the digit-strip loop: `digits = 0; for (j = 0; j < buflen;
    //   j++) { if (!isdigit(buf[j])) { if (buf[j]==' ' || buf[j]=='-')
    //   continue; else break; } cc_digits[digits++] = buf[j]; }
    //   cc_digits[digits] = '\0';` — the C char[20] seat rides a Vec<u8>
    //   (the byte-carrying-string law); the '\0' terminator rides the
    //   slice boundary (not stored).
    let mut cc_digits: Vec<u8> = Vec::with_capacity(CC_COPY_BUF_LEN);
    let mut j: u64 = 0;
    while j < buflen {
        let c = buf[j as usize];
        if !c.is_ascii_digit() {
            if c == b' ' || c == b'-' {
                j += 1;
                continue;
            } else {
                break;
            }
        }
        cc_digits.push(c);
        j += 1;
    }
    let digits = cc_digits.len();

    // cc:109-:110 `if (digits < 13 || digits > 16 || j < buflen) return 0;`
    // — the too-short / invalid-break gate.
    if !(13..=16).contains(&digits) || j < buflen {
        return false;
    }

    // cc:112-:130 the Luhn loop: starting at the right-most digit, double
    // every second digit, sum the individual digits (16 => 1+6 via the
    // val > 9 -> val -= 9 fold), alternate toggles each step.
    let mut alternate = false; // cc:117 `alternate = 0;`
    let mut sum: i32 = 0; // cc:118 `sum = 0;`
    let mut i = digits; // cc:119 `for (i = digits - 1; i >= 0; i--)`
    while i > 0 {
        i -= 1;
        let mut val = (cc_digits[i] - b'0') as i32; // cc:121 `int val = cc_digits[i] - '0';`
        if alternate {
            // cc:122-:127 `if (alternate) { val *= 2; if (val > 9) val -= 9; }`
            val *= 2;
            if val > 9 {
                val -= 9;
            }
        }
        alternate = !alternate; // cc:128 `alternate = !alternate;`
        sum += val; // cc:129 `sum += val;`
    }

    // cc:132-:135 `if (sum % 10) return 0; return 1;`
    sum % 10 == 0
}