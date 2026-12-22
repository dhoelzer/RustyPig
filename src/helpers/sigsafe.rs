//! `helpers/sigsafe.h` (49 L, md5 `fde3245aa3a1b1e88d4cb2e3205ad3cb`) +
//! `helpers/sigsafe.cc` (473 L, md5 `cf229b12281cf73accd8c450dbb52fa0`).
//!
//! `SigSafePrinter` (h:28-46) — the signal-safe printer: a buffer-or-fd
//! writer whose formatting is a hand-rolled async-signal-safe
//! `snprintf` replacement (ground cc:32-36 cites the POSIX
//! async-signal-safe requirement for `strlen` / `write`).
//!
//! Ground face (h:31-45):
//!   SigSafePrinter(char *buf, size_t size)   — buffer ctor (cc:207-210)
//!   SigSafePrinter(int fd)                   — fd ctor (h:32, NSDMI members)
//!   int flush()                              — fsync(fd) or 0 (cc:267-272)
//!   void hex_dump(const uint8_t*, unsigned)  — cc:227-255
//!   void printf(const char* format, ...)     — cc:257-265 (variadic in C)
//! private: void write_string(const char*)    — cc:212-225
//! private members: buf=nullptr, buf_size=0, buf_idx=0, fd=-1 (h:42-45)
//!
//! Deviations (mechanical, none semantic):
//! (a) `printf` is not variadic in Rust; the face takes `&[Arg]` — the
//!     house's single format-arg home `crate::utils::cfmt::Arg` (the
//!     Arg-import law; the slice posture — `LogEngine::warning_message`,
//!     log/messages.rs:390). The ground's `sigsafe_snprintf` varargs
//!     wrapper (cc:199-205) has no Rust counterpart — `printf` calls
//!     the ported `sigsafe_vsnprintf` (cc:262) directly. The formatter
//!     is the faithful port of the ground `sigsafe_vsnprintf`
//!     (cc:85-197), NOT `utils::cfmt` itself — the ground clamps the
//!     dec formatter at 21 B and the hex at 17 B (cc:44/:64), always
//!     space-pads `%s` (cc:176-177), and renders a null `%s` as
//!     `(null)` (cc:173-174).
//! (b) The ground `va_arg` reads map onto the `Arg` variants: `%d`
//!     reads `int64_t` (cc:134) -> `Arg::I`, `%u` (cc:163) / `%x`
//!     (cc:183) read `uint64_t` -> `Arg::U`, `%s` (cc:172) reads
//!     `const char*` -> `Arg::S` (the null pointer is the ground's
//!     `(null)` face, cc:173-174). A missing or variant-mismatched arg
//!     reads 0 (numeric) / `(null)` (string) — the ground would read
//!     indeterminate `va_arg` slots; the port is defined.
//! (c) The C buffer ctor takes a caller-owned pointer + size (cc:207);
//!     the Rust buffer ctor takes a caller-owned `&'a mut [u8]` + size.
//!     The ground's `buf_size` is the allocation size; the Rust slice
//!     IS the buffer, so `buf_size` is clamped to the slice length —
//!     the sound reading of the ground contract (a mismatched `size`
//!     is UB in the ground; the clamp keeps every leg in bounds).
//! (d) `buf[0] = '\0'` (cc:209) is the zeroing of the first byte; the
//!     port guards the degenerate empty-buffer case the ground would
//!     UB on (cc:209 writes `buf[0]` unconditionally).
//! (e) Ground `write` is the POSIX face (cc:216); the Rust face calls
//!     `libc::write` directly (the same foreign call the ground makes —
//!     control.rs:439-443 `write_fd` precedent). `fsync` for `flush`
//!     is likewise `libc::fsync` (cc:270; control.rs:440-443
//!     precedent). `strlen` (cc:89/:175/:214) is the byte-length face
//!     — the port's `&str`/`&[u8]` lengths are the same value.
//! (f) `hex_dump` NUL-terminates each 41-B line before `write_string`
//!     (cc:239/:252) because that face is a C string; the port passes
//!     the same bytes as a slice — the written bytes are identical
//!     (the line content is pure ASCII hex/space/newline).
//! (g) `write_string` mirrors the ground `strlen` semantics (cc:214):
//!     the written length stops at the first NUL byte.
//! (h) `%d` negative magnitude: the ground computes `-i64_arg` (cc:138,
//!     UB for `i64::MIN`); the port uses `unsigned_abs()` — the same
//!     magnitude for every value in the ground's test set (cc:295-309).
//! (i) The pre-landing stub `SigSafe` struct is replaced: the ground
//!     has no `SigSafe` symbol — only `SigSafePrinter` (h:28-46).

use crate::utils::cfmt::Arg;
use std::os::unix::io::RawFd;

/// The signal-safe printer (h:28-46).
pub struct SigSafePrinter<'a> {
    /// the caller-owned buffer (h:42; cc:207 ctor) — `None` on the fd face
    buf: Option<&'a mut [u8]>,
    /// `buf_size` (h:43) — the buffer face only
    buf_size: usize,
    /// `buf_idx` (h:44) — the buffer face only
    buf_idx: usize,
    /// `fd` (h:45) — `-1` on the buffer face (h:45 NSDMI)
    fd: RawFd,
}

impl<'a> SigSafePrinter<'a> {
    /// `SigSafePrinter(char *buf, size_t size)` (cc:207-210): adopt the
    /// buffer, remember its size, zero the first byte (`buf[0] = '\0'`).
    /// `buf_size` is clamped to the slice length (deviation (c)).
    pub fn new_buffer(buf: &'a mut [u8], size: usize) -> Self {
        // cc:209 — buf[0] = '\0' (deviation (d): guard the empty case)
        if !buf.is_empty() {
            buf[0] = 0;
        }
        let buf_size = size.min(buf.len());
        Self {
            buf: Some(buf),
            buf_size,
            buf_idx: 0,
            fd: -1, // h:45 NSDMI — the buffer face carries fd = -1
        }
    }

    /// `SigSafePrinter(int fd)` (h:32) — the fd face; members keep their
    /// h:42-44 defaults (`buf = nullptr`, `buf_size = 0`, `buf_idx = 0`).
    pub fn new_fd(fd: RawFd) -> Self {
        Self {
            buf: None,
            buf_size: 0,
            buf_idx: 0,
            fd,
        }
    }

    /// `int flush()` (cc:267-272): `fsync(fd)` on the fd face (cc:270),
    /// `0` on the buffer face (cc:271).
    pub fn flush(&self) -> i32 {
        if self.fd >= 0 {
            // cc:270 — return fsync(fd);
            unsafe { libc::fsync(self.fd) }
        } else {
            0
        }
    }

    /// `void hex_dump(const uint8_t* data, unsigned len)` (cc:227-255):
    /// lowercase `%02x` bytes (cc:246), a space before every even-indexed
    /// byte of a line (`i % 2 == 0`, cc:243-244), a newline every 16
    /// bytes (cc:236-242), and a trailing newline when a partial line
    /// remains (cc:249-254). Deviation (f): the ground NUL-terminates
    /// each line before `write_string`; the port passes the same bytes
    /// as a slice.
    pub fn hex_dump(&mut self, data: &[u8]) {
        // cc:229 — char line[41]; cc:230 — unsigned lidx = 0;
        let mut line = [0u8; 41];
        let mut lidx = 0usize;

        for (i, &byte) in data.iter().enumerate() {
            let i = i as u32;
            if i > 0 {
                // cc:236-245
                if i % 16 == 0 {
                    // cc:238-240 — line[lidx++] = '\n'; line[lidx] = '\0'; write_string(line);
                    line[lidx] = b'\n';
                    lidx += 1;
                    self.write_string(std::str::from_utf8(&line[..lidx]).unwrap());
                    lidx = 0; // cc:241
                } else if i % 2 == 0 {
                    // cc:243-244 — line[lidx++] = ' ';
                    line[lidx] = b' ';
                    lidx += 1;
                }
            }
            // cc:246 — sigsafe_snprintf(line + lidx, sizeof(line) - lidx,
            //          "%02x", (uint64_t) data[i]); cc:247 — lidx += 2;
            // the %02x face zero-pads to 2 digits (zpad leg, cc:110-116 +
            // cc:185-186), so the ported sigsafe_vsnprintf is the face.
            let n = sigsafe_vsnprintf("%02x", &mut line[lidx..], &[Arg::U(byte as u64)]);
            lidx += 2;
            debug_assert_eq!(n, 2, "the %02x face always emits 2 digits");
        }
        // cc:249-254 — the trailing newline when a partial line remains
        if lidx != 0 {
            line[lidx] = b'\n';
            lidx += 1;
            self.write_string(std::str::from_utf8(&line[..lidx]).unwrap());
        }
    }

    /// `void printf(const char* format, ...)` (cc:257-265): format into
    /// the ground's 1024-B stack face (`char fmt_buf[1024]`, cc:259) via
    /// the ported `sigsafe_vsnprintf` (cc:262), then `write_string`
    /// (cc:264). Deviation (a): not variadic — `&[Arg]`.
    pub fn printf(&mut self, format: &str, args: &[Arg<'_>]) {
        // cc:259 — char fmt_buf[1024]; cc:262 — sigsafe_vsnprintf into it
        let mut fmt_buf = [0u8; 1024];
        let n = sigsafe_vsnprintf(format, &mut fmt_buf, args);
        // cc:264 — write_string(fmt_buf) — the NUL-terminated face
        let text = std::str::from_utf8(&fmt_buf[..n]).unwrap_or("");
        self.write_string(text);
    }

    /// `void write_string(const char* str)` (cc:212-225) — private in
    /// the ground (h:39); the fd face writes straight through (cc:215-216),
    /// the buffer face clamps to `buf_size - buf_idx - 1` (cc:219-220),
    /// copies (cc:221), advances (cc:222) and NUL-terminates (cc:223).
    /// This is the SOLE write face — `hex_dump` calls it too (cc:240/:253).
    fn write_string(&mut self, str: &str) {
        // cc:214 — size_t len = strlen(str); (deviation (g): the C face
        // stops at the first NUL — the port mirrors the strlen semantics)
        let bytes = str.as_bytes();
        let mut len = bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(bytes.len());
        if self.fd >= 0 {
            // cc:215-216 — (void) write(fd, str, len);
            unsafe {
                libc::write(self.fd, bytes.as_ptr() as *const libc::c_void, len);
            }
        } else if let Some(buf) = self.buf.as_mut() {
            // cc:219-220 — if (len > buf_size - buf_idx - 1) len = ...
            // (the ground's size_t subtraction; buf_idx stays <= buf_size-1
            //  in every reachable state, so the saturating reading of the
            //  degenerate empty-buffer case never differs from the ground)
            if len > self.buf_size.saturating_sub(self.buf_idx + 1) {
                len = self.buf_size.saturating_sub(self.buf_idx + 1);
            }
            // cc:221 — strncpy(buf + buf_idx, str, len); cc:222 — buf_idx += len;
            let start = self.buf_idx;
            let end = start + len;
            if end <= buf.len() {
                buf[start..end].copy_from_slice(&bytes[..len]);
            }
            self.buf_idx += len;
            // cc:223 — buf[buf_idx] = '\0';
            if self.buf_idx < buf.len() {
                buf[self.buf_idx] = 0;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// the ground static formatter faces (cc:38-197) — pure, signal-safe
// ---------------------------------------------------------------------------

/// `static int sigsafe_format_uint64_dec(uint64_t num, char* buf, size_t
/// buf_len)` (cc:38-56): the decimal face. The ground clamps `buf_len`
/// at 21 (cc:44 — `ceil(log10(0xFFFFFFFFFFFFFFFF)) = 20 + 1 for '\0'`),
/// measures the digit count by divisor walk (cc:47-49), fills
/// right-to-left (cc:51-52), NUL-terminates (cc:54) and returns the
/// digit count (cc:55).
fn sigsafe_format_uint64_dec(num: u64, buf: &mut [u8]) -> usize {
    // cc:43-45 — // ceil(log10(0xFFFFFFFFFFFFFFFF)) = 20 + 1 for '\0'
    let mut buf_len = buf.len();
    if buf_len > 21 {
        buf_len = 21;
    }

    // cc:47-49 — for (len = 1, divisor = 10; len < buf_len - 1 && num / divisor; len++, divisor *= 10);
    let mut len = 1usize;
    let mut divisor = 10u64;
    while len + 1 < buf_len && num / divisor != 0 {
        len += 1;
        divisor = divisor.wrapping_mul(10);
    }

    // cc:51-52 — for (i = len, divisor = 1; i > 0; i--, divisor *= 10)
    //            buf[i - 1] = '0' + ((num / divisor) % 10);
    let mut i = len;
    let mut divisor = 1u64;
    while i > 0 {
        i -= 1;
        buf[i] = b'0' + ((num / divisor) % 10) as u8;
        divisor = divisor.wrapping_mul(10);
    }

    // cc:54-55 — buf[len] = '\0'; return len;
    if len < buf.len() {
        buf[len] = 0;
    }
    len
}

/// `static int sigsafe_format_uint64_hex(uint64_t num, char* buf, size_t
/// buf_len)` (cc:58-83): the lowercase hex face. The ground clamps
/// `buf_len` at 17 (cc:64 — `log16(0xFFFFFFFFFFFFFFFF) = 16 + 1 for
/// '\0'`), walks the divisor by `0x10` (cc:67-69), fills right-to-left
/// with `'0'+val` / `'a'+val-10` (cc:71-79), NUL-terminates (cc:81) and
/// returns the digit count (cc:82).
fn sigsafe_format_uint64_hex(num: u64, buf: &mut [u8]) -> usize {
    // cc:63-65 — // log16(0xFFFFFFFFFFFFFFFF) = 16 + 1 for '\0'
    let mut buf_len = buf.len();
    if buf_len > 17 {
        buf_len = 17;
    }

    // cc:67-69 — for (len = 1, divisor = 0x10; len < buf_len - 1 && num / divisor; len++, divisor *= 0x10);
    let mut len = 1usize;
    let mut divisor = 0x10u64;
    while len + 1 < buf_len && num / divisor != 0 {
        len += 1;
        divisor = divisor.wrapping_mul(0x10);
    }

    // cc:71-79 — for (i = len, divisor = 1; i > 0; i--, divisor *= 0x10)
    //            { int val = (num / divisor) % 0x10;
    //              if (val < 10) buf[i-1] = '0' + val; else buf[i-1] = 'a' + val - 10; }
    let mut i = len;
    let mut divisor = 1u64;
    while i > 0 {
        i -= 1;
        let val = ((num / divisor) % 0x10) as u8;
        buf[i] = if val < 10 { b'0' + val } else { b'a' + val - 10 };
        divisor = divisor.wrapping_mul(0x10);
    }

    // cc:81-82 — buf[len] = '\0'; return len;
    if len < buf.len() {
        buf[len] = 0;
    }
    len
}

/// `static void sigsafe_vsnprintf(char* str, size_t size, const char*
/// format, va_list ap)` (cc:85-197) — the faithful port (deviations
/// (a)/(b)). The ground `va_arg` reads become the `Arg` face: `%d`
/// reads i64 (cc:134), `%u`/`%x` read u64 (cc:163/:183), `%s` reads
/// `const char*` (cc:172). Returns the bytes written (the ground's
/// `str_idx` at the NUL terminator, cc:196).
fn sigsafe_vsnprintf(format: &str, str: &mut [u8], args: &[Arg<'_>]) -> usize {
    // cc:90 — char number[32];
    let mut number = [0u8; 32];
    let fmt = format.as_bytes();
    let fmt_len = fmt.len(); // cc:89 — strlen(format)
    let size = str.len();

    // cc:97-98 — if (size == 0) return;
    if size == 0 {
        return 0;
    }

    let mut fmt_idx = 0usize; // cc:87
    let mut str_idx = 0usize; // cc:88
    let mut arg_i = 0usize;

    // cc:100 — for (; fmt_idx < fmt_len && str_idx < size - 1; fmt_idx++)
    while fmt_idx < fmt_len && str_idx + 1 < size {
        // cc:102-106 — non-'%' passthrough
        if fmt[fmt_idx] != b'%' {
            str[str_idx] = fmt[fmt_idx];
            str_idx += 1;
            fmt_idx += 1;
            continue;
        }
        // cc:107-108 — if (++fmt_idx >= fmt_len) break;
        fmt_idx += 1;
        if fmt_idx >= fmt_len {
            break;
        }

        // cc:110-116 — bool zpad = false; if (format[fmt_idx] == '0') { zpad = true; ... }
        let mut zpad = false;
        if fmt[fmt_idx] == b'0' {
            zpad = true;
            fmt_idx += 1;
            if fmt_idx >= fmt_len {
                break;
            }
        }

        // cc:118-129 — size_t min_width = 0; leading '1'-'9' then digits
        let mut min_width = 0usize;
        if fmt[fmt_idx] >= b'1' && fmt[fmt_idx] <= b'9' {
            while fmt[fmt_idx] >= b'0' && fmt[fmt_idx] <= b'9' {
                min_width = min_width * 10 + (fmt[fmt_idx] - b'0') as usize;
                fmt_idx += 1;
                if fmt_idx >= fmt_len {
                    break;
                }
            }
            if fmt_idx >= fmt_len {
                break;
            }
        }

        // cc:131 — switch(format[fmt_idx])
        match fmt[fmt_idx] {
            // cc:133-160 — case 'd': int64_t i64_arg = va_arg(ap, int64_t);
            b'd' => {
                let i64_arg = match args.get(arg_i) {
                    Some(Arg::I(v)) => *v,
                    _ => 0, // deviation (b): the missing-arg leg is defined
                };
                arg_i += 1;
                // cc:135-144 — negative split into u64 magnitude (deviation (h))
                let (negative, u64_arg) = if i64_arg < 0 {
                    (true, i64_arg.unsigned_abs())
                } else {
                    (false, i64_arg as u64)
                };
                // cc:145 — arg_len = sigsafe_format_uint64_dec(...)
                let arg_len = sigsafe_format_uint64_dec(u64_arg, &mut number);
                // cc:146-155 — the padding leg (sign placement per ground)
                if arg_len < min_width {
                    let mut padding = arg_len;
                    while padding < min_width && str_idx + 1 < size {
                        if negative
                            && ((padding == arg_len && zpad) || (padding + 1 == min_width && !zpad))
                        {
                            str[str_idx] = b'-';
                        } else {
                            str[str_idx] = if zpad { b'0' } else { b' ' };
                        }
                        str_idx += 1;
                        padding += 1;
                    }
                } else if negative && str_idx + 1 < size {
                    // cc:156-157
                    str[str_idx] = b'-';
                    str_idx += 1;
                }
                // cc:158-159 — copy the digits
                for j in 0..arg_len {
                    if str_idx + 1 >= size {
                        break;
                    }
                    str[str_idx] = number[j];
                    str_idx += 1;
                }
            }
            // cc:162-169 — case 'u': uint64_t u64_arg = va_arg(ap, uint64_t);
            b'u' => {
                let u64_arg = match args.get(arg_i) {
                    Some(Arg::U(v)) => *v,
                    _ => 0, // deviation (b)
                };
                arg_i += 1;
                let arg_len = sigsafe_format_uint64_dec(u64_arg, &mut number);
                // cc:165-168 — pad (zpad ? '0' : ' '), then digits
                for _ in arg_len..min_width {
                    if str_idx + 1 >= size {
                        break;
                    }
                    str[str_idx] = if zpad { b'0' } else { b' ' };
                    str_idx += 1;
                }
                for j in 0..arg_len {
                    if str_idx + 1 >= size {
                        break;
                    }
                    str[str_idx] = number[j];
                    str_idx += 1;
                }
            }
            // cc:171-180 — case 's': const char* string_arg = va_arg(...);
            //              null -> "(null)" (cc:173-174)
            b's' => {
                let string_arg: &str = match args.get(arg_i) {
                    // cc:173-174 — if (!string_arg) string_arg = "(null)";
                    Some(Arg::S(s)) => s.as_deref().unwrap_or("(null)"),
                    _ => "(null)", // deviation (b)
                };
                arg_i += 1;
                let sb = string_arg.as_bytes();
                let arg_len = sb.len(); // cc:175 — strlen(string_arg)
                // cc:176-177 — pad ALWAYS ' ' (the ground ignores zpad here)
                for _ in arg_len..min_width {
                    if str_idx + 1 >= size {
                        break;
                    }
                    str[str_idx] = b' ';
                    str_idx += 1;
                }
                // cc:178-179 — copy the string bytes
                for j in 0..arg_len {
                    if str_idx + 1 >= size {
                        break;
                    }
                    str[str_idx] = sb[j];
                    str_idx += 1;
                }
            }
            // cc:182-189 — case 'x': uint64_t u64_arg = va_arg(ap, uint64_t);
            b'x' => {
                let u64_arg = match args.get(arg_i) {
                    Some(Arg::U(v)) => *v,
                    _ => 0, // deviation (b)
                };
                arg_i += 1;
                let arg_len = sigsafe_format_uint64_hex(u64_arg, &mut number);
                // cc:185-188 — pad (zpad ? '0' : ' '), then digits
                for _ in arg_len..min_width {
                    if str_idx + 1 >= size {
                        break;
                    }
                    str[str_idx] = if zpad { b'0' } else { b' ' };
                    str_idx += 1;
                }
                for j in 0..arg_len {
                    if str_idx + 1 >= size {
                        break;
                    }
                    str[str_idx] = number[j];
                    str_idx += 1;
                }
            }
            // cc:191-192 — default: break; (no-op; no va_arg consumed —
            // the cc:424-436 ground section relies on this)
            _ => {}
        }
        // the cc:100 for-advance
        fmt_idx += 1;
    }

    // cc:196 — str[str_idx] = '\0';
    if str_idx < size {
        str[str_idx] = 0;
    }
    str_idx
}
