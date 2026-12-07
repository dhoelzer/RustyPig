//! Dependency-free MD5 (RFC 1321) standing in for OpenSSL's EVP MD5
//! chain used by `hashes.cc` `md5()` (hashes.cc:62-76), which `ips_hash.cc`
//! drives through the `md5_opt_ctor` `HashFunc` seat (cc:374 `md5,
//! MD5_HASH_SIZE`). The crate has ZERO external dependencies and the host
//! has no openssl dev packages, so the EVP surface the C TU uses is
//! implemented directly (the helpers/sha256.rs :1371 "EVP -> hand-rolled"
//! precedent):
//!
//! | C (hashes.cc md5)                          | Rust here                    |
//! |--------------------------------------------|------------------------------|
//! | `EVP_MD_CTX_new()`                          | `Md5Ctx::new()`             |
//! | `EVP_DigestInit_ex(ctx, EVP_md5(), 0)`      | `init()` (resets the state)  |
//! | `EVP_DigestUpdate(ctx, d, n)`               | `update(&d[..n])`            |
//! | `EVP_DigestFinal_ex(ctx, out, &len)`        | `finalize()`                 |
//! | `EVP_MD_CTX_free(ctx)`                      | drop                         |
//!
//! Known answers (RFC 1321 appendix A.5 + the empty-string vector):
//!     MD5("")    = d41d8cd98f00b204e9800998ecf8427e
//!     MD5("abc") = 900150983cd24fb0d6963f7d28e17f72
//!     MD5("The quick brown fox jumps over the lazy dog")
//!                = 9e107d9d372bb6826bd81d3542a419d6

/// The 4 little-endian init state A0..D0 (RFC 1321 s5.3.1).
const H0: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];

/// The 64 sine-derived constants T[1..64] (RFC 1321 s5.3.1):
/// `T[i] = floor(abs(sin(i)) * 2^32)`, indexed 0..63 here (T[i] = the
/// RFC's T[i+1]).
const T: [u32; 64] = [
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

/// The 64 per-round shift amounts s[1..64] (RFC 1321 s5.3.1), indexed
/// 0..63 here.
const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
    9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
    15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// Incremental MD5 context (the `EVP_MD_CTX` hashes.cc `md5()` drives).
pub struct Md5Ctx {
    h: [u32; 4],
    /// pending bytes (< 64)
    buf: [u8; 64],
    buflen: usize,
    /// total message length in bits
    len_bits: u64,
}

impl Default for Md5Ctx {
    fn default() -> Self {
        Self::new()
    }
}

impl Md5Ctx {
    /// `EVP_MD_CTX_new()`: fresh context. `init()` still arms it.
    pub fn new() -> Self {
        Md5Ctx { h: H0, buf: [0u8; 64], buflen: 0, len_bits: 0 }
    }

    /// `EVP_DigestInit_ex(ctx, EVP_md5(), 0)`.
    pub fn init(&mut self) {
        self.h = H0;
        self.buflen = 0;
        self.len_bits = 0;
    }

    /// `EVP_DigestUpdate(ctx, d, n)`.
    pub fn update(&mut self, data: &[u8]) {
        self.len_bits = self.len_bits.wrapping_add((data.len() as u64) << 3);
        let mut data = data;
        if self.buflen > 0 {
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            if self.buflen < 64 {
                return;
            }
            block(&mut self.h, &self.buf);
            data = &data[take..];
            self.buflen = 0;
        }
        let mut i = 0usize;
        while i + 64 <= data.len() {
            block(&mut self.h, &data[i..i + 64]);
            i += 64;
        }
        let rem = data.len() - i;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&data[i..]);
            self.buflen = rem;
        }
    }

    /// `EVP_DigestFinal_ex(ctx, out, &len)` — take-and-finish; re-`init()`
    /// to reuse. Returns the 16-byte little-endian digest.
    pub fn finalize(&mut self) -> [u8; 16] {
        // padding: 0x80, zeros, little-endian 64-bit bit length (RFC 1321)
        let len_bits = self.len_bits;
        let mut pad = [0u8; 128];
        pad[0] = 0x80;
        let padlen = if self.buflen < 56 { 56 - self.buflen } else { 120 - self.buflen };
        self.update_no_count(&pad[..padlen]);
        self.update_no_count(&len_bits.to_le_bytes());
        let mut out = [0u8; 16];
        for (i, w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    fn update_no_count(&mut self, data: &[u8]) {
        // update() without the length accounting (finalize owns it)
        let mut data = data;
        if self.buflen > 0 {
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            if self.buflen < 64 {
                return;
            }
            block(&mut self.h, &self.buf);
            data = &data[take..];
            self.buflen = 0;
        }
        let mut i = 0usize;
        while i + 64 <= data.len() {
            block(&mut self.h, &data[i..i + 64]);
            i += 64;
        }
        let rem = data.len() - i;
        if rem > 0 {
            self.buf[..rem].copy_from_slice(&data[i..]);
            self.buflen = rem;
        }
    }
}

/// One MD5 compression over a 64-byte block (RFC 1321 s3.4).
fn block(h: &mut [u32; 4], block: &[u8]) {
    debug_assert_eq!(block.len(), 64);
    let mut m = [0u32; 16];
    for i in 0..16 {
        m[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    let mut a = h[0];
    let mut b = h[1];
    let mut c = h[2];
    let mut d = h[3];
    for i in 0..64 {
        let (f, g) = match i {
            0..16 => ((b & c) | (!b & d), i),
            16..32 => ((d & b) | (!d & c), (5 * i + 1) % 16),
            32..48 => (b ^ c ^ d, (3 * i + 5) % 16),
            _ => (c ^ (b | !d), (7 * i) % 16),
        };
        let f = a
            .wrapping_add(f)
            .wrapping_add(T[i])
            .wrapping_add(m[g]);
        a = d;
        d = c;
        c = b;
        b = b.wrapping_add(f.rotate_left(S[i]));
    }
    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(d: &[u8; 16]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn digest(msg: &[u8]) -> [u8; 16] {
        let mut c = Md5Ctx::new();
        c.init();
        c.update(msg);
        c.finalize()
    }

    #[test]
    fn empty_rfc1321() {
        assert_eq!(hex(&digest(b"")), "d41d8cd98f00b204e9800998ecf8427e");
    }

    #[test]
    fn abc_rfc1321() {
        assert_eq!(hex(&digest(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn quick_brown_fox_rfc1321() {
        assert_eq!(
            hex(&digest(b"The quick brown fox jumps over the lazy dog")),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    #[test]
    fn million_a_streaming() {
        // RFC 1321 A.5: 1,000,000 x 'a'
        let mut c = Md5Ctx::new();
        c.init();
        for _ in 0..1000 {
            c.update(&[b'a'; 1000]);
        }
        assert_eq!(hex(&c.finalize()), "7707d6ae4e027c70eea2a935c2296f21");
    }

    #[test]
    fn unaligned_feeds_match_whole_message() {
        let msg: Vec<u8> = (0..500u32).map(|i| (i * 31) as u8).collect();
        let one = digest(&msg);
        let mut c = Md5Ctx::new();
        c.init();
        for b in &msg {
            c.update(&[*b]);
        }
        assert_eq!(c.finalize(), one);
    }
}