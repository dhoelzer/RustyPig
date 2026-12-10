//! hashes.h — the hash digest wrappers (md5, sha256, sha512).
//!
//! Ground: hashes.h :20-:37 (38 L), hashes.cc :24-:77 (77 L).
//!
//! The C++ face wraps OpenSSL EVP digest functions. The Rust implementation
//! uses the helpers/md5.rs, helpers/sha256.rs, and helpers/sha512.rs modules
//! which provide dependency-free implementations matching the EVP interface.
//!
//! | C (hashes.cc)          | Rust (here)           |
//! |-------------------------|------------------------|
//! | `md5(data, size, out)`  | `md5(data, out)`       |
//! | `sha256(data, size, out)` | `sha256(data, out)` |
//! | `sha512(data, size, out)` | `sha512(data, out)` |

pub use crate::helpers::md5::Md5Ctx;
pub use crate::helpers::sha256::Sha256Ctx;
pub use crate::helpers::sha512::Sha512Ctx;

/// MD5 digest size (hashes.h :27).
pub const MD5_HASH_SIZE: usize = 16;

/// SHA256 digest size (hashes.h :28).
pub const SHA256_HASH_SIZE: usize = 32;

/// SHA512 digest size (hashes.h :29).
pub const SHA512_HASH_SIZE: usize = 64;

/// Maximum hash digest size (hashes.h :30).
pub const MAX_HASH_SIZE: usize = 64;

/// Compute MD5 digest (hashes.cc :62-76).
pub fn md5(data: &[u8], digest: &mut [u8; MD5_HASH_SIZE]) {
    let mut ctx = Md5Ctx::new();
    ctx.update(data);
    digest.copy_from_slice(&ctx.finalize());
}

/// Compute SHA256 digest (hashes.cc :30-44).
pub fn sha256(data: &[u8], digest: &mut [u8; SHA256_HASH_SIZE]) {
    let mut ctx = Sha256Ctx::new();
    ctx.update(data);
    digest.copy_from_slice(&ctx.finalize());
}

/// Compute SHA512 digest (hashes.cc :46-60).
pub fn sha512(data: &[u8], digest: &mut [u8; SHA512_HASH_SIZE]) {
    let mut ctx = Sha512Ctx::new();
    ctx.update(data);
    digest.copy_from_slice(&ctx.finalize());
}