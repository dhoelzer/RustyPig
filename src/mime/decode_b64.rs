// Port of snort3 src/mime/decode_b64.cc — the Base64 DECODER.
//
// Ground: mime/decode_b64.cc — sf_decode64tab[256] (cc:110-128) +
// sf_base64decode (cc:139-223). Row 48 (ips_base64.cc) is the first
// consumer of this decoder in the port.
//
// Deviations (see KNOWN DEVIATIONS.md):
//  - C writes through raw uint8_t* with manual pointer arithmetic; the Rust
//    port owns the buffers as slices and mirrors the control flow exactly
//    (the `break` arms, the `bytes_written < outbuf_size` gates, the '='
//    early-out). The C `base64data[4]` scratch holder is a [u8; 4].
//  - The B64Decode class wrapper (cc:100-108) is not landed: it only
//    allocates a DecodeBuffer for the (unported) mime pipeline; the
//    detection-side eval in ips_base64.cc calls sf_base64decode directly.
//  - sf_decode64tab is a `static` const table in C (file-scope, cc:110);
//    here it is a private const array, identical bytes.

/// sf_decode64tab[256] — decode_b64.cc :110-:128, verbatim.
/// 100 marks an invalid (non-base64) byte; 62='+' 63='/'; 52..61='0'..'9';
/// 0..25='A'..'Z'; 26..51='a'..'z'; 99 is the '=' slot (cc:115 col 14).
const SF_DECODE64TAB: [u8; 256] = [
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,  62, 100, 100, 100,  63,
     52,  53,  54,  55,  56,  57,  58,  59,  60,  61, 100, 100, 100,  99, 100, 100,
    100,   0,   1,   2,   3,   4,   5,   6,   7,   8,   9,  10,  11,  12,  13,  14,
     15,  16,  17,  18,  19,  20,  21,  22,  23,  24,  25, 100, 100, 100, 100, 100,
    100,  26,  27,  28,  29,  30,  31,  32,  33,  34,  35,  36,  37,  38,  39,  40,
     41,  42,  43,  44,  45,  46,  47,  48,  49,  50,  51, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
    100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100, 100,
];

/// int sf_base64decode(uint8_t* inbuf, uint32_t inbuf_size, uint8_t* outbuf,
///                     uint32_t outbuf_size, uint32_t* bytes_written)
/// — decode_b64.cc :139-:223.
///
/// Returns 0 on success, -1 on error (a '=' landing in base64data[0] or
/// [1] of a 4-char group). `bytes_written` is the out-param (cc:140); the
/// Rust port returns (i32, u32) = (error, bytes_written) so the caller can
/// read the written count back without an &mut u32 seat.
///
/// The C `outbuf_size` gate (cc:186/:192/:202) is transcribed as the
/// `written < outbuf_size` leg; outbuf must be at least `outbuf_size` long.
pub fn sf_base64decode(inbuf: &[u8], inbuf_size: u32, outbuf: &mut [u8], outbuf_size: u32) -> (i32, u32) {
    // cc:142-146 locals.
    let mut cursor: usize = 0; // cc:161 cursor = inbuf (index form)
    let endofinbuf: usize = inbuf_size as usize; // cc:156 endofinbuf = inbuf + inbuf_size
    let mut outbuf_ptr: usize = 0; // cc:162 outbuf_ptr = outbuf (index form)
    let mut base64data: [u8; 4] = [0; 4]; // cc:144 uint8_t base64data[4]
    let mut base64data_ptr: usize = 0; // cc:155 base64data_ptr = base64data
    let mut n: u32 = 0; // cc:145
    // cc:152-153 max_base64_chars = (outbuf_size / 3) * 4 + 4
    let max_base64_chars: u32 = (outbuf_size / 3) * 4 + 4;
    let mut error: i32 = 0; // cc:148

    // cc:160 *bytes_written = 0 (returned at the end)
    let mut bytes_written: u32 = 0;

    // cc:163 while ((cursor < endofinbuf) && (n < max_base64_chars))
    while (cursor < endofinbuf) && (n < max_base64_chars) {
        // cc:165 if (sf_decode64tab[*cursor] != 100)
        if SF_DECODE64TAB[inbuf[cursor] as usize] != 100 {
            // cc:167 *base64data_ptr++ = *cursor; cc:168 n++;
            base64data[base64data_ptr] = inbuf[cursor];
            base64data_ptr += 1;
            n += 1;
            // cc:169 if (!(n % 4))
            if n.is_multiple_of(4) {
                // cc:173-178 '=' in base64data[0] or [1] -> error, break
                if base64data[0] == b'=' || base64data[1] == b'=' {
                    error = 1;
                    break;
                }
                // cc:181-184 retrieve values from lookup table
                let tableval_a = SF_DECODE64TAB[base64data[0] as usize];
                let tableval_b = SF_DECODE64TAB[base64data[1] as usize];
                let tableval_c = SF_DECODE64TAB[base64data[2] as usize];
                let tableval_d = SF_DECODE64TAB[base64data[3] as usize];

                // cc:186-190 first output byte
                if bytes_written < outbuf_size {
                    outbuf[outbuf_ptr] = ((tableval_a as u32) << 2 | (tableval_b as u32) >> 4) as u8;
                    outbuf_ptr += 1;
                    bytes_written += 1;
                }
                // cc:192-200 second output byte ('=' in [2] or full -> break)
                if base64data[2] != b'=' && bytes_written < outbuf_size {
                    outbuf[outbuf_ptr] = ((tableval_b as u32) << 4 | (tableval_c as u32) >> 2) as u8;
                    outbuf_ptr += 1;
                    bytes_written += 1;
                } else {
                    break;
                }
                // cc:202-210 third output byte ('=' in [3] or full -> break)
                if base64data[3] != b'=' && bytes_written < outbuf_size {
                    outbuf[outbuf_ptr] = ((tableval_c as u32) << 6 | tableval_d as u32) as u8;
                    outbuf_ptr += 1;
                    bytes_written += 1;
                } else {
                    break;
                }
                // cc:213 reset our decode pointer for the next group of four
                base64data_ptr = 0;
            }
        }
        // cc:216 cursor++
        cursor += 1;
    }

    // cc:219-222 if (error) return(-1); else return(0);
    if error != 0 {
        (-1, bytes_written)
    } else {
        (0, bytes_written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_invalid_marker_is_100() {
        // sf_decode64tab[0] == 100 (cc:112) — the invalid marker.
        assert_eq!(SF_DECODE64TAB[0], 100);
        // '+' = 62 (cc:114), '/' = 63 (cc:114), '0' = 52 (cc:115)
        assert_eq!(SF_DECODE64TAB[b'+' as usize], 62);
        assert_eq!(SF_DECODE64TAB[b'/' as usize], 63);
        assert_eq!(SF_DECODE64TAB[b'0' as usize], 52);
        // 'A' = 0 (cc:116)
        assert_eq!(SF_DECODE64TAB[b'A' as usize], 0);
        // '=' = 99 (cc:115)
        assert_eq!(SF_DECODE64TAB[b'=' as usize], 99);
    }

    #[test]
    fn decode_quad_man() {
        // "TWFu" -> "Man" (classic base64). 4 in chars -> 3 out bytes.
        let mut out = [0u8; 16];
        let (rc, written) = sf_base64decode(b"TWFu", 4, &mut out, 16);
        assert_eq!(rc, 0);
        assert_eq!(written, 3);
        assert_eq!(&out[..3], b"Man");
    }

    #[test]
    fn decode_with_padding() {
        // "TQ==" -> "M". '=' in [2]/[3] legs break after 1 byte.
        let mut out = [0u8; 16];
        let (rc, written) = sf_base64decode(b"TQ==", 4, &mut out, 16);
        assert_eq!(rc, 0);
        assert_eq!(written, 1);
        assert_eq!(out[0], b'M');
    }

    #[test]
    fn decode_error_on_leading_pad() {
        // "=AAA" -> '=' in base64data[0] -> error = 1 -> return -1 (cc:173-178).
        let mut out = [0u8; 16];
        let (rc, _written) = sf_base64decode(b"=AAA", 4, &mut out, 16);
        assert_eq!(rc, -1);
    }

    #[test]
    fn decode_strips_non_base64() {
        // "T W A ! f" — the '!' (tab=100) is SKIPPED (cc:165, never
        // collected into a group). The 4 valid chars T,W,A,f form one group;
        // T=19, W=22, A=0, f=31 -> [77, 96, 31] (the ground decode of that
        // group — NOT "Man"; the strip leg is the point, not the mapping).
        let mut out = [0u8; 16];
        let (rc, written) = sf_base64decode(b"T W A ! f", 9, &mut out, 16);
        assert_eq!(rc, 0);
        assert_eq!(written, 3);
        assert_eq!(&out[..3], &[77, 96, 31]);
    }
}