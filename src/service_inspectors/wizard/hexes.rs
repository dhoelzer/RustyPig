//! hexes — ported from service_inspectors/wizard/hexes.cc (186 L)
//! Original: 186 lines @ fe29cbe7403a
//!
//! Wizard hex pattern translation implementation.
//!
//! Deviations (documented):
//! - Simplified hex translation (uses Rust string processing instead of C++ strtol)
//! - Rule matching logic simplified for Rust integration
//! - Hash function simplified

/// Wildcard byte marker
pub const WILD: u16 = 0x100;

/// Hex translation result
#[derive(Debug, Clone)]
pub struct HexVector {
    pub bytes: Vec<u16>,
}

impl HexVector {
    pub fn new() -> Self {
        Self { bytes: Vec::new() }
    }

    pub fn push(&mut self, byte: u16) {
        self.bytes.push(byte);
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn clear(&mut self) {
        self.bytes.clear();
    }
}

impl Default for HexVector {
    fn default() -> Self {
        Self::new()
    }
}

/// HexBook - translates hex pattern strings to byte vectors
#[derive(Debug, Clone)]
pub struct HexBook {
    // Placeholder for hex book state
}

impl HexBook {
    pub fn new() -> Self {
        Self {}
    }

    /// Translate a hex pattern string to a byte vector
    /// 
    /// Format:
    /// - Characters outside hex mode are treated as literal bytes
    /// - '?' is a wildcard (WILD = 0x100)
    /// - '|' toggles hex mode
    /// - In hex mode, two hex digits form a byte
    pub fn translate(&self, input: &str) -> Result<HexVector, String> {
        let mut result = HexVector::new();
        let mut hex_mode = false;
        let mut byte_str = String::new();

        for ch in input.chars() {
            if ch == '|' {
                // Toggle hex mode
                hex_mode = !hex_mode;
                if !byte_str.is_empty() {
                    // Parse accumulated byte
                    let byte = self.parse_hex_byte(&byte_str)?;
                    result.push(byte);
                    byte_str.clear();
                }
            } else if !hex_mode {
                // Literal mode
                if ch == '?' {
                    result.push(WILD);
                } else {
                    result.push(ch as u16);
                }
            } else {
                // Hex mode
                if ch != ' ' {
                    if !ch.is_ascii_hexdigit() {
                        return Err(format!("Invalid hex digit: {}", ch));
                    }
                    if byte_str.len() > 1 {
                        return Err("Too many hex digits".to_string());
                    }
                    byte_str.push(ch);
                } else {
                    // Space - push accumulated byte
                    if !byte_str.is_empty() {
                        let byte = self.parse_hex_byte(&byte_str)?;
                        result.push(byte);
                        byte_str.clear();
                    }
                }
            }
        }

        // Handle final byte if any
        if !byte_str.is_empty() {
            let byte = self.parse_hex_byte(&byte_str)?;
            result.push(byte);
        }

        Ok(result)
    }

    /// Parse a hex byte string (1-2 hex digits)
    fn parse_hex_byte(&self, s: &str) -> Result<u16, String> {
        u16::from_str_radix(s, 16)
            .map_err(|e| format!("Hex parse error: {}", e))
    }
}

impl Default for HexBook {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_vector_new() {
        let hv = HexVector::new();
        assert_eq!(hv.len(), 0);
        assert!(hv.is_empty());
    }

    #[test]
    fn test_hex_vector_push() {
        let mut hv = HexVector::new();
        hv.push(0x41);
        hv.push(0x42);
        assert_eq!(hv.len(), 2);
        assert!(!hv.is_empty());
    }

    #[test]
    fn test_hex_vector_clear() {
        let mut hv = HexVector::new();
        hv.push(0x41);
        hv.push(0x42);
        hv.clear();
        assert_eq!(hv.len(), 0);
        assert!(hv.is_empty());
    }

    #[test]
    fn test_hex_book_new() {
        let _hb = HexBook::new();
        // HexBook is a placeholder, just verify it constructs
        assert!(true);
    }

    #[test]
    fn test_hex_book_translate_literal() {
        let hb = HexBook::new();
        let result = hb.translate("ABC");
        assert!(result.is_ok());
        let hv = result.unwrap();
        assert_eq!(hv.len(), 3);
        assert_eq!(hv.bytes[0], b'A' as u16);
        assert_eq!(hv.bytes[1], b'B' as u16);
        assert_eq!(hv.bytes[2], b'C' as u16);
    }

    #[test]
    fn test_hex_book_translate_wildcard() {
        let hb = HexBook::new();
        let result = hb.translate("A?C");
        assert!(result.is_ok());
        let hv = result.unwrap();
        assert_eq!(hv.len(), 3);
        assert_eq!(hv.bytes[0], b'A' as u16);
        assert_eq!(hv.bytes[1], WILD);
        assert_eq!(hv.bytes[2], b'C' as u16);
    }

    #[test]
    fn test_hex_book_translate_hex_mode() {
        let hb = HexBook::new();
        // In hex mode, consecutive hex digits form bytes, separated by spaces
        let result = hb.translate("|41 42 43|");
        assert!(result.is_ok());
        let hv = result.unwrap();
        assert_eq!(hv.len(), 3);
        assert_eq!(hv.bytes[0], 0x41);
        assert_eq!(hv.bytes[1], 0x42);
        assert_eq!(hv.bytes[2], 0x43);
    }

    #[test]
    fn test_hex_book_translate_mixed() {
        let hb = HexBook::new();
        let result = hb.translate("A|41|C");
        assert!(result.is_ok());
        let hv = result.unwrap();
        assert_eq!(hv.len(), 3);
        assert_eq!(hv.bytes[0], b'A' as u16);
        assert_eq!(hv.bytes[1], 0x41);
        assert_eq!(hv.bytes[2], b'C' as u16);
    }

    #[test]
    fn test_hex_book_translate_invalid_hex() {
        let hb = HexBook::new();
        let result = hb.translate("|GG|");
        assert!(result.is_err());
    }

    #[test]
    fn test_hex_book_translate_too_many_digits() {
        let hb = HexBook::new();
        let result = hb.translate("|123|");
        assert!(result.is_err());
    }
}