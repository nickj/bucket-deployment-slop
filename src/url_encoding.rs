const HEX: &[u8; 16] = b"0123456789ABCDEF";

pub fn encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0F) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::encode_component;

    #[test]
    fn preserves_unreserved_bytes() {
        assert_eq!(encode_component("abcXYZ012-_.~"), "abcXYZ012-_.~");
    }

    #[test]
    fn percent_encodes_reserved_bytes() {
        assert_eq!(
            encode_component(":/?#[]@!$&'()*+,;="),
            "%3A%2F%3F%23%5B%5D%40%21%24%26%27%28%29%2A%2B%2C%3B%3D"
        );
    }

    #[test]
    fn encodes_utf8_bytes() {
        assert_eq!(encode_component("café"), "caf%C3%A9");
    }
}
