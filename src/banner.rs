/// Passive service identification from TCP payload bytes.
/// Does NOT make active connections — only inspects captured packet data.
pub fn identify_service(payload: &[u8]) -> String {
    if payload.is_empty() {
        return String::new();
    }

    // HTTP request methods
    if payload.starts_with(b"GET ")
        || payload.starts_with(b"POST ")
        || payload.starts_with(b"PUT ")
        || payload.starts_with(b"DELETE ")
        || payload.starts_with(b"HEAD ")
        || payload.starts_with(b"OPTIONS ")
        || payload.starts_with(b"PATCH ")
    {
        // Extract first line
        if let Some(end) = payload.iter().position(|&b| b == b'\r' || b == b'\n') {
            let line = String::from_utf8_lossy(&payload[..end]);
            return format!("HTTP Request: {}", line);
        }
        return "HTTP Request".to_string();
    }

    // HTTP response
    if payload.starts_with(b"HTTP/") {
        if let Some(end) = payload.iter().position(|&b| b == b'\r' || b == b'\n') {
            let line = String::from_utf8_lossy(&payload[..end]);
            return format!("HTTP Response: {}", line);
        }
        return "HTTP Response".to_string();
    }

    // SSH
    if payload.starts_with(b"SSH-") {
        if let Some(end) = payload.iter().position(|&b| b == b'\r' || b == b'\n') {
            let line = String::from_utf8_lossy(&payload[..end]);
            return format!("SSH: {}", line);
        }
        return "SSH".to_string();
    }

    // FTP
    if payload.len() >= 4 {
        let code = &payload[..3];
        if code.iter().all(|b| b.is_ascii_digit()) && payload[3] == b' ' || payload[3] == b'-' {
            if let Some(end) = payload.iter().position(|&b| b == b'\r' || b == b'\n') {
                let line = String::from_utf8_lossy(&payload[..end]);
                return format!("FTP: {}", line);
            }
        }
    }

    // SMTP
    if payload.starts_with(b"220 ")
        || payload.starts_with(b"250 ")
        || payload.starts_with(b"EHLO ")
        || payload.starts_with(b"HELO ")
        || payload.starts_with(b"MAIL FROM:")
        || payload.starts_with(b"RCPT TO:")
    {
        if let Some(end) = payload.iter().position(|&b| b == b'\r' || b == b'\n') {
            let line = String::from_utf8_lossy(&payload[..end]);
            return format!("SMTP: {}", line);
        }
        return "SMTP".to_string();
    }

    // TLS ClientHello / ServerHello
    if payload.len() >= 6 && payload[0] == 0x16 {
        // TLS record: content type 0x16 = Handshake
        let version = match (payload[1], payload[2]) {
            (3, 3) => "TLS 1.2",
            (3, 1) => "TLS 1.0",
            (3, 2) => "TLS 1.1",
            (3, 4) => "TLS 1.3",
            (3, 0) => "SSL 3.0",
            _ => "TLS",
        };
        if payload.len() >= 6 {
            let handshake_type = payload[5];
            return match handshake_type {
                1 => format!("{} ClientHello", version),
                2 => format!("{} ServerHello", version),
                _ => format!("{} Handshake", version),
            };
        }
        return version.to_string();
    }

    // DNS over TCP (length-prefixed)
    if payload.len() >= 14 {
        let dns_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if dns_len + 2 == payload.len() || (dns_len > 12 && dns_len + 2 <= payload.len()) {
            // Check DNS header flags
            let flags = u16::from_be_bytes([payload[4], payload[5]]);
            let qr = (flags >> 15) & 1;
            if qr == 0 {
                return "DNS Query (TCP)".to_string();
            } else {
                return "DNS Response (TCP)".to_string();
            }
        }
    }

    // MySQL greeting
    if payload.len() >= 5 {
        // MySQL protocol: packet length (3 bytes) + seq (1 byte) + protocol version
        let pkt_len =
            payload[0] as u32 | (payload[1] as u32) << 8 | (payload[2] as u32) << 16;
        if payload[3] == 0 && payload[4] == 10 && pkt_len as usize + 4 <= payload.len() + 10 {
            // Protocol version 10 = MySQL handshake
            // Try to extract server version string
            if let Some(end) = payload[5..].iter().position(|&b| b == 0) {
                let version = String::from_utf8_lossy(&payload[5..5 + end]);
                return format!("MySQL: {}", version);
            }
            return "MySQL Handshake".to_string();
        }
    }

    String::new()
}
