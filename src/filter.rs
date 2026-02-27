use crate::packet::CapturedPacket;

/// Check if a packet matches the given filter string.
/// Case-insensitive substring match against protocol, IPs, ports, info, and banner.
pub fn matches_filter(packet: &CapturedPacket, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }

    let filter_lower = filter.to_lowercase();

    // Check protocol name
    if packet.protocol.to_string().to_lowercase().contains(&filter_lower) {
        return true;
    }

    // Check source/destination IP
    if packet.src_ip.to_lowercase().contains(&filter_lower) {
        return true;
    }
    if packet.dst_ip.to_lowercase().contains(&filter_lower) {
        return true;
    }

    // Check ports
    if let Some(port) = packet.src_port {
        if port.to_string().contains(&filter_lower) {
            return true;
        }
    }
    if let Some(port) = packet.dst_port {
        if port.to_string().contains(&filter_lower) {
            return true;
        }
    }

    // Check info string
    if packet.info.to_lowercase().contains(&filter_lower) {
        return true;
    }

    // Check banner
    if !packet.banner.is_empty() && packet.banner.to_lowercase().contains(&filter_lower) {
        return true;
    }

    false
}
