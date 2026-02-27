use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmpv4,
    Icmpv6,
    Arp,
    Other,
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Protocol::Tcp => write!(f, "TCP"),
            Protocol::Udp => write!(f, "UDP"),
            Protocol::Icmpv4 => write!(f, "ICMPv4"),
            Protocol::Icmpv6 => write!(f, "ICMPv6"),
            Protocol::Arp => write!(f, "ARP"),
            Protocol::Other => write!(f, "OTHER"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CapturedPacket {
    pub index: usize,
    pub timestamp: String,
    pub ts_sec: i64,
    pub ts_usec: i64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Protocol,
    pub length: usize,
    pub info: String,
    pub ethernet_detail: String,
    pub ip_detail: String,
    pub transport_detail: String,
    pub raw_bytes: Vec<u8>,
    pub banner: String,
}

impl CapturedPacket {
    pub fn source_display(&self) -> String {
        match self.src_port {
            Some(port) => format!("{}:{}", self.src_ip, port),
            None => self.src_ip.clone(),
        }
    }

    pub fn dest_display(&self) -> String {
        match self.dst_port {
            Some(port) => format!("{}:{}", self.dst_ip, port),
            None => self.dst_ip.clone(),
        }
    }
}
