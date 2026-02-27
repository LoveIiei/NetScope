use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;

use crate::banner;
use crate::packet::{CapturedPacket, Protocol};

pub enum CaptureEvent {
    PacketBatch(Vec<CapturedPacket>),
    Error(String),
}

/// List available network interfaces.
/// Returns (name, description) pairs.
pub fn list_interfaces() -> Vec<(String, String)> {
    match pcap::Device::list() {
        Ok(devices) => devices
            .into_iter()
            .map(|d| {
                let desc = d.desc.clone().unwrap_or_default();
                (d.name, desc)
            })
            .collect(),
        Err(e) => {
            eprintln!("Failed to list interfaces: {}", e);
            Vec::new()
        }
    }
}

/// Run the capture loop on the given interface.
/// Sends batches of parsed packets through the channel.
/// Checks `stop_flag` each iteration to know when to stop.
pub fn capture_loop(
    interface: String,
    tx: Sender<CaptureEvent>,
    stop_flag: Arc<AtomicBool>,
    bpf_filter: Option<String>,
) {
    let cap_result = pcap::Capture::from_device(interface.as_str())
        .and_then(|c| c.promisc(true).timeout(100).snaplen(65535).open());

    let mut cap = match cap_result {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(CaptureEvent::Error(format!(
                "Failed to open capture: {}. Try running with sudo or use setcap.",
                e
            )));
            return;
        }
    };

    if let Some(ref bpf) = bpf_filter {
        if let Err(e) = cap.filter(bpf.as_str(), true) {
            let _ = tx.send(CaptureEvent::Error(format!("BPF filter error: {}", e)));
            return;
        }
    }

    let mut packet_index: usize = 0;
    let mut batch: Vec<CapturedPacket> = Vec::with_capacity(64);

    while !stop_flag.load(Ordering::Relaxed) {
        match cap.next_packet() {
            Ok(packet) => {
                if let Some(parsed) = parse_packet(packet_index, &packet) {
                    batch.push(parsed);
                    packet_index += 1;

                    if batch.len() >= 64 {
                        let send_batch = std::mem::replace(&mut batch, Vec::with_capacity(64));
                        if tx.send(CaptureEvent::PacketBatch(send_batch)).is_err() {
                            return; // Receiver dropped
                        }
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => {
                // Send any accumulated packets
                if !batch.is_empty() {
                    let send_batch = std::mem::replace(&mut batch, Vec::with_capacity(64));
                    if tx.send(CaptureEvent::PacketBatch(send_batch)).is_err() {
                        return;
                    }
                }
            }
            Err(e) => {
                // Send remaining batch before error
                if !batch.is_empty() {
                    let send_batch = std::mem::replace(&mut batch, Vec::with_capacity(64));
                    let _ = tx.send(CaptureEvent::PacketBatch(send_batch));
                }
                let _ = tx.send(CaptureEvent::Error(format!("Capture error: {}", e)));
                return;
            }
        }
    }

    // Send any remaining packets
    if !batch.is_empty() {
        let _ = tx.send(CaptureEvent::PacketBatch(batch));
    }
}

fn parse_packet(index: usize, packet: &pcap::Packet) -> Option<CapturedPacket> {
    let ts_sec = packet.header.ts.tv_sec as i64;
    let ts_usec = packet.header.ts.tv_usec as i64;
    let timestamp = {
        let dt = chrono::DateTime::from_timestamp(ts_sec, (ts_usec * 1000) as u32)
            .unwrap_or_default();
        dt.format("%H:%M:%S%.3f").to_string()
    };

    let raw_bytes: Vec<u8> = packet.data.to_vec();
    let length = packet.header.len as usize;

    let sliced = match etherparse::SlicedPacket::from_ethernet(packet.data) {
        Ok(s) => s,
        Err(_) => {
            // Still record as unparseable packet
            return Some(CapturedPacket {
                index,
                timestamp,
                ts_sec,
                ts_usec,
                src_ip: String::new(),
                dst_ip: String::new(),
                src_port: None,
                dst_port: None,
                protocol: Protocol::Other,
                length,
                info: "Unparseable packet".to_string(),
                ethernet_detail: String::new(),
                ip_detail: String::new(),
                transport_detail: String::new(),
                raw_bytes,
                banner: String::new(),
            });
        }
    };

    // Ethernet details
    let ethernet_detail = match &sliced.link {
        Some(etherparse::LinkSlice::Ethernet2(eth)) => {
            format!(
                "Src MAC: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\nDst MAC: {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\nEtherType: 0x{:04x}",
                eth.source()[0], eth.source()[1], eth.source()[2],
                eth.source()[3], eth.source()[4], eth.source()[5],
                eth.destination()[0], eth.destination()[1], eth.destination()[2],
                eth.destination()[3], eth.destination()[4], eth.destination()[5],
                eth.ether_type().0
            )
        }
        _ => String::new(),
    };

    // IP details
    let (src_ip, dst_ip, ip_detail) = match &sliced.net {
        Some(etherparse::NetSlice::Ipv4(ipv4)) => {
            let header = ipv4.header();
            let src = header.source_addr();
            let dst = header.destination_addr();
            let detail = format!(
                "Version: 4\nHeader Length: {} bytes\nTTL: {}\nProtocol: {}\nSrc: {}\nDst: {}",
                header.ihl() * 4,
                header.ttl(),
                header.protocol().0,
                src,
                dst
            );
            (src.to_string(), dst.to_string(), detail)
        }
        Some(etherparse::NetSlice::Ipv6(ipv6)) => {
            let header = ipv6.header();
            let src = header.source_addr();
            let dst = header.destination_addr();
            let detail = format!(
                "Version: 6\nHop Limit: {}\nNext Header: {}\nSrc: {}\nDst: {}",
                header.hop_limit(),
                header.next_header().0,
                src,
                dst
            );
            (src.to_string(), dst.to_string(), detail)
        }
        None => (String::new(), String::new(), String::new()),
    };

    // Transport details
    let (src_port, dst_port, protocol, transport_detail, info) = match &sliced.transport {
        Some(etherparse::TransportSlice::Tcp(tcp)) => {
            let mut flags = Vec::new();
            if tcp.syn() { flags.push("SYN"); }
            if tcp.ack() { flags.push("ACK"); }
            if tcp.fin() { flags.push("FIN"); }
            if tcp.rst() { flags.push("RST"); }
            if tcp.psh() { flags.push("PSH"); }
            if tcp.urg() { flags.push("URG"); }
            let flags_str = flags.join(",");

            let detail = format!(
                "Src Port: {}\nDst Port: {}\nSeq: {}\nAck: {}\nFlags: [{}]\nWindow: {}",
                tcp.source_port(),
                tcp.destination_port(),
                tcp.sequence_number(),
                tcp.acknowledgment_number(),
                flags_str,
                tcp.window_size()
            );
            let info = format!(
                "{} → {} [{}] Seq={} Ack={}",
                tcp.source_port(),
                tcp.destination_port(),
                flags_str,
                tcp.sequence_number(),
                tcp.acknowledgment_number()
            );
            (
                Some(tcp.source_port()),
                Some(tcp.destination_port()),
                Protocol::Tcp,
                detail,
                info,
            )
        }
        Some(etherparse::TransportSlice::Udp(udp)) => {
            let detail = format!(
                "Src Port: {}\nDst Port: {}\nLength: {}",
                udp.source_port(),
                udp.destination_port(),
                udp.length()
            );
            let info = format!(
                "{} → {} Len={}",
                udp.source_port(),
                udp.destination_port(),
                udp.length()
            );
            (
                Some(udp.source_port()),
                Some(udp.destination_port()),
                Protocol::Udp,
                detail,
                info,
            )
        }
        Some(etherparse::TransportSlice::Icmpv4(icmp)) => {
            let detail = format!(
                "Type: {}\nCode: {}\nChecksum: 0x{:04x}",
                icmp.type_u8(),
                icmp.code_u8(),
                icmp.checksum()
            );
            let type_str = match icmp.type_u8() {
                0 => "Echo Reply",
                8 => "Echo Request",
                3 => "Destination Unreachable",
                11 => "Time Exceeded",
                _ => "ICMP",
            };
            let info = format!("{} (type={}, code={})", type_str, icmp.type_u8(), icmp.code_u8());
            (None, None, Protocol::Icmpv4, detail, info)
        }
        Some(etherparse::TransportSlice::Icmpv6(icmp)) => {
            let detail = format!(
                "Type: {}\nCode: {}\nChecksum: 0x{:04x}",
                icmp.type_u8(),
                icmp.code_u8(),
                icmp.checksum()
            );
            let info = format!("ICMPv6 (type={}, code={})", icmp.type_u8(), icmp.code_u8());
            (None, None, Protocol::Icmpv6, detail, info)
        }
        None => {
            // Check for ARP (EtherType 0x0806)
            let is_arp = matches!(&sliced.link,
                Some(etherparse::LinkSlice::Ethernet2(eth)) if eth.ether_type().0 == 0x0806
            );
            if is_arp {
                (None, None, Protocol::Arp, String::new(), "ARP".to_string())
            } else {
                (None, None, Protocol::Other, String::new(), "Unknown protocol".to_string())
            }
        }
    };

    // Banner identification for TCP payloads
    let tcp_payload: &[u8] = match &sliced.transport {
        Some(etherparse::TransportSlice::Tcp(tcp)) => tcp.payload(),
        _ => &[],
    };
    let banner_payload = if protocol == Protocol::Tcp && !tcp_payload.is_empty() {
        banner::identify_service(tcp_payload)
    } else {
        String::new()
    };

    Some(CapturedPacket {
        index,
        timestamp,
        ts_sec,
        ts_usec,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        length,
        info,
        ethernet_detail,
        ip_detail,
        transport_detail,
        raw_bytes,
        banner: banner_payload,
    })
}
