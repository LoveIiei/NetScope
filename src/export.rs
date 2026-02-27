use std::collections::VecDeque;
use std::io::{self, BufWriter, Write};
use std::path::Path;

use crate::packet::CapturedPacket;

/// Write a standard pcap file (magic 0xa1b2c3d4, v2.4, LINKTYPE_ETHERNET=1)
/// from the given packet buffer.
pub fn write_pcap(packets: &VecDeque<CapturedPacket>, path: &Path) -> io::Result<()> {
    let file = std::fs::File::create(path)?;
    let mut w = BufWriter::new(file);

    // Global header (24 bytes, native byte order)
    w.write_all(&0xa1b2c3d4_u32.to_ne_bytes())?; // magic
    w.write_all(&2_u16.to_ne_bytes())?;           // major version
    w.write_all(&4_u16.to_ne_bytes())?;           // minor version
    w.write_all(&0_i32.to_ne_bytes())?;           // thiszone (UTC)
    w.write_all(&0_u32.to_ne_bytes())?;           // sigfigs
    w.write_all(&65535_u32.to_ne_bytes())?;       // snaplen
    w.write_all(&1_u32.to_ne_bytes())?;           // network (LINKTYPE_ETHERNET)

    // Per-packet records
    for pkt in packets {
        let incl_len = pkt.raw_bytes.len() as u32;
        let orig_len = pkt.length as u32;

        w.write_all(&(pkt.ts_sec as u32).to_ne_bytes())?;
        w.write_all(&(pkt.ts_usec as u32).to_ne_bytes())?;
        w.write_all(&incl_len.to_ne_bytes())?;
        w.write_all(&orig_len.to_ne_bytes())?;
        w.write_all(&pkt.raw_bytes)?;
    }

    w.flush()
}

/// Returns a timestamped filename like `capture_20260227_153042.pcap`.
pub fn generate_pcap_filename() -> String {
    chrono::Local::now()
        .format("capture_%Y%m%d_%H%M%S.pcap")
        .to_string()
}
