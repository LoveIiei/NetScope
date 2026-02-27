slint::include_modules!();

mod banner;
mod capture;
mod export;
mod filter;
mod hex;
mod packet;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use slint::{Model, ModelRc, SharedString, Timer, TimerMode, VecModel};

use capture::CaptureEvent;
use packet::{CapturedPacket, Protocol};

const MAX_PACKETS: usize = 50_000;

struct AppState {
    all_packets: VecDeque<CapturedPacket>,
    filtered_indices: Vec<usize>,
    filter: String,
    /// Offset added when packets are evicted from the front of the deque.
    base_offset: usize,
    selected_interface: String,
    /// Stop flag shared with capture thread.
    stop_flag: Option<Arc<AtomicBool>>,
    // Live stats
    tcp_count: u64,
    udp_count: u64,
    icmp_count: u64,
    arp_count: u64,
    // Rate tracking
    total_received: u64,
    last_rate_time: Instant,
    last_rate_count: u64,
    current_rate: u64,
}

impl AppState {
    fn new() -> Self {
        Self {
            all_packets: VecDeque::new(),
            filtered_indices: Vec::new(),
            filter: String::new(),
            base_offset: 0,
            selected_interface: String::new(),
            stop_flag: None,
            tcp_count: 0,
            udp_count: 0,
            icmp_count: 0,
            arp_count: 0,
            total_received: 0,
            last_rate_time: Instant::now(),
            last_rate_count: 0,
            current_rate: 0,
        }
    }

    fn reset_stats(&mut self) {
        self.tcp_count = 0;
        self.udp_count = 0;
        self.icmp_count = 0;
        self.arp_count = 0;
        self.total_received = 0;
        self.last_rate_time = Instant::now();
        self.last_rate_count = 0;
        self.current_rate = 0;
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = AppWindow::new()?;

    // Populate interface list
    let interfaces = capture::list_interfaces();
    let iface_names: Vec<SharedString> = interfaces
        .iter()
        .map(|(name, desc)| {
            if desc.is_empty() {
                SharedString::from(name.as_str())
            } else {
                SharedString::from(format!("{} ({})", name, desc))
            }
        })
        .collect();
    let iface_internal_names: Vec<String> = interfaces.iter().map(|(n, _)| n.clone()).collect();

    ui.set_interface_names(ModelRc::from(Rc::new(VecModel::from(iface_names))));
    if !interfaces.is_empty() {
        ui.set_selected_interface_index(0);
    }

    let state = Rc::new(RefCell::new(AppState::new()));
    if !iface_internal_names.is_empty() {
        state.borrow_mut().selected_interface = iface_internal_names[0].clone();
    }

    let packet_model: Rc<VecModel<PacketTableRow>> = Rc::new(VecModel::default());
    ui.set_packet_rows(ModelRc::from(packet_model.clone()));

    // Channel for receiving packets from capture thread
    let rx: Rc<RefCell<Option<mpsc::Receiver<CaptureEvent>>>> = Rc::new(RefCell::new(None));

    // ═══ Interface selected ═══
    {
        let iface_names = iface_internal_names.clone();
        let state = state.clone();
        ui.on_interface_selected(move |idx| {
            let idx = idx as usize;
            if idx < iface_names.len() {
                state.borrow_mut().selected_interface = iface_names[idx].clone();
            }
        });
    }

    // ═══ Start capture ═══
    {
        let ui_handle = ui.as_weak();
        let state = state.clone();
        let rx = rx.clone();
        let packet_model = packet_model.clone();
        ui.on_start_capture(move || {
            let ui = match ui_handle.upgrade() {
                Some(u) => u,
                None => return,
            };

            let interface = state.borrow().selected_interface.clone();
            if interface.is_empty() {
                ui.set_status_text("No interface selected".into());
                return;
            }

            // Read BPF filter from UI
            let bpf_str = ui.get_bpf_filter_text().to_string();
            let bpf_filter = if bpf_str.is_empty() { None } else { Some(bpf_str) };

            let (tx, receiver) = mpsc::channel();
            let stop_flag = Arc::new(AtomicBool::new(false));

            {
                let mut st = state.borrow_mut();
                st.stop_flag = Some(stop_flag.clone());
                st.all_packets.clear();
                st.filtered_indices.clear();
                st.base_offset = 0;
                st.filter.clear();
                st.reset_stats();
            }
            *rx.borrow_mut() = Some(receiver);
            packet_model.set_vec(vec![]);

            ui.set_capturing(true);
            ui.set_status_text(SharedString::from(format!("Capturing on {}", interface)));
            ui.set_packet_count(0);
            ui.set_displayed_count(0);
            ui.set_filter_text("".into());
            ui.set_detail_visible(false);
            ui.set_tcp_count(0);
            ui.set_udp_count(0);
            ui.set_icmp_count(0);
            ui.set_arp_count(0);
            ui.set_pkt_rate(0);

            std::thread::spawn(move || {
                capture::capture_loop(interface, tx, stop_flag, bpf_filter);
            });
        });
    }

    // ═══ Stop capture ═══
    {
        let ui_handle = ui.as_weak();
        let state = state.clone();
        ui.on_stop_capture(move || {
            if let Some(flag) = &state.borrow().stop_flag {
                flag.store(true, Ordering::Relaxed);
            }
            if let Some(ui) = ui_handle.upgrade() {
                ui.set_capturing(false);
                ui.set_status_text("Capture stopped".into());
            }
        });
    }

    // ═══ Clear packets ═══
    {
        let ui_handle = ui.as_weak();
        let state = state.clone();
        let packet_model = packet_model.clone();
        ui.on_clear_packets(move || {
            {
                let mut st = state.borrow_mut();
                st.all_packets.clear();
                st.filtered_indices.clear();
                st.base_offset = 0;
                st.reset_stats();
            }
            packet_model.set_vec(vec![]);
            if let Some(ui) = ui_handle.upgrade() {
                ui.set_packet_count(0);
                ui.set_displayed_count(0);
                ui.set_detail_visible(false);
                ui.set_tcp_count(0);
                ui.set_udp_count(0);
                ui.set_icmp_count(0);
                ui.set_arp_count(0);
                ui.set_pkt_rate(0);
            }
        });
    }

    // ═══ Filter changed ═══
    {
        let ui_handle = ui.as_weak();
        let state = state.clone();
        let packet_model = packet_model.clone();
        ui.on_filter_changed(move |val| {
            {
                let mut st = state.borrow_mut();
                st.filter = val.to_string();
            }
            rebuild_filtered_view(&state, &packet_model);
            if let Some(ui) = ui_handle.upgrade() {
                ui.set_displayed_count(packet_model.row_count() as i32);
                ui.set_detail_visible(false);
            }
        });
    }

    // ═══ Row selected ═══
    {
        let ui_handle = ui.as_weak();
        let state = state.clone();
        ui.on_row_selected(move |row_idx| {
            let row_idx = row_idx as usize;
            let st = state.borrow();
            if row_idx >= st.filtered_indices.len() {
                return;
            }
            let packet_idx = st.filtered_indices[row_idx];
            if packet_idx < st.base_offset {
                return;
            }
            let deque_idx = packet_idx - st.base_offset;
            if deque_idx >= st.all_packets.len() {
                return;
            }
            let pkt = &st.all_packets[deque_idx];

            if let Some(ui) = ui_handle.upgrade() {
                ui.set_detail_ethernet(SharedString::from(&pkt.ethernet_detail));
                ui.set_detail_network(SharedString::from(&pkt.ip_detail));
                ui.set_detail_transport(SharedString::from(&pkt.transport_detail));
                ui.set_detail_banner(SharedString::from(&pkt.banner));
                ui.set_detail_hex(SharedString::from(hex::hex_dump(&pkt.raw_bytes)));
                ui.set_detail_visible(true);
            }
        });
    }

    // ═══ Save pcap ═══
    {
        let ui_handle = ui.as_weak();
        let state = state.clone();
        ui.on_save_pcap(move || {
            let filename = export::generate_pcap_filename();
            let path = std::path::PathBuf::from(&filename);
            let result = {
                let st = state.borrow();
                export::write_pcap(&st.all_packets, &path)
            };
            if let Some(ui) = ui_handle.upgrade() {
                match result {
                    Ok(()) => ui.set_status_text(SharedString::from(format!("Saved: {}", filename))),
                    Err(e) => ui.set_status_text(SharedString::from(format!("Save failed: {}", e))),
                }
            }
        });
    }

    // ═══ Timer: poll channel + update stats ═══
    let poll_timer = Timer::default();
    {
        let ui_handle = ui.as_weak();
        let state = state.clone();
        let rx = rx.clone();
        let packet_model = packet_model.clone();
        poll_timer.start(TimerMode::Repeated, Duration::from_millis(16), move || {
            let rx_borrow = rx.borrow();
            let receiver = match rx_borrow.as_ref() {
                Some(r) => r,
                None => return,
            };

            let mut new_packets: Vec<CapturedPacket> = Vec::new();
            let mut error_msg: Option<String> = None;

            loop {
                match receiver.try_recv() {
                    Ok(CaptureEvent::PacketBatch(batch)) => new_packets.extend(batch),
                    Ok(CaptureEvent::Error(msg)) => { error_msg = Some(msg); break; }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => break,
                }
            }

            if let Some(err) = error_msg {
                if let Some(ui) = ui_handle.upgrade() {
                    ui.set_status_text(SharedString::from(err));
                    ui.set_capturing(false);
                }
                return;
            }

            if new_packets.is_empty() {
                return;
            }

            let (packet_count, displayed_count, tcp, udp, icmp, arp, rate) = {
                let mut st = state.borrow_mut();
                let filter = st.filter.clone();

                for pkt in new_packets {
                    // Tally stats before moving
                    match pkt.protocol {
                        Protocol::Tcp => st.tcp_count += 1,
                        Protocol::Udp => st.udp_count += 1,
                        Protocol::Icmpv4 | Protocol::Icmpv6 => st.icmp_count += 1,
                        Protocol::Arp => st.arp_count += 1,
                        Protocol::Other => {}
                    }
                    st.total_received += 1;

                    let pkt_index = pkt.index;
                    let matches = filter::matches_filter(&pkt, &filter);
                    st.all_packets.push_back(pkt);

                    // Rolling buffer eviction
                    while st.all_packets.len() > MAX_PACKETS {
                        let evicted_idx = st.base_offset;
                        st.all_packets.pop_front();
                        st.base_offset += 1;
                        if let Some(pos) = st.filtered_indices.iter().position(|&i| i == evicted_idx) {
                            st.filtered_indices.remove(pos);
                            packet_model.remove(pos);
                        }
                        let base = st.base_offset;
                        st.filtered_indices.retain(|&i| i >= base);
                    }

                    if matches {
                        st.filtered_indices.push(pkt_index);
                        let deque_idx = pkt_index - st.base_offset;
                        if let Some(p) = st.all_packets.get(deque_idx) {
                            packet_model.push(packet_to_row(p));
                        }
                    }
                }

                // Update rate every ~1 second
                let now = Instant::now();
                let elapsed = now.duration_since(st.last_rate_time);
                if elapsed >= Duration::from_secs(1) {
                    let delta = st.total_received - st.last_rate_count;
                    st.current_rate = (delta as f64 / elapsed.as_secs_f64()) as u64;
                    st.last_rate_count = st.total_received;
                    st.last_rate_time = now;
                }

                (
                    (st.base_offset + st.all_packets.len()) as i32,
                    st.filtered_indices.len() as i32,
                    st.tcp_count as i32,
                    st.udp_count as i32,
                    st.icmp_count as i32,
                    st.arp_count as i32,
                    st.current_rate as i32,
                )
            };

            if let Some(ui) = ui_handle.upgrade() {
                ui.set_packet_count(packet_count);
                ui.set_displayed_count(displayed_count);
                ui.set_tcp_count(tcp);
                ui.set_udp_count(udp);
                ui.set_icmp_count(icmp);
                ui.set_arp_count(arp);
                ui.set_pkt_rate(rate);
            }
        });
    }

    ui.run()
}

fn packet_to_row(pkt: &CapturedPacket) -> PacketTableRow {
    PacketTableRow {
        num: SharedString::from(pkt.index.to_string()),
        time: SharedString::from(&pkt.timestamp),
        source: SharedString::from(pkt.source_display()),
        dest: SharedString::from(pkt.dest_display()),
        protocol: SharedString::from(pkt.protocol.to_string()),
        length: SharedString::from(pkt.length.to_string()),
        info: SharedString::from(&pkt.info),
    }
}

fn rebuild_filtered_view(
    state: &Rc<RefCell<AppState>>,
    packet_model: &Rc<VecModel<PacketTableRow>>,
) {
    let mut st = state.borrow_mut();
    let filter = st.filter.clone();
    let base = st.base_offset;

    let mut new_indices: Vec<usize> = Vec::new();
    let mut rows: Vec<PacketTableRow> = Vec::new();
    for (deque_idx, pkt) in st.all_packets.iter().enumerate() {
        if filter::matches_filter(pkt, &filter) {
            new_indices.push(base + deque_idx);
            rows.push(packet_to_row(pkt));
        }
    }

    st.filtered_indices = new_indices;
    packet_model.set_vec(rows);
}
