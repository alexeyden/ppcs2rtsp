/// PPCS session: handles the UDP transport, connection handshake,
/// DRW reliable delivery, and channel multiplexing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use byteorder::ByteOrder;
use log::{debug, error, info};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex, Notify};

use crate::proto::*;

const PPCS_PORT: u16 = 32108;
const RECV_BUF_SIZE: usize = 65536;
const DRW_MAX_PAYLOAD: usize = 1024;

struct ChannelState {
    send_seq: u16,
}

impl ChannelState {
    fn new() -> Self {
        Self { send_seq: 0 }
    }
}

pub struct Session {
    socket: Arc<UdpSocket>,
    peer_addr: SocketAddr,
    channels: [Mutex<ChannelState>; 8],
    data_tx: mpsc::Sender<(u8, Vec<u8>)>,
    data_rx: Mutex<mpsc::Receiver<(u8, Vec<u8>)>>,
    shutdown: Arc<Notify>,
}

fn hex_dump(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Perform P2P handshake with the camera.
///
/// Protocol (discovered via live testing against V360 Pro / FH8616 cameras):
/// 1. Send LAN search (F1 30) to camera:32108
/// 2. Camera responds with PunchPkt (F1 41) from a random port
/// 3. Echo the PunchPkt back
/// 4. Camera sends extended DevLgn (F1 43, 44 bytes: DID + sockaddr_in)
/// 5. Respond with SDevLgnAck (F1 44, 16 bytes: 8 zeros + port_BE + port_BE + IP_BE)
/// 6. Camera sends P2P_RDY (F1 42) - connection established
async fn handshake(
    socket: &UdpSocket,
    target: SocketAddr,
    _did: &str,
    _key: &[u8],
) -> Result<SocketAddr> {
    let local_addr = socket.local_addr()?;
    let local_ip = match local_addr.ip() {
        std::net::IpAddr::V4(ip) => u32::from(ip),
        _ => 0,
    };
    let local_port = local_addr.port();
    let mut recv_buf = vec![0u8; RECV_BUF_SIZE];
    let mut peer_addr = target;

    // Step 1: LAN search
    info!("Step 1: LAN search to {}", target);
    let search_pkt = build_lan_search();
    socket.send_to(&search_pkt, target).await?;
    if target.port() == PPCS_PORT {
        let bcast: SocketAddr = "255.255.255.255:32108".parse()?;
        let _ = socket.send_to(&search_pkt, bcast).await;
    }

    // Wait for PunchPkt (0x41)
    let punch_data;
    loop {
        match tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut recv_buf)).await {
            Ok(Ok((len, addr))) => {
                let data = &recv_buf[..len];
                if let Some((msg_type, _)) = parse_proto_header(data) {
                    if addr.ip() == target.ip() {
                        peer_addr = addr;
                        if msg_type == MSG_PUNCH_PKT {
                            punch_data = data.to_vec();
                            info!("  PunchPkt from {}", peer_addr);
                            break;
                        }
                    }
                }
            }
            _ => bail!("No PunchPkt response from camera"),
        }
    }

    // Step 2: Echo PunchPkt back
    socket.send_to(&punch_data, peer_addr).await?;
    debug!("Step 2: Echoed PunchPkt");

    // Step 3: Respond to 0x43 with 0x44 SDevLgnAck
    let mut ack_buf = vec![0u8; 20];
    ack_buf[0] = PROTO_MAGIC;
    ack_buf[1] = 0x44;
    byteorder::BigEndian::write_u16(&mut ack_buf[2..4], 16);
    byteorder::BigEndian::write_u16(&mut ack_buf[12..14], local_port);
    byteorder::BigEndian::write_u16(&mut ack_buf[14..16], local_port);
    byteorder::BigEndian::write_u32(&mut ack_buf[16..20], local_ip);

    let mut got_ready = false;
    for attempt in 0..60 {
        match tokio::time::timeout(Duration::from_millis(500), socket.recv_from(&mut recv_buf))
            .await
        {
            Ok(Ok((len, addr))) => {
                if let Some((msg_type, _)) = parse_proto_header(&recv_buf[..len]) {
                    if addr.ip() == target.ip() {
                        peer_addr = addr;
                    }
                    match msg_type {
                        0x43 => {
                            socket.send_to(&ack_buf, peer_addr).await?;
                            if attempt == 0 {
                                info!("Step 3: Got 0x43, sent SDevLgnAck (0x44)");
                            }
                        }
                        0x42 => {
                            info!("Step 4: P2P_RDY - connected!");
                            got_ready = true;
                            break;
                        }
                        MSG_ALIVE => {
                            let ack = build_proto_frame(MSG_ALIVE_ACK, &[]);
                            let _ = socket.send_to(&ack, addr).await;
                        }
                        _ => {}
                    }
                }
            }
            Err(_) => {
                socket.send_to(&ack_buf, peer_addr).await?;
            }
            _ => {}
        }
    }

    if !got_ready {
        bail!(
            "P2P handshake failed - no P2P_RDY.\n\
               Close V360 Pro app first (camera accepts one connection)."
        );
    }

    // Drain leftover
    tokio::time::sleep(Duration::from_millis(100)).await;
    loop {
        match tokio::time::timeout(Duration::from_millis(20), socket.recv_from(&mut recv_buf))
            .await
        {
            Ok(_) => continue,
            Err(_) => break,
        }
    }

    info!("PPCS session established with {}", peer_addr);
    Ok(peer_addr)
}

impl Session {
    pub async fn connect_lan(did: &str, key: &[u8]) -> Result<Self> {
        info!("LAN discovery for DID: {}", did);
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.set_broadcast(true)?;
        info!("Bound to {}", socket.local_addr()?);
        let target: SocketAddr = "255.255.255.255:32108".parse()?;
        let peer_addr = handshake(&socket, target, did, key).await?;
        Self::build(socket, peer_addr)
    }

    pub async fn connect_direct(addr: SocketAddr, did: &str, key: &[u8]) -> Result<Self> {
        info!("Direct connect to {} (DID: {})", addr, did);
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.set_broadcast(true)?;
        info!("Bound to {}", socket.local_addr()?);
        let peer_addr = handshake(&socket, addr, did, key).await?;
        Self::build(socket, peer_addr)
    }

    fn build(socket: UdpSocket, peer_addr: SocketAddr) -> Result<Self> {
        let (data_tx, data_rx) = mpsc::channel(8192);
        let socket = Arc::new(socket);
        let shutdown = Arc::new(Notify::new());

        let session = Self {
            socket,
            peer_addr,
            channels: std::array::from_fn(|_| Mutex::new(ChannelState::new())),
            data_tx,
            data_rx: Mutex::new(data_rx),
            shutdown,
        };

        session.spawn_recv_loop();
        Ok(session)
    }

    pub async fn write_channel(&self, channel: u8, data: &[u8]) -> Result<()> {
        let mut ch = self.channels[channel as usize].lock().await;
        for chunk in data.chunks(DRW_MAX_PAYLOAD) {
            let seq = ch.send_seq;
            ch.send_seq = ch.send_seq.wrapping_add(1);
            let pkt = build_drw(channel, seq, chunk);
            self.socket.send_to(&pkt, self.peer_addr).await?;
        }
        Ok(())
    }

    pub async fn send_cmd(&self, cmd_type: u32, payload: &[u8]) -> Result<()> {
        let cmd = build_ioctrl_cmd(cmd_type, payload);
        self.write_channel(CH_CMD, &cmd).await
    }

    pub async fn recv_data(&self) -> Result<(u8, Vec<u8>)> {
        let mut rx = self.data_rx.lock().await;
        rx.recv().await.context("Session closed")
    }

    pub async fn login(&self, password: &str) -> Result<()> {
        let payload = build_login_payload(password.as_bytes(), 0);
        self.send_cmd(IOCTRL_DEV_LOGIN, &payload).await?;
        info!("Sent IOCTRL login command");
        Ok(())
    }

    pub async fn start_live(&self, resolution: u32) -> Result<()> {
        let payload = build_start_live_payload(resolution, 2, 0); // resolution, stream_type=all, sub=0
        self.send_cmd(IOCTRL_LIVE_START, &payload).await?;
        info!("Sent start-live command (resolution={})", resolution);
        Ok(())
    }

    /// Move PTZ in a direction at given speed. Send PTZ_STOP to stop.
    pub async fn ptz_move(&self, direction: u8, speed: u8) -> Result<()> {
        let payload = vec![direction, 8, 0, 0, 0, speed, speed, 0];
        self.send_cmd(IOCTRL_PTZ_COMMAND, &payload).await
    }

    /// Move PTZ to absolute position (x, y).
    pub async fn ptz_set_pos(&self, channel: u32, x: i16, y: i16) -> Result<()> {
        let mut buf = vec![0u8; 8];
        byteorder::LittleEndian::write_u32(&mut buf[0..4], channel);
        byteorder::LittleEndian::write_i16(&mut buf[4..6], x);
        byteorder::LittleEndian::write_i16(&mut buf[6..8], y);
        self.send_cmd(IOCTRL_SET_PTZ_POS, &buf).await
    }

    /// Return PTZ to home/origin position.
    pub async fn ptz_home(&self) -> Result<()> {
        let mut buf = vec![0u8; 4];
        byteorder::LittleEndian::write_u32(&mut buf[0..4], 0);
        self.send_cmd(IOCTRL_GOTO_PTZ_ORIGIN, &buf).await
    }

    /// Set video mode: VIDEO_MODE_NORMAL (0) or VIDEO_MODE_FLIP (3).
    pub async fn set_video_mode(&self, mode: u8) -> Result<()> {
        let mut buf = vec![0u8; 8];
        byteorder::LittleEndian::write_u32(&mut buf[0..4], 0); // channel
        buf[4] = mode;
        // bytes 5-7 reserved
        self.send_cmd(IOCTRL_SET_VIDEOMODE, &buf).await
    }

    pub async fn send_alive(&self) -> Result<()> {
        let pkt = build_alive();
        self.socket.send_to(&pkt, self.peer_addr).await?;
        Ok(())
    }

    pub async fn close(&self) -> Result<()> {
        let pkt = build_close();
        self.socket.send_to(&pkt, self.peer_addr).await?;
        self.shutdown.notify_waiters();
        Ok(())
    }

    fn spawn_recv_loop(&self) {
        let socket = self.socket.clone();
        let peer_addr = self.peer_addr;
        let data_tx = self.data_tx.clone();

        // Dedicated tokio task with biased select: recv takes priority,
        // periodic flush ensures ACKs go out during idle periods
        tokio::spawn(async move {
            let mut buf = vec![0u8; RECV_BUF_SIZE];

            let mut ack_seqs: [Vec<u16>; 8] = std::array::from_fn(|_| Vec::with_capacity(32));
            let mut reorder: [std::collections::HashMap<u16, Vec<u8>>; 8] =
                std::array::from_fn(|_| std::collections::HashMap::new());
            let mut next_seq: [u16; 8] = [0; 8];
            let mut next_seq_init: [bool; 8] = [false; 8];
            let mut last_keepalive = Instant::now();
            let mut last_ack_send = Instant::now();
            // Diagnostics
            let mut total_recv: u64 = 0;
            let mut total_acks_sent: u64 = 0;
            let mut last_diag = Instant::now();

            loop {
                let recv_result = tokio::select! {
                    biased;
                    r = socket.recv_from(&mut buf) => Some(r),
                    _ = tokio::time::sleep(Duration::from_millis(3)) => {
                        // Flush pending ACKs on idle
                        for c in 0..8u8 {
                            let seqs = &mut ack_seqs[c as usize];
                            if !seqs.is_empty() {
                                let ack = build_drw_ack(c, seqs);
                                let _ = socket.send_to(&ack, peer_addr).await;
                                seqs.clear();
                            }
                        }
                        // Proactive keepalive every 10s from recv loop
                        // (can't rely on main loop which may be busy)
                        if last_keepalive.elapsed() > Duration::from_secs(10) {
                            let alive = build_alive();
                            let _ = socket.send_to(&alive, peer_addr).await;
                            last_keepalive = Instant::now();
                        }
                        None
                    }
                };

                let Some(result) = recv_result else { continue };
                let (len, addr) = match result {
                    Ok(r) => r,
                    Err(e) => {
                        error!("Recv error: {}", e);
                        break;
                    }
                };

                let data = &buf[..len];
                let Some((msg_type, payload_len)) = parse_proto_header(data) else {
                    continue;
                };
                let pend = (4 + payload_len as usize).min(len);
                let payload = &data[4..pend];

                match msg_type {
                    MSG_DRW => {
                        let Some((ch, seq, offset)) = parse_drw_header(payload) else {
                            continue;
                        };
                        let ch_data = &payload[offset..];
                        let chi = ch as usize;
                        if chi >= 8 { continue; }

                        ack_seqs[chi].push(seq);
                        total_recv += 1;

                        if !next_seq_init[chi] {
                            next_seq[chi] = seq;
                            next_seq_init[chi] = true;
                        }

                        reorder[chi].insert(seq, ch_data.to_vec());

                        // Drain stale entries that are far behind next_seq
                        // (from before u16 wraparound, retransmits of old data).
                        // Anything > 32768 behind next_seq is stale.
                        if reorder[chi].len() > 100 {
                            let expected = next_seq[chi];
                            reorder[chi].retain(|&k, _| {
                                k.wrapping_sub(expected) < 32768
                            });
                        }

                        while let Some(d) = reorder[chi].remove(&next_seq[chi]) {
                            let _ = data_tx.try_send((ch, d));
                            next_seq[chi] = next_seq[chi].wrapping_add(1);
                        }

                        // Matching PPCS_Read: NEVER skip sequences.
                        // Wait for the missing packet (retransmit will arrive).
                        // The only cleanup is removing stale entries from
                        // before u16 wraparound (already done above).

                        // ACK: batch of 17, OR flush all if >3ms since last ACK.
                        // Critical: must flush promptly even with <17 pending,
                        // otherwise camera's 6s ACK timeout kills the session.
                        let should_flush = ack_seqs[chi].len() >= 17
                            || (!ack_seqs[chi].is_empty()
                                && last_ack_send.elapsed() > Duration::from_millis(3));
                        if should_flush {
                            let ack = build_drw_ack(ch, &ack_seqs[chi]);
                            let _ = socket.send_to(&ack, peer_addr).await;
                            total_acks_sent += 1;
                            ack_seqs[chi].clear();
                            last_ack_send = Instant::now();
                        }

                        // Periodic DRW diagnostics (every 10s)
                        if last_diag.elapsed() > Duration::from_secs(10) {
                            let reorder_sizes: Vec<usize> = reorder.iter().map(|r| r.len()).collect();
                            let pending_acks: Vec<usize> = ack_seqs.iter().map(|a| a.len()).collect();
                            info!("DRW stats: recv={} acks_sent={} reorder={:?} pending_ack={:?} next_seq={:?}",
                                total_recv, total_acks_sent, reorder_sizes, pending_acks,
                                next_seq.iter().zip(next_seq_init.iter())
                                    .filter(|(_, init)| **init)
                                    .map(|(s, _)| *s)
                                    .collect::<Vec<_>>());
                            last_diag = Instant::now();
                        }
                    }
                    MSG_ALIVE | 0x42 => {
                        debug!("Recv Alive/0x42 from {}", addr);
                        let ack = build_proto_frame(MSG_ALIVE_ACK, &[]);
                        let _ = socket.send_to(&ack, addr).await;
                    }
                    MSG_CLOSE => {
                        info!("Peer sent CLOSE — camera ended session");
                        break;
                    }
                    _ => {
                        debug!("Recv type=0x{:02X} from {}", msg_type, addr);
                        let mut full = vec![msg_type];
                        full.extend_from_slice(payload);
                        let _ = data_tx.try_send((255, full));
                    }
                }
            }
        });
    }
}
