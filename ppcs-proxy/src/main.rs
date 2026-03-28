mod http;
mod rtsp;

use std::io::Write;
use std::sync::Arc;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use byteorder::ByteOrder;
use clap::{Parser, Subcommand};
use log::{debug, error, info, warn};

use ppcs::proto::*;
use ppcs::Session;

// ── CLI ─────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(name = "ppcs-proxy", about = "PPCS P2P camera proxy")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Common camera connection options, shared between rtsp and dump.
#[derive(Parser, Debug, Clone)]
struct CameraOpts {
    /// Camera Device ID (e.g., CFEO-477678-RTVZM)
    #[arg(short, long)]
    did: String,

    /// Camera password
    #[arg(short, long, default_value = "admin")]
    password: String,

    /// Direct camera IP:port (skip LAN discovery)
    #[arg(short = 'a', long)]
    addr: Option<String>,

    /// Stream resolution: 1=high, 2=mid, 3=low
    #[arg(short, long, default_value_t = 1)]
    resolution: u32,

    /// PPCS init key (overrides auto-selection by DID prefix)
    #[arg(long)]
    key: Option<String>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start RTSP server (default)
    Rtsp {
        #[command(flatten)]
        camera: CameraOpts,

        /// RTSP server port
        #[arg(long, default_value_t = 8554)]
        port: u16,

        /// RTSP mount path
        #[arg(long, default_value = "/live")]
        path: String,

        /// HTTP API port (0 = disabled)
        #[arg(long, default_value_t = 8080)]
        http_port: u16,
    },

    /// Dump raw H.264 stream to file
    Dump {
        #[command(flatten)]
        camera: CameraOpts,

        /// Output file path
        #[arg(short, long, default_value = "output.h264")]
        output: PathBuf,

        /// Max duration in seconds (0 = unlimited)
        #[arg(short = 't', long, default_value_t = 0)]
        duration: u64,
    },

    /// Decode device password from V360 Pro QR share code
    Password {
        /// Base64-encoded QR code content
        qr_data: String,
    },
}

// ── Key selection ───────────────────────────────────────────────────

fn select_key(did: &str, explicit_key: Option<&str>) -> Vec<u8> {
    if let Some(k) = explicit_key {
        return k.as_bytes().to_vec();
    }
    let did_upper = did.to_uppercase();
    if did_upper.starts_with("MATE")
        || did_upper.starts_with("KEEP")
        || did_upper.starts_with("ZSYAS")
        || did_upper.starts_with("MNET")
    {
        b"EEGDFHBLKGJIGEJCECHIFFEKHKNAHBNAHAFJBECFADJELOLDDPAKCHOEGCLGJPLDACMCKODGOGMNBHCCJDMH"
            .to_vec()
    } else if did_upper.starts_with("BFEP")
        || did_upper.starts_with("CFET")
        || did_upper.starts_with("CFMT")
        || did_upper.starts_with("CFCD")
        || did_upper.starts_with("NFET")
    {
        b"EIHGFOBCKIIMGMJCEDHJFAEIGANHHENMHMFABMDDAKJJLHKDDHACDEPBGKLOIOLJAKNAKADOOJNJBMCLJGMC"
            .to_vec()
    } else {
        b"EEGDFHBBKAIEGEJJEPHFFIEAHDNJHKNAGNFLBDCEACJDLJKNDNANCCPKGIKGIJLIAKNAKDDLOJNJBLCKIC"
            .to_vec()
    }
}

// ── Main ────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Rtsp {
            camera,
            port,
            path,
            http_port,
        } => {
            let rtsp_server = rtsp::RtspServer::start(port, &path)?;
            let key = select_key(&camera.did, camera.key.as_deref());
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(run_stream(camera, key, Some(rtsp_server), None, 0, http_port))
        }
        Commands::Dump {
            camera,
            output,
            duration,
        } => {
            let key = select_key(&camera.did, camera.key.as_deref());
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(run_stream(camera, key, None, Some(output), duration, 0))
        }
        Commands::Password { qr_data } => decode_qr_password(&qr_data),
    }
}

// ── QR password decode ──────────────────────────────────────────────

fn decode_qr_password(qr_b64: &str) -> Result<()> {
    use aes::cipher::{BlockDecrypt, KeyInit};
    use aes::Aes128;
    use base64::Engine;

    const DATA_KEY: &[u8; 16] = b"iyy17m8d2ah9care";

    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(qr_b64.trim())
        .context("Invalid base64 input")?;

    if ciphertext.len() % 16 != 0 {
        anyhow::bail!(
            "Ciphertext length {} is not a multiple of 16 (AES block size)",
            ciphertext.len()
        );
    }

    // AES-128-ECB decrypt
    let cipher = Aes128::new(DATA_KEY.into());
    let mut plaintext = ciphertext.clone();
    for block in plaintext.chunks_exact_mut(16) {
        cipher.decrypt_block(aes::Block::from_mut_slice(block));
    }

    // PKCS7 unpad
    let pad_len = *plaintext.last().unwrap_or(&0) as usize;
    if pad_len > 0 && pad_len <= 16 {
        plaintext.truncate(plaintext.len() - pad_len);
    }

    let json_str = String::from_utf8(plaintext).context("Decrypted data is not valid UTF-8")?;

    // Parse JSON and extract fields
    let parsed: serde_json::Value =
        serde_json::from_str(&json_str).context("Decrypted data is not valid JSON")?;

    if let Some(obj) = parsed.as_object() {
        println!("Decoded QR share info:");
        for (k, v) in obj {
            println!("  {}: {}", k, v);
        }
        if let Some(pwd) = obj.get("pwd") {
            println!("\nDevice password: {}", pwd.as_str().unwrap_or(&pwd.to_string()));
        }
        if let Some(did) = obj.get("did") {
            println!("Device ID: {}", did.as_str().unwrap_or(&did.to_string()));
        }
    } else {
        println!("{}", json_str);
    }

    Ok(())
}

// ── Stream loop (shared between rtsp and dump) ──────────────────────

async fn run_stream(
    camera: CameraOpts,
    key: Vec<u8>,
    mut rtsp_server: Option<rtsp::RtspServer>,
    output_path: Option<PathBuf>,
    duration: u64,
    http_port: u16,
) -> Result<()> {
    let mut output_file = match &output_path {
        Some(path) => {
            let f = std::fs::File::create(path)
                .with_context(|| format!("Failed to create {:?}", path))?;
            info!("Writing to {:?}", path);
            Some(f)
        }
        None => None,
    };

    let session = if let Some(addr_str) = &camera.addr {
        let addr: SocketAddr = if addr_str.contains(':') {
            addr_str.parse()?
        } else {
            format!("{}:{}", addr_str, 32108).parse()?
        };
        Session::connect_direct(addr, &camera.did, &key).await?
    } else {
        Session::connect_lan(&camera.did, &key).await?
    };

    info!("Logging in...");
    session.login(&camera.password).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;

    info!("Starting live stream (resolution={})", camera.resolution);
    session.start_live(camera.resolution).await?;

    // Wrap session in shared state for HTTP API + stream loop
    let app_state = Arc::new(http::AppState {
        session,
        start_time: Instant::now(),
        total_frames: tokio::sync::Mutex::new(0),
        total_bytes: tokio::sync::Mutex::new(0),
        resolution: String::new(),
        did: camera.did.clone(),
    });
    // Convenience ref for the stream loop
    let session = &app_state.session;

    // Start HTTP API server
    if http_port > 0 {
        let state = app_state.clone();
        tokio::spawn(async move {
            if let Err(e) = http::start(http_port, state).await {
                error!("HTTP server error: {}", e);
            }
        });
    }

    let start_time = Instant::now();
    let max_duration = if duration > 0 {
        Duration::from_secs(duration)
    } else {
        Duration::from_secs(u64::MAX)
    };

    let mut total_frames: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut video_buf: Vec<u8> = Vec::new();
    let mut got_first_keyframe = false;
    let mut last_alive = Instant::now();
    let mut last_status = Instant::now();

    info!("Streaming... (Ctrl+C to stop)");

    loop {
        if start_time.elapsed() > max_duration {
            info!("Duration limit reached");
            break;
        }

        if last_alive.elapsed() > Duration::from_secs(30) {
            session.send_alive().await?;
            last_alive = Instant::now();
        }

        if last_status.elapsed() > Duration::from_secs(10) {
            let elapsed = start_time.elapsed().as_secs();
            info!(
                "[{}s] frames={}, bytes={} ({:.1} KB/s) vbuf={}",
                elapsed,
                total_frames,
                total_bytes,
                total_bytes as f64 / elapsed.max(1) as f64 / 1024.0,
                video_buf.len(),
            );
            last_status = Instant::now();
        }

        let recv_result = tokio::time::timeout(Duration::from_secs(5), session.recv_data()).await;

        match recv_result {
            Ok(Ok((channel, data))) => match channel {
                CH_CMD => {
                    if let Some((cmd_type, payload)) = parse_ioctrl_cmd(&data) {
                        match cmd_type {
                            IOCTRL_DEV_LOGIN => {
                                if !payload.is_empty() {
                                    if payload[0] == 0 {
                                        info!("Login OK");
                                    } else {
                                        error!("Login failed: result={}", payload[0]);
                                    }
                                }
                            }
                            IOCTRL_LIVE_START_RESP => {
                                if payload.len() >= 16 {
                                    let codec = byteorder::LittleEndian::read_u32(&payload[0..4]);
                                    let w = byteorder::LittleEndian::read_u32(&payload[4..8]);
                                    let h = byteorder::LittleEndian::read_u32(&payload[8..12]);
                                    info!("Stream: codec={} {}x{}", codec, w, h);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                CH_VIDEO => {
                    video_buf.extend_from_slice(&data);

                    loop {
                        if video_buf.len() < 32 {
                            break;
                        }

                        let flag = byteorder::LittleEndian::read_u32(&video_buf[0..4]);
                        if flag != AV_VIDEO_FLAG && flag != AV_AUDIO_FLAG && flag != AV_START_FLAG {
                            let mut found = false;
                            for off in 1..video_buf.len().saturating_sub(3) {
                                let f =
                                    byteorder::LittleEndian::read_u32(&video_buf[off..off + 4]);
                                if f == AV_VIDEO_FLAG || f == AV_AUDIO_FLAG || f == AV_START_FLAG {
                                    warn!("AV resync: skipped {} bytes", off);
                                    video_buf.drain(..off);
                                    found = true;
                                    break;
                                }
                            }
                            if !found {
                                if video_buf.len() > 4 {
                                    video_buf.drain(..video_buf.len() - 4);
                                }
                                break;
                            }
                            continue;
                        }

                        let header = AvFrameHeader::parse(&video_buf).unwrap();
                        let payload_len = header.payload_len as usize;

                        if payload_len == 0 || payload_len > 512 * 1024 {
                            warn!("AV bad payload_len={}, skipping header", payload_len);
                            video_buf.drain(..32);
                            continue;
                        }

                        let frame_size = 32 + payload_len;
                        if video_buf.len() < frame_size {
                            break;
                        }

                        let payload = video_buf[32..frame_size].to_vec();
                        video_buf.drain(..frame_size);

                        if header.is_video() {
                            if !got_first_keyframe {
                                if header.is_keyframe() {
                                    got_first_keyframe = true;
                                    info!(
                                        "First keyframe: codec={} type={} {} bytes",
                                        header.codec_id, header.frame_type, payload_len
                                    );
                                } else {
                                    continue;
                                }
                            }

                            if let Some(ref mut f) = output_file {
                                f.write_all(&payload)?;
                            }
                            if let Some(ref mut srv) = rtsp_server {
                                srv.push_frame(&payload, header.pts)?;
                            }

                            total_frames += 1;
                            total_bytes += payload.len() as u64;
                            // Update shared stats for HTTP API
                            *app_state.total_frames.lock().await = total_frames;
                            *app_state.total_bytes.lock().await = total_bytes;
                        }
                    }

                    if video_buf.len() > 256 * 1024 {
                        warn!(
                            "Video buffer overflow ({}KB), resync",
                            video_buf.len() / 1024
                        );
                        video_buf.clear();
                        got_first_keyframe = false;
                    }
                }
                CH_AUDIO => {
                    debug!("Audio: {} bytes", data.len());
                }
                _ => {}
            },
            Ok(Err(e)) => {
                error!("Session error: {}", e);
                break;
            }
            Err(_) => {
                warn!("No data for 5s, retrying start_live");
                session.start_live(camera.resolution).await?;
            }
        }
    }

    info!("Done: {} frames, {} bytes", total_frames, total_bytes);
    if let Some(srv) = &rtsp_server {
        srv.stop();
    }
    session.close().await?;
    Ok(())
}

