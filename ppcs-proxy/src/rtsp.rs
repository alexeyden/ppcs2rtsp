/// RTSP server for pre-encoded H.264 byte-stream.

use std::sync::{Arc, Mutex};
use std::sync::mpsc as std_mpsc;

use anyhow::Result;
use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;
use gstreamer_rtsp_server as gst_rtsp;
use gstreamer_rtsp_server::prelude::*;
use log::{debug, info};

const FRAME_DUR_NS: u64 = 40_000_000;

pub struct RtspServer {
    /// Non-blocking sender: main loop pushes (data, camera_pts_ms) here.
    /// A dedicated feeder thread drains it into GStreamer.
    tx: std_mpsc::SyncSender<(Vec<u8>, u32)>,
}

impl RtspServer {
    pub fn start(port: u16, path: &str) -> Result<Self> {
        // Bounded channel — if full, try_send drops (never blocks caller)
        let (tx, rx) = std_mpsc::sync_channel::<(Vec<u8>, u32)>(256);

        let path_owned = path.to_string();
        std::thread::spawn(move || {
            if let Err(e) = run_gst_thread(port, &path_owned, rx) {
                log::error!("GStreamer thread failed: {}", e);
            }
        });

        std::thread::sleep(std::time::Duration::from_millis(200));
        info!("RTSP server started on rtsp://0.0.0.0:{}{}", port, path);

        Ok(Self { tx })
    }

    /// Push frame with camera PTS. NEVER blocks — drops if queue full.
    pub fn push_frame(&mut self, data: &[u8], camera_pts_ms: u32) -> Result<()> {
        let _ = self.tx.try_send((data.to_vec(), camera_pts_ms));
        Ok(())
    }

    pub fn stop(&self) {}
}

fn run_gst_thread(
    port: u16,
    path: &str,
    rx: std_mpsc::Receiver<(Vec<u8>, u32)>,
) -> Result<()> {
    gst::init()?;

    let ctx = glib::MainContext::default();
    let _owner = ctx
        .acquire()
        .map_err(|_| anyhow::anyhow!("Failed to acquire GLib main context"))?;

    let server = gst_rtsp::RTSPServer::new();
    server.set_service(&port.to_string());

    let mounts = server.mount_points().expect("no mount points");
    let factory = gst_rtsp::RTSPMediaFactory::new();

    factory.set_launch(
        "( appsrc name=src is-live=true block=false format=time \
           caps=video/x-h264,stream-format=byte-stream,alignment=au \
           ! queue leaky=downstream max-size-buffers=60 max-size-time=0 max-size-bytes=0 \
           ! h264parse config-interval=-1 \
           ! rtph264pay name=pay0 pt=96 config-interval=-1 )",
    );
    factory.set_shared(true);
    factory.set_latency(0);

    let appsrc_slot: Arc<Mutex<Option<gst_app::AppSrc>>> = Arc::new(Mutex::new(None));
    let slot_clone = appsrc_slot.clone();

    factory.connect_media_configure(move |_factory, media| {
        let element = media.element();
        let bin = element.downcast_ref::<gst::Bin>().expect("not a Bin");
        let appsrc = bin
            .by_name("src")
            .expect("no src element")
            .downcast::<gst_app::AppSrc>()
            .expect("not AppSrc");
        appsrc.set_stream_type(gst_app::AppStreamType::Stream);
        appsrc.set_max_bytes(4 * 1024 * 1024);
        *slot_clone.lock().unwrap() = Some(appsrc);
        debug!("RTSP pipeline configured for client");
    });

    mounts.add_factory(path, factory);

    let main_loop = glib::MainLoop::new(None, false);
    let _id = server.attach(None)?;

    // Feeder thread: drains the channel into appsrc.
    // This runs independently — if push_buffer blocks, only this thread stalls,
    // not the main async loop.
    let ml_quit = main_loop.clone();
    std::thread::spawn(move || {
        let mut base_pts: Option<u32> = None;
        let mut last_pts: u64 = 0;
        // Prebuffer: accumulate frames until a client connects
        let mut prebuf: Vec<(Vec<u8>, u32)> = Vec::new();

        while let Ok((data, cam_pts)) = rx.recv() {
            let mut appsrc = {
                let guard = appsrc_slot.lock().unwrap();
                guard.clone()
            };

            if let Some(ref src) = appsrc {
                // Flush prebuf on first client connect
                if !prebuf.is_empty() {
                    debug!("Flushing {} prebuffered frames", prebuf.len());
                    for (pdata, ppts) in prebuf.drain(..) {
                        let pts_ns = compute_pts(ppts, &mut base_pts, &mut last_pts);
                        let _ = push_buffer(src, &pdata, pts_ns);
                    }
                }
                let pts_ns = compute_pts(cam_pts, &mut base_pts, &mut last_pts);
                if push_buffer(src, &data, pts_ns).is_err() {
                    // Client disconnected — reset to prebuffer mode
                    // so the next client can connect fresh
                    info!("RTSP client disconnected, waiting for new client");
                    appsrc = None;
                    base_pts = None;
                    last_pts = 0;
                    *appsrc_slot.lock().unwrap() = None;
                }
            } else {
                // No client yet — prebuffer
                if prebuf.len() > 128 {
                    prebuf.remove(0);
                }
                prebuf.push((data, cam_pts));
            }
        }
        // Only quit main loop if the camera feed channel closed
        ml_quit.quit();
    });

    info!("GStreamer RTSP main loop starting");
    main_loop.run();
    Ok(())
}

fn compute_pts(cam_pts_ms: u32, base: &mut Option<u32>, last: &mut u64) -> u64 {
    let b = *base.get_or_insert(cam_pts_ms);
    let rel_ms = cam_pts_ms.wrapping_sub(b) as u64;
    let mut pts_ns = rel_ms * 1_000_000;
    if pts_ns <= *last && *last > 0 {
        pts_ns = *last + 1_000_000;
    }
    *last = pts_ns;
    pts_ns
}

fn push_buffer(appsrc: &gst_app::AppSrc, data: &[u8], pts_ns: u64) -> Result<(), ()> {
    let mut buffer = gst::Buffer::with_size(data.len()).unwrap();
    {
        let buf = buffer.get_mut().unwrap();
        buf.set_pts(gst::ClockTime::from_nseconds(pts_ns));
        buf.set_dts(gst::ClockTime::from_nseconds(pts_ns));
        buf.set_duration(gst::ClockTime::from_nseconds(FRAME_DUR_NS));
        let mut map = buf.map_writable().unwrap();
        map.copy_from_slice(data);
    }
    appsrc.push_buffer(buffer).map(|_| ()).map_err(|_| ())
}
