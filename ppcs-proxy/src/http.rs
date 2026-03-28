/// HTTP API server for PTZ control and status.
///
/// Endpoints:
///   GET  /api/status          — session + stream statistics
///   POST /api/ptz/move        — move PTZ: {"direction": "up", "speed": 4}
///   POST /api/ptz/stop        — stop PTZ movement
///   POST /api/ptz/home        — return to home position
///   POST /api/ptz/goto        — absolute position: {"x": 100, "y": 50}

use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Json;
use axum::routing::{get, post};
use axum::Router;
use log::info;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use ppcs::proto::*;
use ppcs::Session;

// ── Shared state ────────────────────────────────────────────────────

pub struct AppState {
    pub session: Session,
    pub start_time: Instant,
    pub total_frames: Mutex<u64>,
    pub total_bytes: Mutex<u64>,
    pub resolution: String,
    pub did: String,
}

// ── Response types ──────────────────────────────────────────────────

#[derive(Serialize)]
struct StatusResponse {
    did: String,
    resolution: String,
    uptime_secs: u64,
    total_frames: u64,
    total_bytes: u64,
    fps: f64,
    bitrate_kbps: f64,
}

#[derive(Serialize)]
struct OkResponse {
    ok: bool,
}

#[derive(Serialize)]
struct ErrorResponse {
    ok: bool,
    error: String,
}

// ── Request types ───────────────────────────────────────────────────

#[derive(Deserialize)]
struct PtzMoveRequest {
    direction: String,
    #[serde(default = "default_speed")]
    speed: u8,
    /// Duration in ms to move before auto-stop (0 = no auto-stop)
    #[serde(default = "default_duration")]
    duration_ms: u64,
}

fn default_speed() -> u8 {
    4
}
fn default_duration() -> u64 {
    500
}

#[derive(Deserialize)]
struct PtzGotoRequest {
    x: i16,
    y: i16,
}

// ── Handlers ────────────────────────────────────────────────────────

async fn get_status(State(state): State<Arc<AppState>>) -> Json<StatusResponse> {
    let uptime = state.start_time.elapsed().as_secs();
    let frames = *state.total_frames.lock().await;
    let bytes = *state.total_bytes.lock().await;
    let fps = if uptime > 0 {
        frames as f64 / uptime as f64
    } else {
        0.0
    };
    let bitrate = if uptime > 0 {
        bytes as f64 * 8.0 / uptime as f64 / 1000.0
    } else {
        0.0
    };

    Json(StatusResponse {
        did: state.did.clone(),
        resolution: state.resolution.clone(),
        uptime_secs: uptime,
        total_frames: frames,
        total_bytes: bytes,
        fps,
        bitrate_kbps: bitrate,
    })
}

async fn ptz_move(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PtzMoveRequest>,
) -> Result<Json<OkResponse>, (StatusCode, Json<ErrorResponse>)> {
    let direction = match req.direction.to_lowercase().as_str() {
        "up" => PTZ_UP,
        "down" => PTZ_DOWN,
        "left" => PTZ_LEFT,
        "right" => PTZ_RIGHT,
        "left_up" | "leftup" => PTZ_LEFT_UP,
        "left_down" | "leftdown" => PTZ_LEFT_DOWN,
        "right_up" | "rightup" => PTZ_RIGHT_UP,
        "right_down" | "rightdown" => PTZ_RIGHT_DOWN,
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    ok: false,
                    error: format!("Unknown direction: {}", other),
                }),
            ));
        }
    };

    let speed = req.speed.min(8).max(1);

    state
        .session
        .ptz_move(direction, speed)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    ok: false,
                    error: e.to_string(),
                }),
            )
        })?;

    // Auto-stop after duration
    if req.duration_ms > 0 {
        let session = &state.session;
        tokio::time::sleep(std::time::Duration::from_millis(req.duration_ms)).await;
        let _ = session.ptz_move(PTZ_STOP, 0).await;
    }

    Ok(Json(OkResponse { ok: true }))
}

async fn ptz_stop(
    State(state): State<Arc<AppState>>,
) -> Result<Json<OkResponse>, (StatusCode, Json<ErrorResponse>)> {
    state
        .session
        .ptz_move(PTZ_STOP, 0)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    ok: false,
                    error: e.to_string(),
                }),
            )
        })?;

    Ok(Json(OkResponse { ok: true }))
}

async fn ptz_home(
    State(state): State<Arc<AppState>>,
) -> Result<Json<OkResponse>, (StatusCode, Json<ErrorResponse>)> {
    state.session.ptz_home().await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                ok: false,
                error: e.to_string(),
            }),
        )
    })?;

    Ok(Json(OkResponse { ok: true }))
}

async fn ptz_goto(
    State(state): State<Arc<AppState>>,
    Json(req): Json<PtzGotoRequest>,
) -> Result<Json<OkResponse>, (StatusCode, Json<ErrorResponse>)> {
    state
        .session
        .ptz_set_pos(0, req.x, req.y)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ErrorResponse {
                    ok: false,
                    error: e.to_string(),
                }),
            )
        })?;

    Ok(Json(OkResponse { ok: true }))
}

// ── Video mode ──────────────────────────────────────────────────────

#[derive(Deserialize)]
struct VideoModeRequest {
    /// "normal" or "flip" (180° rotation)
    mode: String,
}

async fn set_video_mode(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VideoModeRequest>,
) -> Result<Json<OkResponse>, (StatusCode, Json<ErrorResponse>)> {
    let mode = match req.mode.to_lowercase().as_str() {
        "normal" | "0" => VIDEO_MODE_NORMAL,
        "flip" | "180" | "invert" | "3" => VIDEO_MODE_FLIP,
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    ok: false,
                    error: format!("Unknown mode: '{}'. Use: normal or flip", other),
                }),
            ));
        }
    };

    state.session.set_video_mode(mode).await.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                ok: false,
                error: e.to_string(),
            }),
        )
    })?;

    Ok(Json(OkResponse { ok: true }))
}

// ── Server setup ────────────────────────────────────────────────────

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/status", get(get_status))
        .route("/api/ptz/move", post(ptz_move))
        .route("/api/ptz/stop", post(ptz_stop))
        .route("/api/ptz/home", post(ptz_home))
        .route("/api/ptz/goto", post(ptz_goto))
        .route("/api/video/mode", post(set_video_mode))
        .with_state(state)
}

pub async fn start(port: u16, state: Arc<AppState>) -> anyhow::Result<()> {
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(format!("0.0.0.0:{}", port)).await?;
    info!("HTTP API server at http://0.0.0.0:{}/api/status", port);
    axum::serve(listener, app)
        .await
        .map_err(|e| anyhow::anyhow!("HTTP server error: {}", e))
}
