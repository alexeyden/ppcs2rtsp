//! PPCS P2P protocol library for CS2 Network cameras.
//!
//! Provides the transport layer for connecting to cameras that use the
//! proprietary PPCS (CS2 Network) P2P protocol, as found in V360 Pro,
//! CloudBirds, and similar Chinese IP camera apps.
//!
//! # Architecture
//!
//! The API mirrors the original `libPPCS_API.so` C library:
//!
//! - [`Session::connect_lan`] — LAN discovery + P2P handshake (≈ `PPCS_Connect`)
//! - [`Session::connect_direct`] — Direct IP connection (≈ `PPCS_ConnectByServer`)
//! - [`Session::write_channel`] — Send data on a channel (≈ `PPCS_Write`)
//! - [`Session::recv_data`] — Receive data from any channel (≈ `PPCS_Read`)
//! - [`Session::close`] — Close session (≈ `PPCS_Close`)
//!
//! Higher-level IOCTRL commands (login, start_live, PTZ) are provided
//! as convenience methods on [`Session`].

#![allow(dead_code)]

pub mod crypto;
pub mod proto;
mod session;

pub use session::Session;
