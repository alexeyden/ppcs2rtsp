/// PPCS P2P Protocol packet types and framing.
///
/// Wire format for protocol messages:
///   [F1] [type] [len_hi] [len_lo] [payload...]
///
/// Wire format for DRW (Data Reliable Windowed) messages:
///   [F1] [D0] [total_len_hi] [total_len_lo] [D1] [channel] [seq_hi] [seq_lo] [payload...]
///
/// Wire format for DRW ACK:
///   [F1] [D1] [total_len_hi] [total_len_lo] [D1] [channel] [ack_seq pairs...]

use byteorder::{BigEndian, ByteOrder, LittleEndian};

// Protocol message magic byte
pub const PROTO_MAGIC: u8 = 0xF1;
// DRW inner magic byte
pub const DRW_MAGIC: u8 = 0xD1;

// Protocol message types
pub const MSG_HELLO: u8 = 0x00;
pub const MSG_HELLO_ACK: u8 = 0x01;
pub const MSG_DEV_LGN: u8 = 0x0F;
pub const MSG_DEV_LGN_ACK: u8 = 0x10;
pub const MSG_DEV_LGN_CRC: u8 = 0x13;
pub const MSG_DEV_LGN_CRC_ACK: u8 = 0x12;
pub const MSG_P2P_REQ: u8 = 0x20;
pub const MSG_P2P_RDY: u8 = 0x2F;
pub const MSG_LAN_SEARCH: u8 = 0x30;
pub const MSG_PUNCH_PKT: u8 = 0x41;
pub const MSG_ALIVE: u8 = 0xE0;
pub const MSG_ALIVE_ACK: u8 = 0xE1;
pub const MSG_CLOSE: u8 = 0xF0;
pub const MSG_DRW: u8 = 0xD0;
pub const MSG_DRW_ACK: u8 = 0xD1;

// PPCS channel numbers
pub const CH_CMD: u8 = 0;
pub const CH_VIDEO: u8 = 2;
pub const CH_AUDIO: u8 = 3;

// IOCTRL command types (sent over CH_CMD)
pub const IOCTRL_LIVE_START: u32 = 1;
pub const IOCTRL_LIVE_START_RESP: u32 = 2;
pub const IOCTRL_LIVE_STOP: u32 = 3;
pub const IOCTRL_AUDIO_START: u32 = 4;
pub const IOCTRL_AUDIO_STOP: u32 = 5;
pub const IOCTRL_DEV_LOGIN: u32 = 16;
pub const IOCTRL_DEV_LOGOUT: u32 = 17;

// PTZ commands
pub const IOCTRL_PTZ_COMMAND: u32 = 4097;
pub const IOCTRL_SET_PTZ_POS: u32 = 4104;
pub const IOCTRL_ADJUST_PTZ: u32 = 4108;
pub const IOCTRL_GOTO_PTZ_ORIGIN: u32 = 4110;
pub const IOCTRL_GET_PTZ_INFO: u32 = 4112;

// PTZ directions
pub const PTZ_STOP: u8 = 0;
pub const PTZ_UP: u8 = 1;
pub const PTZ_DOWN: u8 = 2;
pub const PTZ_LEFT: u8 = 3;
pub const PTZ_LEFT_UP: u8 = 4;
pub const PTZ_LEFT_DOWN: u8 = 5;
pub const PTZ_RIGHT: u8 = 6;
pub const PTZ_RIGHT_UP: u8 = 7;
pub const PTZ_RIGHT_DOWN: u8 = 8;

// Video mode commands
pub const IOCTRL_SET_VIDEOMODE: u32 = 880;
pub const IOCTRL_GET_VIDEOMODE: u32 = 882;
pub const VIDEO_MODE_NORMAL: u8 = 0;
pub const VIDEO_MODE_FLIP: u8 = 3; // 180° rotation

// AV frame header constants (from AVFrame.java, read as LE integers)
pub const AV_VIDEO_FLAG: u32 = 0x19860FF1; // P2PKIT_VIDEO_FRAME_FLAG = 428216305
pub const AV_AUDIO_FLAG: u32 = 0x19860FF2; // P2PKIT_AUDIO_FRAME_FLAG = 428216306
pub const AV_START_FLAG: u32 = 0x19860518; // P2PKIT_START_FRAME_FLAG = 428213528

pub const VFRAME_H264_I: u32 = 1;
pub const VFRAME_H264_P: u32 = 2;
pub const VFRAME_H264_B: u32 = 3;
pub const VFRAME_H265_I: u32 = 17;
pub const VFRAME_H265_P: u32 = 18;
pub const VFRAME_H265_B: u32 = 19;

pub const CODEC_H264: u32 = 3;
pub const CODEC_H265: u32 = 5;
pub const CODEC_G711A: u32 = 82;

/// Build a protocol frame: [F1] [type] [len_be16] [payload...]
pub fn build_proto_frame(msg_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.push(PROTO_MAGIC);
    buf.push(msg_type);
    let len = payload.len() as u16;
    buf.push((len >> 8) as u8);
    buf.push((len & 0xFF) as u8);
    buf.extend_from_slice(payload);
    buf
}

/// Parse a protocol frame header. Returns (msg_type, payload_len) or None.
pub fn parse_proto_header(data: &[u8]) -> Option<(u8, u16)> {
    if data.len() < 4 || data[0] != PROTO_MAGIC {
        return None;
    }
    let msg_type = data[1];
    let payload_len = BigEndian::read_u16(&data[2..4]);
    Some((msg_type, payload_len))
}

/// Build a LAN search broadcast packet (no payload).
pub fn build_lan_search() -> Vec<u8> {
    build_proto_frame(MSG_LAN_SEARCH, &[])
}

/// Build a Hello packet (no payload).
pub fn build_hello() -> Vec<u8> {
    build_proto_frame(MSG_HELLO, &[])
}

/// Build an Alive (keepalive) packet.
pub fn build_alive() -> Vec<u8> {
    build_proto_frame(MSG_ALIVE, &[])
}

/// Build a Close packet.
pub fn build_close() -> Vec<u8> {
    build_proto_frame(MSG_CLOSE, &[])
}

/// DevLgn payload (0x28 = 40 bytes):
///   [0..7]   source DID (7 bytes + null)
///   [8..11]  session ID (BE)
///   [12..19] dest DID (7 bytes + null)
///   [20]     mode
///   [21..23] local IP (3 bytes, network order)
///   [24..25] local port (BE)
///   [26..27] remote port (BE)
///   [28..31] remote IP (BE)
///   [32..39] reserved
pub fn build_dev_lgn_payload(
    src_did: &[u8],
    session_id: u32,
    dst_did: &[u8],
    mode: u8,
    local_ip: &[u8; 4],
    local_port: u16,
) -> [u8; 0x28] {
    let mut buf = [0u8; 0x28];
    let src_len = src_did.len().min(7);
    buf[..src_len].copy_from_slice(&src_did[..src_len]);
    BigEndian::write_u32(&mut buf[8..12], session_id);
    let dst_len = dst_did.len().min(7);
    buf[12..12 + dst_len].copy_from_slice(&dst_did[..dst_len]);
    buf[0x14] = mode;
    buf[0x15] = local_ip[0];
    buf[0x16] = local_ip[1];
    buf[0x17] = local_ip[2];
    BigEndian::write_u16(&mut buf[0x18..0x1a], local_port);
    // remote port and IP left as 0 for now
    buf
}

/// Build a CRC-encrypted DevLgn packet (type 0x13).
pub fn build_dev_lgn_crc(payload_0x28: &[u8; 0x28], key: &[u8]) -> Vec<u8> {
    let encrypted = crate::crypto::crc_encrypt(payload_0x28, key);
    // encrypted is 0x28 + 4 = 0x2C bytes
    build_proto_frame(MSG_DEV_LGN_CRC, &encrypted)
}

/// Build a DRW data packet.
/// Wire: [F1][D0][total_len_be16] [D1][ch][seq_be16] [payload...]
pub fn build_drw(channel: u8, seq: u16, payload: &[u8]) -> Vec<u8> {
    let inner_len = 4 + payload.len(); // DRW header (4) + payload
    let mut buf = Vec::with_capacity(4 + inner_len);
    // Outer proto header
    buf.push(PROTO_MAGIC);
    buf.push(MSG_DRW);
    let total = inner_len as u16;
    buf.push((total >> 8) as u8);
    buf.push((total & 0xFF) as u8);
    // DRW inner header
    buf.push(DRW_MAGIC);
    buf.push(channel);
    buf.push((seq >> 8) as u8);
    buf.push((seq & 0xFF) as u8);
    // Payload
    buf.extend_from_slice(payload);
    buf
}

/// Parse a DRW header from the inner payload (after proto header).
/// Returns (channel, seq, payload_offset) or None.
pub fn parse_drw_header(inner: &[u8]) -> Option<(u8, u16, usize)> {
    if inner.len() < 4 || inner[0] != DRW_MAGIC {
        return None;
    }
    let channel = inner[1];
    let seq = BigEndian::read_u16(&inner[2..4]);
    Some((channel, seq, 4))
}

/// Build a DRW ACK packet.
/// The ACK contains sequence numbers as big-endian u16 pairs.
pub fn build_drw_ack(channel: u8, ack_seqs: &[u16]) -> Vec<u8> {
    let ack_data_len = ack_seqs.len() * 2;
    let inner_len = 4 + ack_data_len;
    let mut buf = Vec::with_capacity(4 + inner_len);
    // Outer proto header
    buf.push(PROTO_MAGIC);
    buf.push(MSG_DRW_ACK);
    let total = inner_len as u16;
    buf.push((total >> 8) as u8);
    buf.push((total & 0xFF) as u8);
    // DRW ACK inner header
    buf.push(DRW_MAGIC);
    buf.push(channel);
    let count = ack_seqs.len() as u16;
    buf.push((count >> 8) as u8);
    buf.push((count & 0xFF) as u8);
    // ACK sequence numbers
    for &seq in ack_seqs {
        buf.push((seq >> 8) as u8);
        buf.push((seq & 0xFF) as u8);
    }
    buf
}

/// IOCTRL command header (24 bytes) for the command channel.
/// Format (little-endian):
///   [0..3]   magic: 0x76988918
///   [4..7]   payload_len
///   [8..11]  command_type
///   [12..23] reserved (zeros)
pub const CMD_MAGIC: u32 = 0x76768888; // CmdChannel.DataHand = 1987479688

pub fn build_ioctrl_cmd(cmd_type: u32, payload: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 24 + payload.len()];
    LittleEndian::write_u32(&mut buf[0..4], CMD_MAGIC);
    LittleEndian::write_u32(&mut buf[4..8], payload.len() as u32);
    LittleEndian::write_u32(&mut buf[8..12], cmd_type);
    // bytes 12..24 are reserved (zeros)
    buf[24..].copy_from_slice(payload);
    buf
}

/// Parse IOCTRL command header.
/// Returns (cmd_type, payload) or None.
pub fn parse_ioctrl_cmd(data: &[u8]) -> Option<(u32, &[u8])> {
    if data.len() < 24 {
        return None;
    }
    let magic = LittleEndian::read_u32(&data[0..4]);
    if magic != CMD_MAGIC {
        return None;
    }
    let payload_len = LittleEndian::read_u32(&data[4..8]) as usize;
    let cmd_type = LittleEndian::read_u32(&data[8..12]);
    let payload_end = (24 + payload_len).min(data.len());
    Some((cmd_type, &data[24..payload_end]))
}

/// Build IOCTRL login command payload (72 bytes).
/// password: up to 64 bytes, zero-padded.
/// byte 64: is_shared (0 or 1)
/// bytes 68..72: user_id (LE u32)
pub fn build_login_payload(password: &[u8], user_id: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 72];
    let pwd_len = password.len().min(64);
    buf[..pwd_len].copy_from_slice(&password[..pwd_len]);
    // byte 64: is_shared = 0 (not shared)
    LittleEndian::write_u32(&mut buf[68..72], user_id);
    buf
}

/// Build start-live command payload (20 bytes).
/// stream_type: 0=video, 1=audio, 2=all
/// resolution: 1=high, 2=mid, 3=low
/// sub_channel: which sub-stream
/// Build start-live payload (20 bytes, LE).
/// Layout matches Java createBuffer(resolution, streamType, subChannel, pwd):
///   [0..4]  resolution: 1=HIGH, 2=MIDDLE, 3=LOW
///   [4..8]  stream_type: 0=video, 1=audio, 2=all
///   [8..12] sub_channel: 0 (default)
pub fn build_start_live_payload(resolution: u32, stream_type: u32, sub_channel: u32) -> Vec<u8> {
    let mut buf = vec![0u8; 20];
    LittleEndian::write_u32(&mut buf[0..4], resolution);
    LittleEndian::write_u32(&mut buf[4..8], stream_type);
    LittleEndian::write_u32(&mut buf[8..12], sub_channel);
    buf
}

/// AV frame header (32 bytes, little-endian).
#[derive(Debug, Clone)]
pub struct AvFrameHeader {
    pub flag: u32,
    pub payload_len: u32,
    pub pts: u32,
    pub frame_type: u32,
    pub frame_count: u32,
    pub online_num: u32,
    pub codec_id: u32,
    pub reserved: [u8; 4],
}

impl AvFrameHeader {
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() < 32 {
            return None;
        }
        Some(Self {
            flag: LittleEndian::read_u32(&data[0..4]),
            payload_len: LittleEndian::read_u32(&data[4..8]),
            pts: LittleEndian::read_u32(&data[8..12]),
            frame_type: LittleEndian::read_u32(&data[12..16]),
            frame_count: LittleEndian::read_u32(&data[16..20]),
            online_num: LittleEndian::read_u32(&data[20..24]),
            codec_id: LittleEndian::read_u32(&data[24..28]),
            reserved: [data[28], data[29], data[30], data[31]],
        })
    }

    pub fn is_video(&self) -> bool {
        self.flag == AV_VIDEO_FLAG || self.flag == AV_START_FLAG
    }

    pub fn is_audio(&self) -> bool {
        self.flag == AV_AUDIO_FLAG
    }

    pub fn is_h264(&self) -> bool {
        self.codec_id == CODEC_H264
    }

    pub fn is_h265(&self) -> bool {
        self.codec_id == CODEC_H265
    }

    pub fn is_keyframe(&self) -> bool {
        self.frame_type == VFRAME_H264_I || self.frame_type == VFRAME_H265_I
    }
}
