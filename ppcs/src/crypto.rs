/// CRC S-box (8x8 = 64 bytes), extracted from libPPCS_API.so
/// Indexed as: sbox[(row & 7) * 8 + (col & 7)]
const CRC_SBOX: [u8; 64] = [
    0,   0,   0,   0,  73,  89,  67,  61,
  181, 191, 109, 163,  71,  83,  79,  97,
  101, 227, 113, 233, 103, 127,   2,   3,
   11, 173, 179, 137,  43,  47,  53, 193,
  107, 139, 149, 151,  17, 229, 167,  13,
  239, 241,   5,   7, 131, 251, 157,  59,
  197, 199,  19,  23,  29,  31,  37,  41,
  211, 223,   0,   0,   0, 149, 229,  97,
];

/// XOR lookup table (256 bytes), extracted from libPPCS_API.so
const XOR_TABLE: [u8; 256] = [
    151, 131,  13, 167, 241, 211,   5, 149, 139, 223,  19, 109, 239,   7,  97,  13,
    109, 127, 103,  23,  43, 193, 181,  19,  11, 223, 139,  73,  59, 127,   7, 211,
      2, 109,  47,  19, 197, 109,  61, 251,  13,  11,  41, 233,  79, 137,  47, 227,
    233,  13, 131, 109, 229,   7,  83, 139,  37, 149,  71,  31,  41, 124, 156, 232,
     74,  19, 222, 220, 178,  47,  33,  35, 228,  48, 123,  61, 140, 188,  11,  39,
     12,  60, 247, 154, 231,   8, 113, 150,   0, 151, 133, 239, 193,  31, 196, 219,
    161, 194, 235, 217,   1, 250, 186,  59,   5, 184,  21, 135, 131,  40, 114, 209,
    139,  90, 214, 218, 147,  88, 254, 170, 204, 110,  27, 240, 163, 136, 171,  67,
    192,  13, 181,  69,  56,  79,  80,  34, 102,  32, 127,   7,  91,  20, 152,  29,
    155, 167,  42, 185, 168, 203, 241, 252,  73,  71,   6,  62, 177,  14,   4,  58,
    148,  94, 238,  84,  17,  52, 221,  77, 249, 236, 199, 201, 227, 120,  26, 111,
    112, 107, 164, 189, 169,  93, 213, 248, 229, 187,  38, 175,  66,  55, 216, 225,
      2,  10, 174,  95,  28, 197, 115,   9,  78, 105,  36, 144, 109,  18, 179,  25,
    173, 116, 138,  41,  64, 245,  45, 190, 165,  89, 224, 244, 121, 210,  75, 206,
    137, 130,  72, 132,  37, 198, 145,  43, 162, 251, 143, 233, 166, 176, 158,  63,
    101, 246,   3,  49,  46, 172,  15, 149,  44,  92, 237,  57, 183,  51, 108,  86,
];

/// Extended XOR table (64 extra bytes for state+byte offset lookups)
const XOR_TABLE_EXT: [u8; 64] = [
    126, 180, 160, 253, 122, 129,  83,  81, 134, 141, 159, 119, 255, 106, 128, 223,
    226, 191,  16, 215, 117, 100,  87, 118, 243,  85, 205, 208, 200,  24, 230,  54,
     65,  98, 207, 153, 242,  50,  76, 103,  96,  97, 146, 202, 211, 234,  99, 125,
     22, 182, 142, 212, 104,  53, 195,  82, 157,  70,  68,  30,  23,  37, 115,  47,
];

fn sbox_lookup(row: u8, col: u8) -> u8 {
    CRC_SBOX[((row & 7) as usize) * 8 + (col & 7) as usize]
}

fn xor_table_lookup(idx: u16) -> u8 {
    let idx = idx as usize;
    if idx < 256 {
        XOR_TABLE[idx]
    } else if idx < 320 {
        XOR_TABLE_EXT[idx - 256]
    } else {
        // Wrap around for out-of-range accesses
        XOR_TABLE[idx & 0xFF]
    }
}

/// Derive CRC state (x9, x10, x11, x12) from key bytes.
/// Returns (x9, x10, x11, x12) - the four state variables.
fn crc_derive_state(key: &[u8]) -> (u8, u8, u8, u8) {
    let mut x9: u8 = 7;
    let mut x10: u8 = 5;
    let mut x11: u8 = 3;
    let mut x12: u8 = 1;

    for &k in key {
        let b = k as u32;
        let old_x9 = x9 as u32;
        let old_x10 = x10 as u32;
        let old_x11 = x11 as u32;
        let old_x12 = x12 as u32;

        x12 = sbox_lookup(
            ((b.wrapping_rem(old_x12.max(1)) + old_x11) & 7) as u8,
            ((old_x10.wrapping_rem(old_x9.max(1)) + b) & 7) as u8,
        );
        x11 = sbox_lookup(
            ((b.wrapping_rem(old_x11.max(1)) + old_x10) & 7) as u8,
            ((old_x9.wrapping_rem(old_x12.max(1)) + b) & 7) as u8,
        );
        x10 = sbox_lookup(
            ((b.wrapping_rem(old_x10.max(1)) + old_x9) & 7) as u8,
            ((old_x12.wrapping_rem(old_x11.max(1)) + b) & 7) as u8,
        );
        x9 = sbox_lookup(
            ((b.wrapping_rem(old_x9.max(1)) + old_x12) & 7) as u8,
            ((old_x11.wrapping_rem(old_x10.max(1)) + b) & 7) as u8,
        );
    }

    (x9, x10, x11, x12)
}

/// Advance CRC state given an input byte.
fn crc_advance_state(x9: &mut u8, x10: &mut u8, x11: &mut u8, x12: &mut u8, b: u8) {
    let bv = b as u32;
    let old_x9 = *x9 as u32;
    let old_x10 = *x10 as u32;
    let old_x11 = *x11 as u32;
    let old_x12 = *x12 as u32;

    *x12 = sbox_lookup(
        ((bv.wrapping_rem(old_x12.max(1)) + old_x11) & 7) as u8,
        ((old_x10.wrapping_rem(old_x9.max(1)) + bv) & 7) as u8,
    );
    *x11 = sbox_lookup(
        ((bv.wrapping_rem(old_x11.max(1)) + old_x10) & 7) as u8,
        ((old_x9.wrapping_rem(old_x12.max(1)) + bv) & 7) as u8,
    );
    *x10 = sbox_lookup(
        ((bv.wrapping_rem(old_x10.max(1)) + old_x9) & 7) as u8,
        ((old_x12.wrapping_rem(old_x11.max(1)) + bv) & 7) as u8,
    );
    *x9 = sbox_lookup(
        ((bv.wrapping_rem(old_x9.max(1)) + old_x12) & 7) as u8,
        ((old_x11.wrapping_rem(old_x10.max(1)) + bv) & 7) as u8,
    );
}

/// CRC encrypt: input_len bytes → output_len = input_len + 4 bytes (with CRC trailer).
pub fn crc_encrypt(input: &[u8], key: &[u8]) -> Vec<u8> {
    let (mut x9, mut x10, mut x11, mut x12) = crc_derive_state(key);
    let mut output = Vec::with_capacity(input.len() + 4);

    // Encrypt each input byte
    for &b in input {
        let keystream = x11 ^ x12 ^ x10 ^ x9;
        let cipher_byte = keystream ^ b;
        output.push(cipher_byte);
        crc_advance_state(&mut x9, &mut x10, &mut x11, &mut x12, cipher_byte);
    }

    // Append 4 CRC marker bytes (each is keystream ^ 0x43)
    for _ in 0..4 {
        let keystream = x12 ^ x11 ^ x10 ^ x9;
        let marker = keystream ^ 0x43;
        output.push(marker);
        crc_advance_state(&mut x9, &mut x10, &mut x11, &mut x12, marker);
    }

    output
}

/// CRC decrypt: input contains ciphertext + 4 CRC bytes.
/// Returns decrypted plaintext, or None if CRC verification fails.
pub fn crc_decrypt(input: &[u8], key: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 4 {
        return None;
    }

    let (mut x9, mut x10, mut x11, mut x12) = crc_derive_state(key);
    let mut output = Vec::with_capacity(input.len());

    // Decrypt all bytes (including CRC markers)
    for &cipher_byte in input {
        let keystream = x11 ^ x12 ^ x10 ^ x9;
        output.push(keystream ^ cipher_byte);
        crc_advance_state(&mut x9, &mut x10, &mut x11, &mut x12, cipher_byte);
    }

    // Verify last 4 bytes are all 0x43
    let plain_len = output.len() - 4;
    for i in 0..4 {
        if output[plain_len + i] != 0x43 {
            return None;
        }
    }

    output.truncate(plain_len);
    Some(output)
}

/// XOR proprietary encrypt.
pub fn xor_encrypt(input: &[u8], key: &[u8], output: &mut [u8]) {
    if key.is_empty() || key[0] == 0 {
        output[..input.len()].copy_from_slice(input);
        return;
    }

    // Derive 4-byte state from key
    let key_len = key.len().min(20);
    let mut sum: u8 = 0;
    let mut diff: u8 = 0;
    let mut div: u8 = 0;
    let mut xor_acc: u8 = 0;
    for &k in &key[..key_len] {
        sum = sum.wrapping_add(k);
        diff = diff.wrapping_sub(k);
        div = div.wrapping_add(k / 3);
        xor_acc ^= k;
    }
    let state: [u8; 4] = [sum, diff, div, xor_acc];

    // First byte
    let mut prev = xor_table_lookup(sum as u16) ^ input[0];
    output[0] = prev;

    // Subsequent bytes
    for i in 1..input.len() {
        let idx = state[(prev & 3) as usize] as u16 + prev as u16;
        prev = xor_table_lookup(idx) ^ input[i];
        output[i] = prev;
    }
}

/// XOR proprietary decrypt.
pub fn xor_decrypt(input: &[u8], key: &[u8], output: &mut [u8]) {
    if key.is_empty() || key[0] == 0 {
        output[..input.len()].copy_from_slice(input);
        return;
    }

    let key_len = key.len().min(20);
    let mut sum: u8 = 0;
    let mut diff: u8 = 0;
    let mut div: u8 = 0;
    let mut xor_acc: u8 = 0;
    for &k in &key[..key_len] {
        sum = sum.wrapping_add(k);
        diff = diff.wrapping_sub(k);
        div = div.wrapping_add(k / 3);
        xor_acc ^= k;
    }
    let state: [u8; 4] = [sum, diff, div, xor_acc];

    // First byte
    output[0] = xor_table_lookup(sum as u16) ^ input[0];

    // Subsequent bytes: use ciphertext[i-1] for the state lookup
    for i in 1..input.len() {
        let prev_cipher = input[i - 1];
        let idx = state[(prev_cipher & 3) as usize] as u16 + prev_cipher as u16;
        output[i] = xor_table_lookup(idx) ^ input[i];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_roundtrip() {
        let key = b"testkey";
        let plaintext = b"Hello, PPCS world!";
        let encrypted = crc_encrypt(plaintext, key);
        assert_eq!(encrypted.len(), plaintext.len() + 4);
        let decrypted = crc_decrypt(&encrypted, key).expect("CRC verification failed");
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn crc_roundtrip_empty_key() {
        let key = b"";
        let plaintext = b"test data";
        let encrypted = crc_encrypt(plaintext, key);
        let decrypted = crc_decrypt(&encrypted, key).expect("CRC verification failed");
        assert_eq!(&decrypted, plaintext);
    }

    #[test]
    fn xor_roundtrip() {
        let key = b"mykey";
        let plaintext = b"Hello, XOR!";
        let mut encrypted = vec![0u8; plaintext.len()];
        let mut decrypted = vec![0u8; plaintext.len()];
        xor_encrypt(plaintext, key, &mut encrypted);
        xor_decrypt(&encrypted, key, &mut decrypted);
        assert_eq!(&decrypted[..], plaintext);
    }
}
