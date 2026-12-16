//! Zero-dependency `#![no_std]` cryptographic & statistical primitives:
//! - Castagnoli CRC32C (hardware-compatible polynomial `0x82F63B78`)
//! - FIPS 180-4 SHA-256 (for Immutable Merkle Core & `0xNB-Aegis` Exec Gate)
//! - Fixed-point Integer Shannon Entropy (scaled by 1000: 0..=8000 = 0.000..=8.000 bits/byte)
//!   so kernel anti-ransomware detection uses ZERO floating-point registers!

/// Castagnoli CRC32C checksum.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
        }
    }
    !crc
}

/// FIPS 180-4 SHA-256 (pure safe Rust, zero heap allocation).
pub fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let compress = |h: &mut [u32; 8], block: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let mut offset = 0;
    while offset + 64 <= data.len() {
        let mut blk = [0u8; 64];
        blk.copy_from_slice(&data[offset..offset + 64]);
        compress(&mut h, &blk);
        offset += 64;
    }

    let rem = data.len() - offset;
    let mut pad = [0u8; 128];
    pad[..rem].copy_from_slice(&data[offset..]);
    pad[rem] = 0x80;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let total_pad_len = if rem + 9 <= 64 { 64 } else { 128 };
    pad[total_pad_len - 8..total_pad_len].copy_from_slice(&bit_len.to_be_bytes());

    let mut blk1 = [0u8; 64];
    blk1.copy_from_slice(&pad[0..64]);
    compress(&mut h, &blk1);
    if total_pad_len == 128 {
        let mut blk2 = [0u8; 64];
        blk2.copy_from_slice(&pad[64..128]);
        compress(&mut h, &blk2);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Fixed-point log2(x) * 1000 for x >= 1 (zero floating-point ops; safe in kernel Ring-0).
fn log2_milli(x: u32) -> u32 {
    if x <= 1 {
        return 0;
    }
    let msb = 31 - x.leading_zeros();
    // Linear + quadratic interpolation on fractional part in [1.0, 2.0)
    // Shift x so bit 16 represents 1.0 (Q16 fixed point)
    let norm: u32 = if msb >= 16 {
        x >> (msb - 16)
    } else {
        x << (16 - msb)
    };
    let frac = norm.saturating_sub(65536); // 0..65535
    // log2(1 + f) ~= f * (1.442695 - 0.442695 * f) -> accurate within ~0.008 bits
    let f_milli = ((frac as u64) * 1000) >> 16; // 0..1000
    let approx = (f_milli * (1443 - ((443 * f_milli) / 1000))) / 1000;
    msb * 1000 + approx as u32
}

/// Compute Shannon entropy in milli-bits/byte (`0..=8000`, where `7200` = 7.200 bits/byte).
/// Uses pure integer arithmetic (zero FPU/SSE usage inside kernel VFS hot path).
pub fn shannon_entropy_milli(data: &[u8]) -> u32 {
    let n = data.len() as u32;
    if n == 0 {
        return 0;
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let log2_n = log2_milli(n) as u64;
    let mut acc: u64 = 0;
    for &c in &counts {
        if c > 0 {
            let log2_c = log2_milli(c) as u64;
            let diff = log2_n.saturating_sub(log2_c);
            acc += (c as u64) * diff;
        }
    }
    let ent = (acc / (n as u64)) as u32;
    if ent > 8000 { 8000 } else { ent }
}
