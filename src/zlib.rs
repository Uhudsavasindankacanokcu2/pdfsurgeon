//! Clean-room RFC 1950 (zlib) + RFC 1951 (DEFLATE) codec plus PDF stream filters
//! (ASCIIHexDecode, ASCII85Decode, PNG Predictor 10..15) with zero external crates.

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecError(pub String);

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for CodecError {}

pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + b as u32) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

/// Compress bytes into a valid RFC 1950 zlib stream using RFC 1951 fixed-Huffman
/// LZ77 coding (or stored blocks if incompressible) with big-endian Adler-32 trailer.
pub fn zlib_compress(input: &[u8]) -> Vec<u8> {
    let deflated = deflate_fixed_lz77(input);
    let use_stored = deflated.len() > input.len() + (input.len() / 65535 + 1) * 5;
    let mut out = Vec::with_capacity(if use_stored {
        input.len() + 16
    } else {
        deflated.len() + 6
    });
    // CMF = 0x78 (DEFLATE, 32K window), FLG = 0x9C (default compression, FCHECK valid: (0x78*256+0x9C)%31 == 0)
    out.push(0x78);
    out.push(0x9C);
    if use_stored {
        deflate_stored(input, &mut out);
    } else {
        out.extend_from_slice(&deflated);
    }
    let chk = adler32(input);
    out.extend_from_slice(&chk.to_be_bytes());
    out
}

fn deflate_stored(input: &[u8], out: &mut Vec<u8>) {
    if input.is_empty() {
        out.push(0x01); // BFINAL=1, BTYPE=00
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0xFFFFu16.to_le_bytes());
        return;
    }
    let mut offset = 0;
    while offset < input.len() {
        let chunk_len = (input.len() - offset).min(65535);
        let is_final = offset + chunk_len >= input.len();
        out.push(if is_final { 0x01 } else { 0x00 });
        let len_u16 = chunk_len as u16;
        let nlen_u16 = !len_u16;
        out.extend_from_slice(&len_u16.to_le_bytes());
        out.extend_from_slice(&nlen_u16.to_le_bytes());
        out.extend_from_slice(&input[offset..offset + chunk_len]);
        offset += chunk_len;
    }
}

struct BitWriter {
    buf: Vec<u8>,
    cur: u32,
    bits: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            buf: Vec::new(),
            cur: 0,
            bits: 0,
        }
    }

    fn write_bits_lsb(&mut self, val: u32, count: u8) {
        self.cur |= (val & ((1u32 << count) - 1)) << self.bits;
        self.bits += count;
        while self.bits >= 8 {
            self.buf.push((self.cur & 0xFF) as u8);
            self.cur >>= 8;
            self.bits -= 8;
        }
    }

    fn write_bits_msb(&mut self, val: u32, count: u8) {
        for i in (0..count).rev() {
            let bit = (val >> i) & 1;
            self.write_bits_lsb(bit, 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.buf.push((self.cur & 0xFF) as u8);
        }
        self.buf
    }
}

fn write_fixed_litlen(bw: &mut BitWriter, sym: u16) {
    match sym {
        0..=143 => bw.write_bits_msb(0b0011_0000 + (sym as u32), 8),
        144..=255 => bw.write_bits_msb(0b1_1001_0000 + ((sym - 144) as u32), 9),
        256..=279 => bw.write_bits_msb((sym - 256) as u32, 7),
        280..=287 => bw.write_bits_msb(0b1100_0000 + ((sym - 280) as u32), 8),
        _ => {}
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn encode_length(len: usize) -> (u16, u32, u8) {
    for i in (0..LEN_BASE.len()).rev() {
        let base = LEN_BASE[i] as usize;
        if len >= base {
            return (257 + i as u16, (len - base) as u32, LEN_EXTRA[i]);
        }
    }
    (257, 0, 0)
}

fn encode_dist(dist: usize) -> (u32, u32, u8) {
    for i in (0..DIST_BASE.len()).rev() {
        let base = DIST_BASE[i] as usize;
        if dist >= base {
            return (i as u32, (dist - base) as u32, DIST_EXTRA[i]);
        }
    }
    (0, 0, 0)
}

fn deflate_fixed_lz77(input: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new();
    // BFINAL = 1, BTYPE = 01 (fixed Huffman)
    bw.write_bits_lsb(1, 1);
    bw.write_bits_lsb(1, 2);

    let mut head = vec![usize::MAX; 16384];
    let mut pos = 0usize;
    let n = input.len();

    while pos < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= n {
            let h = (((input[pos] as usize) << 10)
                ^ ((input[pos + 1] as usize) << 5)
                ^ (input[pos + 2] as usize))
                & 16383;
            let cand = head[h];
            head[h] = pos;
            if cand != usize::MAX && pos > cand && pos - cand <= 32768 {
                let max_l = (n - pos).min(258);
                let mut l = 0usize;
                while l < max_l && input[cand + l] == input[pos + l] {
                    l += 1;
                }
                if l >= 4 {
                    best_len = l;
                    best_dist = pos - cand;
                }
            }
        }

        if best_len >= 4 {
            let (sym, extra, extra_bits) = encode_length(best_len);
            write_fixed_litlen(&mut bw, sym);
            if extra_bits > 0 {
                bw.write_bits_lsb(extra, extra_bits);
            }
            let (dsym, dextra, dextra_bits) = encode_dist(best_dist);
            bw.write_bits_msb(dsym, 5);
            if dextra_bits > 0 {
                bw.write_bits_lsb(dextra, dextra_bits);
            }
            let end = (pos + best_len).min(n.saturating_sub(2));
            for p in (pos + 1)..end {
                let h = (((input[p] as usize) << 10)
                    ^ ((input[p + 1] as usize) << 5)
                    ^ (input[p + 2] as usize))
                    & 16383;
                head[h] = p;
            }
            pos += best_len;
        } else {
            write_fixed_litlen(&mut bw, input[pos] as u16);
            pos += 1;
        }
    }

    write_fixed_litlen(&mut bw, 256); // End of block
    bw.finish()
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_cnt: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }

    fn ensure(&mut self, n: u8) -> Result<(), CodecError> {
        while self.bit_cnt < n {
            if self.byte_pos >= self.data.len() {
                return Err(CodecError("unexpected EOF in deflate stream".to_string()));
            }
            self.bit_buf |= (self.data[self.byte_pos] as u64) << self.bit_cnt;
            self.byte_pos += 1;
            self.bit_cnt += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, CodecError> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure(n)?;
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_cnt % 8;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }

    fn read_u16_le(&mut self) -> Result<u16, CodecError> {
        self.align_byte();
        let lo = self.read_bits(8)? as u16;
        let hi = self.read_bits(8)? as u16;
        Ok(lo | (hi << 8))
    }

    fn read_bytes(&mut self, count: usize, out: &mut Vec<u8>) -> Result<(), CodecError> {
        self.align_byte();
        for _ in 0..count {
            let b = self.read_bits(8)? as u8;
            out.push(b);
        }
        Ok(())
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    fn from_lengths(lengths: &[u8]) -> Result<Self, CodecError> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len as usize >= 16 {
                return Err(CodecError("invalid huffman code length".to_string()));
            }
            if len > 0 {
                counts[len as usize] += 1;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..16 {
            offsets[bits] = total;
            total += counts[bits];
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[len as usize] as usize;
                symbols[idx] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, CodecError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.read_bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(CodecError("invalid huffman symbol".to_string()))
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree), CodecError> {
    let mut lit_lengths = vec![0u8; 288];
    for b in lit_lengths.iter_mut().take(144) {
        *b = 8;
    }
    for b in lit_lengths.iter_mut().take(256).skip(144) {
        *b = 9;
    }
    for b in lit_lengths.iter_mut().take(280).skip(256) {
        *b = 7;
    }
    for b in lit_lengths.iter_mut().take(288).skip(280) {
        *b = 8;
    }
    let dist_lengths = vec![5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_lengths)?,
        HuffmanTree::from_lengths(&dist_lengths)?,
    ))
}

fn read_dynamic_trees(br: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree), CodecError> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;

    let mut cl_lengths = [0u8; 19];
    for i in 0..hclen {
        cl_lengths[CL_ORDER[i]] = br.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lengths)?;

    let mut lengths = Vec::with_capacity(hlit + hdist);
    while lengths.len() < hlit + hdist {
        let sym = cl_tree.decode(br)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| CodecError("repeat length without previous".to_string()))?;
                let repeat = br.read_bits(2)? as usize + 3;
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = br.read_bits(3)? as usize + 3;
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = br.read_bits(7)? as usize + 11;
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(CodecError("invalid code length symbol".to_string())),
        }
    }
    if lengths.len() > hlit + hdist {
        lengths.truncate(hlit + hdist);
    }
    let lit_tree = HuffmanTree::from_lengths(&lengths[..hlit])?;
    let dist_tree = HuffmanTree::from_lengths(&lengths[hlit..])?;
    Ok((lit_tree, dist_tree))
}

/// Decompress raw RFC 1951 DEFLATE stream.
pub fn inflate_raw(data: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut br = BitReader::new(data);
    let mut out = Vec::new();
    // Guard against zip bombs (64 MiB uncompressed cap)
    const MAX_OUT: usize = 64 * 1024 * 1024;

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                let len = br.read_u16_le()?;
                let nlen = br.read_u16_le()?;
                if len != !nlen {
                    return Err(CodecError("corrupt stored block length".to_string()));
                }
                if out.len() + (len as usize) > MAX_OUT {
                    return Err(CodecError(
                        "decompressed stream exceeds 64 MiB limit".to_string(),
                    ));
                }
                br.read_bytes(len as usize, &mut out)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    read_dynamic_trees(&mut br)?
                };
                loop {
                    let sym = lit_tree.decode(&mut br)?;
                    if sym < 256 {
                        if out.len() >= MAX_OUT {
                            return Err(CodecError(
                                "decompressed stream exceeds 64 MiB limit".to_string(),
                            ));
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else {
                        let lidx = (sym - 257) as usize;
                        if lidx >= LEN_BASE.len() {
                            return Err(CodecError("invalid length symbol".to_string()));
                        }
                        let length =
                            LEN_BASE[lidx] as usize + br.read_bits(LEN_EXTRA[lidx])? as usize;
                        let didx = dist_tree.decode(&mut br)? as usize;
                        if didx >= DIST_BASE.len() {
                            return Err(CodecError("invalid distance symbol".to_string()));
                        }
                        let dist =
                            DIST_BASE[didx] as usize + br.read_bits(DIST_EXTRA[didx])? as usize;
                        if dist == 0 || dist > out.len() {
                            return Err(CodecError("distance exceeds output buffer".to_string()));
                        }
                        if out.len() + length > MAX_OUT {
                            return Err(CodecError(
                                "decompressed stream exceeds 64 MiB limit".to_string(),
                            ));
                        }
                        for _ in 0..length {
                            let b = out[out.len() - dist];
                            out.push(b);
                        }
                    }
                }
            }
            _ => return Err(CodecError("reserved deflate block type 3".to_string())),
        }
        if bfinal != 0 {
            break;
        }
    }
    Ok(out)
}

/// Decompress RFC 1950 zlib stream (falling back to raw DEFLATE if headerless).
#[allow(clippy::manual_is_multiple_of)]
pub fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>, CodecError> {
    if data.len() < 2 {
        return Err(CodecError("zlib stream too short".to_string()));
    }
    let cmf = data[0];
    let flg = data[1];
    let cm = cmf & 0x0F;
    let check_ok = (((cmf as u16) << 8) | (flg as u16)) % 31 == 0;
    if cm == 8 && check_ok {
        let fdict = (flg & 0x20) != 0;
        let start = if fdict { 6 } else { 2 };
        if start > data.len() {
            return Err(CodecError("truncated zlib header".to_string()));
        }
        let end = data.len().saturating_sub(4).max(start);
        let inflated = inflate_raw(&data[start..end]).or_else(|_| inflate_raw(&data[start..]))?;
        return Ok(inflated);
    }
    inflate_raw(data)
}

/// Decode PDF ASCIIHexDecode filter.
pub fn decode_ascii_hex(data: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity(data.len() / 2);
    let mut hi: Option<u8> = None;
    for &b in data {
        if b == b'>' {
            break;
        }
        if b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return Err(CodecError(format!("invalid hex byte: {}", b))),
        };
        if let Some(h) = hi.take() {
            out.push((h << 4) | v);
        } else {
            hi = Some(v);
        }
    }
    if let Some(h) = hi {
        out.push(h << 4);
    }
    Ok(out)
}

/// Decode PDF ASCII85Decode filter.
pub fn decode_ascii85(data: &[u8]) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    let mut group = [0u32; 5];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        i += 1;
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'~' {
            break;
        }
        if b == b'z' && count == 0 {
            out.extend_from_slice(&[0, 0, 0, 0]);
            continue;
        }
        if !(33..=117).contains(&b) {
            return Err(CodecError(format!("invalid ascii85 byte: {}", b)));
        }
        group[count] = (b - 33) as u32;
        count += 1;
        if count == 5 {
            let val = group[0] * 52_200_625
                + group[1] * 614_125
                + group[2] * 7_225
                + group[3] * 85
                + group[4];
            out.extend_from_slice(&val.to_be_bytes());
            count = 0;
        }
    }
    if count > 1 {
        for g in group.iter_mut().skip(count) {
            *g = 84;
        }
        let val = group[0] * 52_200_625
            + group[1] * 614_125
            + group[2] * 7_225
            + group[3] * 85
            + group[4];
        let bytes = val.to_be_bytes();
        out.extend_from_slice(&bytes[..count - 1]);
    }
    Ok(out)
}

/// Apply PDF PNG Predictor (10..15) unfiltering used in PDF 1.5+ cross-reference streams.
#[allow(clippy::manual_is_multiple_of)]
pub fn unfilter_png_predictor(
    data: &[u8],
    columns: usize,
    bpp: usize,
) -> Result<Vec<u8>, CodecError> {
    if columns == 0 {
        return Ok(data.to_vec());
    }
    let stride = columns * bpp.max(1);
    let row_len = stride + 1;
    if data.len() % row_len != 0 {
        return Ok(data.to_vec());
    }
    let rows = data.len() / row_len;
    let mut out = vec![0u8; rows * stride];
    let mut prev = vec![0u8; stride];

    for r in 0..rows {
        let src = &data[r * row_len..(r + 1) * row_len];
        let filter = src[0];
        let raw = &src[1..];
        let dst = &mut out[r * stride..(r + 1) * stride];
        match filter {
            0 => dst.copy_from_slice(raw),
            1 => {
                for i in 0..stride {
                    let left = if i >= bpp { dst[i - bpp] } else { 0 };
                    dst[i] = raw[i].wrapping_add(left);
                }
            }
            2 => {
                for i in 0..stride {
                    dst[i] = raw[i].wrapping_add(prev[i]);
                }
            }
            3 => {
                for i in 0..stride {
                    let left = if i >= bpp { dst[i - bpp] as u16 } else { 0 };
                    let up = prev[i] as u16;
                    dst[i] = raw[i].wrapping_add(((left + up) / 2) as u8);
                }
            }
            4 => {
                for i in 0..stride {
                    let a = if i >= bpp { dst[i - bpp] as i32 } else { 0 };
                    let b = prev[i] as i32;
                    let c = if i >= bpp { prev[i - bpp] as i32 } else { 0 };
                    let p = a + b - c;
                    let pa = (p - a).abs();
                    let pb = (p - b).abs();
                    let pc = (p - c).abs();
                    let pr = if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    };
                    dst[i] = raw[i].wrapping_add(pr as u8);
                }
            }
            _ => dst.copy_from_slice(raw),
        }
        prev.copy_from_slice(dst);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_zlib_and_filters() {
        let msg = b"BT /F1 12 Tf 72 720 Td (Confidential Contract Clause 4.2 - Confidential Contract Clause 4.2) Tj ET";
        let compressed = zlib_compress(msg);
        assert!(compressed.len() < msg.len());
        let back = zlib_decompress(&compressed).expect("zlib decompress");
        assert_eq!(back, msg);

        let hex = decode_ascii_hex(b"48656c6c6f>").expect("hex");
        assert_eq!(hex, b"Hello");

        let a85 = decode_ascii85(b"87cURD]j7BEbo80~>").expect("a85");
        assert_eq!(a85, b"Hello world!");
    }
}
