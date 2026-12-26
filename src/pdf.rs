//! Clean-room PDF 1.4-1.7 object parser, multi-revision %%EOF chain analyzer,
//! cross-reference table & stream reader, and clean single-revision serializer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::zlib::{
    decode_ascii85, decode_ascii_hex, unfilter_png_predictor, zlib_compress, zlib_decompress,
};

#[derive(Debug, Clone)]
pub struct PdfError(pub String);

impl fmt::Display for PdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for PdfError {}

#[derive(Debug, Clone, PartialEq)]
pub enum PdfVal {
    Null,
    Bool(bool),
    Int(i64),
    Real(f64),
    Str(Vec<u8>),
    Name(String),
    Array(Vec<PdfVal>),
    Dict(BTreeMap<String, PdfVal>),
    Stream {
        dict: BTreeMap<String, PdfVal>,
        data: Vec<u8>,
    },
    Ref(u32, u16),
}

impl PdfVal {
    pub fn as_dict(&self) -> Option<&BTreeMap<String, PdfVal>> {
        match self {
            PdfVal::Dict(d) => Some(d),
            PdfVal::Stream { dict, .. } => Some(dict),
            _ => None,
        }
    }

    pub fn as_dict_mut(&mut self) -> Option<&mut BTreeMap<String, PdfVal>> {
        match self {
            PdfVal::Dict(d) => Some(d),
            PdfVal::Stream { dict, .. } => Some(dict),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[PdfVal]> {
        match self {
            PdfVal::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_name(&self) -> Option<&str> {
        match self {
            PdfVal::Name(n) => Some(n.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            PdfVal::Int(i) => Some(*i),
            PdfVal::Real(r) => Some(*r as i64),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            PdfVal::Real(r) => Some(*r),
            PdfVal::Int(i) => Some(*i as f64),
            _ => None,
        }
    }

    pub fn as_ref(&self) -> Option<(u32, u16)> {
        match self {
            PdfVal::Ref(id, gen) => Some((*id, *gen)),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            PdfVal::Str(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<String> {
        match self {
            PdfVal::Str(b) => Some(decode_pdf_string(b)),
            PdfVal::Name(n) => Some(n.clone()),
            _ => None,
        }
    }
}

pub fn decode_pdf_string(bytes: &[u8]) -> String {
    // UTF-16BE with BOM
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        let mut i = 2;
        while i + 1 < bytes.len() {
            units.push(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        return String::from_utf16_lossy(&units);
    }
    // UTF-16LE with BOM
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let mut units = Vec::with_capacity((bytes.len() - 2) / 2);
        let mut i = 2;
        while i + 1 < bytes.len() {
            units.push(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
            i += 2;
        }
        return String::from_utf16_lossy(&units);
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return s.to_string();
    }
    // Fallback Latin-1 / PDFDocEncoding
    bytes.iter().map(|&b| b as char).collect()
}

#[derive(Debug, Clone)]
pub struct PdfRevision {
    pub index: usize,
    pub eof_offset: usize,
    pub objects: BTreeMap<u32, PdfVal>,
    pub trailer: BTreeMap<String, PdfVal>,
}

#[derive(Debug, Clone)]
pub struct PdfDocument {
    pub raw: Vec<u8>,
    pub version: String,
    pub objects: BTreeMap<u32, PdfVal>,
    pub trailer: BTreeMap<String, PdfVal>,
    pub eof_offsets: Vec<usize>,
    pub revisions: Vec<PdfRevision>,
}

impl PdfDocument {
    pub fn parse(data: &[u8]) -> Result<Self, PdfError> {
        if !data.windows(5).take(1024).any(|w| w == b"%PDF-") {
            return Err(PdfError(
                "not a valid PDF file (missing %PDF- header)".to_string(),
            ));
        }
        let version = extract_version(data);
        let eof_offsets = find_eof_offsets(data);

        // Parse every indirect object occurrence with byte offsets so we can reconstruct
        // both the final merged document AND each historical %%EOF revision snapshot!
        let occurrences = scan_all_objects(data);
        let trailers = scan_all_trailers(data);

        let mut revisions = Vec::new();
        let rev_cuts: Vec<usize> = if eof_offsets.is_empty() {
            vec![data.len()]
        } else {
            eof_offsets.clone()
        };

        for (idx, &cut) in rev_cuts.iter().enumerate() {
            let mut objs = BTreeMap::new();
            for (off, id, val) in &occurrences {
                if *off < cut {
                    objs.insert(*id, val.clone());
                }
            }
            let mut tr = BTreeMap::new();
            for (off, d) in &trailers {
                if *off < cut {
                    for (k, v) in d {
                        tr.insert(k.clone(), v.clone());
                    }
                }
            }
            // If XRef stream objects exist before cut, also extract Root/Info/ID/Size from /Type /XRef dicts
            for val in objs.values() {
                if let Some(d) = val.as_dict() {
                    if d.get("Type").and_then(|v| v.as_name()) == Some("XRef") {
                        for key in ["Root", "Info", "ID", "Size"] {
                            if let Some(v) = d.get(key) {
                                tr.entry(key.to_string()).or_insert_with(|| v.clone());
                            }
                        }
                    }
                }
            }
            // Unpack Object Streams (/Type /ObjStm) present in this revision
            unpack_obj_streams(&mut objs);
            revisions.push(PdfRevision {
                index: idx + 1,
                eof_offset: cut,
                objects: objs,
                trailer: tr,
            });
        }

        let (objects, trailer) = if let Some(last) = revisions.last() {
            (last.objects.clone(), last.trailer.clone())
        } else {
            (BTreeMap::new(), BTreeMap::new())
        };

        if objects.is_empty() {
            return Err(PdfError("no indirect PDF objects found".to_string()));
        }

        Ok(Self {
            raw: data.to_vec(),
            version,
            objects,
            trailer,
            eof_offsets,
            revisions,
        })
    }

    pub fn resolve<'a>(&'a self, val: &'a PdfVal) -> Option<&'a PdfVal> {
        resolve_in(&self.objects, val)
    }

    pub fn get_obj(&self, id: u32) -> Option<&PdfVal> {
        self.objects.get(&id)
    }

    pub fn root_id(&self) -> Option<u32> {
        if let Some((id, _)) = self.trailer.get("Root").and_then(|v| v.as_ref()) {
            return Some(id);
        }
        // Fallback: search for /Type /Catalog
        for (&id, val) in &self.objects {
            if let Some(d) = val.as_dict() {
                if d.get("Type").and_then(|v| v.as_name()) == Some("Catalog") {
                    return Some(id);
                }
            }
        }
        None
    }

    pub fn info_dict(&self) -> Option<&BTreeMap<String, PdfVal>> {
        let val = self.trailer.get("Info")?;
        self.resolve(val)?.as_dict()
    }

    pub fn next_free_id(&self) -> u32 {
        self.objects.keys().next_back().copied().unwrap_or(0) + 1
    }

    pub fn decode_stream(val: &PdfVal) -> Result<Vec<u8>, PdfError> {
        match val {
            PdfVal::Stream { dict, data } => decode_stream_bytes(dict, data),
            _ => Err(PdfError("expected PDF stream object".to_string())),
        }
    }
}

pub fn resolve_in<'a>(objects: &'a BTreeMap<u32, PdfVal>, val: &'a PdfVal) -> Option<&'a PdfVal> {
    let mut cur = val;
    for _ in 0..16 {
        match cur {
            PdfVal::Ref(id, _) => cur = objects.get(id)?,
            other => return Some(other),
        }
    }
    None
}

pub fn decode_stream_bytes(
    dict: &BTreeMap<String, PdfVal>,
    data: &[u8],
) -> Result<Vec<u8>, PdfError> {
    let mut filters: Vec<String> = Vec::new();
    if let Some(f) = dict.get("Filter") {
        match f {
            PdfVal::Name(n) => filters.push(n.clone()),
            PdfVal::Array(arr) => {
                for item in arr {
                    if let PdfVal::Name(n) = item {
                        filters.push(n.clone());
                    }
                }
            }
            _ => {}
        }
    }
    let mut cur = data.to_vec();
    for flt in &filters {
        cur =
            match flt.as_str() {
                "FlateDecode" | "Fl" => zlib_decompress(&cur)
                    .map_err(|e| PdfError(format!("FlateDecode error: {}", e)))?,
                "ASCIIHexDecode" | "AHx" => decode_ascii_hex(&cur)
                    .map_err(|e| PdfError(format!("ASCIIHexDecode error: {}", e)))?,
                "ASCII85Decode" | "A85" => decode_ascii85(&cur)
                    .map_err(|e| PdfError(format!("ASCII85Decode error: {}", e)))?,
                _ => cur,
            };
    }

    // Apply PNG predictor unfiltering if DecodeParms requests Predictor >= 10
    if let Some(dp) = dict.get("DecodeParms").and_then(|v| v.as_dict()) {
        let pred = dp.get("Predictor").and_then(|v| v.as_i64()).unwrap_or(1);
        if pred >= 10 {
            let cols = dp.get("Columns").and_then(|v| v.as_i64()).unwrap_or(1) as usize;
            let colors = dp.get("Colors").and_then(|v| v.as_i64()).unwrap_or(1) as usize;
            let bpc = dp
                .get("BitsPerComponent")
                .and_then(|v| v.as_i64())
                .unwrap_or(8) as usize;
            let bpp = (colors * bpc).div_ceil(8).max(1);
            cur = unfilter_png_predictor(&cur, cols, bpp)
                .map_err(|e| PdfError(format!("predictor error: {}", e)))?;
        }
    }
    Ok(cur)
}

fn unpack_obj_streams(objects: &mut BTreeMap<u32, PdfVal>) {
    let stm_ids: Vec<u32> = objects
        .iter()
        .filter_map(|(&id, v)| {
            let d = v.as_dict()?;
            if d.get("Type").and_then(|t| t.as_name()) == Some("ObjStm") {
                Some(id)
            } else {
                None
            }
        })
        .collect();

    let mut extracted: Vec<(u32, PdfVal)> = Vec::new();
    for sid in stm_ids {
        let Some(PdfVal::Stream { dict, data }) = objects.get(&sid) else {
            continue;
        };
        let n = dict.get("N").and_then(|v| v.as_i64()).unwrap_or(0) as usize;
        let first = dict.get("First").and_then(|v| v.as_i64()).unwrap_or(0) as usize;
        let Ok(raw) = decode_stream_bytes(dict, data) else {
            continue;
        };
        if first > raw.len() || n == 0 {
            continue;
        }
        let header = String::from_utf8_lossy(&raw[..first]);
        let nums: Vec<usize> = header
            .split_whitespace()
            .filter_map(|t| t.parse::<usize>().ok())
            .collect();
        for idx in 0..n {
            if idx * 2 + 1 >= nums.len() {
                break;
            }
            let obj_num = nums[idx * 2] as u32;
            let rel_off = nums[idx * 2 + 1];
            let abs_off = first + rel_off;
            if abs_off >= raw.len() {
                continue;
            }
            let mut p = Parser::new(&raw, abs_off);
            if let Ok(val) = p.parse_value() {
                extracted.push((obj_num, val));
            }
        }
    }
    for (id, val) in extracted {
        objects.entry(id).or_insert(val);
    }
}

fn extract_version(data: &[u8]) -> String {
    let head = &data[..data.len().min(64)];
    let s = String::from_utf8_lossy(head);
    if let Some(pos) = s.find("%PDF-") {
        let rest = &s[pos + 5..];
        let ver: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if !ver.is_empty() {
            return ver;
        }
    }
    "1.4".to_string()
}

fn find_eof_offsets(data: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let needle = b"%%EOF";
    let mut i = 0;
    while i + needle.len() <= data.len() {
        if &data[i..i + needle.len()] == needle {
            let mut end = i + needle.len();
            while end < data.len() && (data[end] == b'\r' || data[end] == b'\n') {
                end += 1;
            }
            out.push(end);
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

fn scan_all_objects(data: &[u8]) -> Vec<(usize, u32, PdfVal)> {
    let mut results = Vec::new();
    let mut pos = 0usize;
    let n = data.len();

    while pos < n {
        // Fast scan for lines/tokens starting with an ASCII digit (object number)
        if !data[pos].is_ascii_digit() {
            pos += 1;
            continue;
        }
        // Must be at start of file or preceded by whitespace/delimiter
        if pos > 0 && !is_ws_or_delim(data[pos - 1]) {
            pos += 1;
            continue;
        }
        let start = pos;
        let mut p = Parser::new(data, pos);
        if let Some((obj_id, _gen)) = p.try_obj_header() {
            if let Ok(val) = p.parse_object_body() {
                results.push((start, obj_id, val));
                pos = p.pos.max(start + 1);
                continue;
            }
        }
        pos = start + 1;
    }
    results
}

fn scan_all_trailers(data: &[u8]) -> Vec<(usize, BTreeMap<String, PdfVal>)> {
    let mut out = Vec::new();
    let needle = b"trailer";
    let mut i = 0;
    while i + needle.len() <= data.len() {
        if &data[i..i + needle.len()] == needle
            && (i == 0 || is_ws_or_delim(data[i - 1]))
            && (i + needle.len() == data.len() || is_ws_or_delim(data[i + needle.len()]))
        {
            let mut p = Parser::new(data, i + needle.len());
            if let Ok(PdfVal::Dict(d)) = p.parse_value() {
                out.push((i, d));
                i = p.pos;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0C | 0x00)
}

fn is_delim(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn is_ws_or_delim(b: u8) -> bool {
    is_ws(b) || is_delim(b)
}

pub struct Parser<'a> {
    data: &'a [u8],
    pub pos: usize,
}

impl<'a> Parser<'a> {
    pub fn new(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }

    pub fn skip_ws_and_comments(&mut self) {
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            if is_ws(b) {
                self.pos += 1;
            } else if b == b'%' {
                while self.pos < self.data.len()
                    && self.data[self.pos] != b'\n'
                    && self.data[self.pos] != b'\r'
                {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn try_obj_header(&mut self) -> Option<(u32, u16)> {
        let id = self.read_u32_token()?;
        self.skip_ws_and_comments();
        let gen = self.read_u32_token()? as u16;
        self.skip_ws_and_comments();
        if self.data[self.pos..].starts_with(b"obj") {
            let after = self.pos + 3;
            if after == self.data.len() || is_ws_or_delim(self.data[after]) {
                self.pos = after;
                return Some((id, gen));
            }
        }
        None
    }

    fn read_u32_token(&mut self) -> Option<u32> {
        let start = self.pos;
        while self.pos < self.data.len() && self.data[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        if self.pos < self.data.len() && !is_ws_or_delim(self.data[self.pos]) {
            return None;
        }
        std::str::from_utf8(&self.data[start..self.pos])
            .ok()?
            .parse::<u32>()
            .ok()
    }

    fn parse_object_body(&mut self) -> Result<PdfVal, PdfError> {
        let val = self.parse_value()?;
        self.skip_ws_and_comments();
        if let PdfVal::Dict(dict) = val {
            if self.data[self.pos..].starts_with(b"stream") {
                self.pos += 6;
                if self.pos < self.data.len() && self.data[self.pos] == b'\r' {
                    self.pos += 1;
                }
                if self.pos < self.data.len() && self.data[self.pos] == b'\n' {
                    self.pos += 1;
                }
                let stream_start = self.pos;
                // Prefer direct /Length when valid and followed closely by endstream,
                // otherwise scan forward for `endstream`.
                let mut stream_end = None;
                if let Some(PdfVal::Int(len)) = dict.get("Length") {
                    if *len >= 0 {
                        let cand = stream_start.saturating_add(*len as usize);
                        if cand <= self.data.len() {
                            let mut check = cand;
                            while check < self.data.len()
                                && (self.data[check] == b'\r'
                                    || self.data[check] == b'\n'
                                    || self.data[check] == b' ')
                            {
                                check += 1;
                            }
                            if self.data[check..].starts_with(b"endstream") {
                                stream_end = Some((cand, check + 9));
                            }
                        }
                    }
                }
                let (end_data, after_endstream) = if let Some(pair) = stream_end {
                    pair
                } else if let Some(rel) = find_bytes(&self.data[stream_start..], b"endstream") {
                    let mut e = stream_start + rel;
                    if e > stream_start && self.data[e - 1] == b'\n' {
                        e -= 1;
                    }
                    if e > stream_start && self.data[e - 1] == b'\r' {
                        e -= 1;
                    }
                    (e, stream_start + rel + 9)
                } else {
                    return Err(PdfError("unterminated PDF stream".to_string()));
                };
                let bytes = self.data[stream_start..end_data].to_vec();
                self.pos = after_endstream;
                self.skip_ws_and_comments();
                if self.data[self.pos..].starts_with(b"endobj") {
                    self.pos += 6;
                }
                return Ok(PdfVal::Stream { dict, data: bytes });
            }
            if self.data[self.pos..].starts_with(b"endobj") {
                self.pos += 6;
            }
            return Ok(PdfVal::Dict(dict));
        }
        if self.data[self.pos..].starts_with(b"endobj") {
            self.pos += 6;
        }
        Ok(val)
    }

    pub fn parse_value(&mut self) -> Result<PdfVal, PdfError> {
        self.skip_ws_and_comments();
        if self.pos >= self.data.len() {
            return Err(PdfError("unexpected EOF parsing PDF value".to_string()));
        }
        let b = self.data[self.pos];
        match b {
            b'<' => {
                if self.pos + 1 < self.data.len() && self.data[self.pos + 1] == b'<' {
                    self.parse_dict()
                } else {
                    self.parse_hex_string()
                }
            }
            b'[' => self.parse_array(),
            b'(' => self.parse_literal_string(),
            b'/' => self.parse_name(),
            _ => self.parse_atom_or_ref(),
        }
    }

    fn parse_dict(&mut self) -> Result<PdfVal, PdfError> {
        self.pos += 2; // <<
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws_and_comments();
            if self.pos + 1 < self.data.len()
                && self.data[self.pos] == b'>'
                && self.data[self.pos + 1] == b'>'
            {
                self.pos += 2;
                break;
            }
            if self.pos >= self.data.len() {
                return Err(PdfError("unterminated dict".to_string()));
            }
            let key = match self.parse_value()? {
                PdfVal::Name(n) => n,
                _ => return Err(PdfError("dict key must be a PDF name".to_string())),
            };
            let val = self.parse_value()?;
            map.insert(key, val);
        }
        Ok(PdfVal::Dict(map))
    }

    fn parse_array(&mut self) -> Result<PdfVal, PdfError> {
        self.pos += 1; // [
        let mut arr = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.pos >= self.data.len() {
                return Err(PdfError("unterminated array".to_string()));
            }
            if self.data[self.pos] == b']' {
                self.pos += 1;
                break;
            }
            arr.push(self.parse_value()?);
        }
        Ok(PdfVal::Array(arr))
    }

    fn parse_literal_string(&mut self) -> Result<PdfVal, PdfError> {
        self.pos += 1; // (
        let mut out = Vec::new();
        let mut depth = 1usize;
        while self.pos < self.data.len() && depth > 0 {
            let b = self.data[self.pos];
            self.pos += 1;
            match b {
                b'(' => {
                    depth += 1;
                    out.push(b'(');
                }
                b')' => {
                    depth -= 1;
                    if depth > 0 {
                        out.push(b')');
                    }
                }
                b'\\' => {
                    if self.pos >= self.data.len() {
                        break;
                    }
                    let esc = self.data[self.pos];
                    self.pos += 1;
                    match esc {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'(' | b')' | b'\\' => out.push(esc),
                        b'\r' => {
                            if self.pos < self.data.len() && self.data[self.pos] == b'\n' {
                                self.pos += 1;
                            }
                        }
                        b'\n' => {}
                        b'0'..=b'7' => {
                            let mut val = (esc - b'0') as u16;
                            for _ in 0..2 {
                                if self.pos < self.data.len()
                                    && (b'0'..=b'7').contains(&self.data[self.pos])
                                {
                                    val = val * 8 + (self.data[self.pos] - b'0') as u16;
                                    self.pos += 1;
                                } else {
                                    break;
                                }
                            }
                            out.push((val & 0xFF) as u8);
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
        Ok(PdfVal::Str(out))
    }

    fn parse_hex_string(&mut self) -> Result<PdfVal, PdfError> {
        self.pos += 1; // <
        let mut hex = Vec::new();
        while self.pos < self.data.len() {
            let b = self.data[self.pos];
            self.pos += 1;
            if b == b'>' {
                break;
            }
            if !b.is_ascii_whitespace() {
                hex.push(b);
            }
        }
        let mut out = Vec::with_capacity(hex.len().div_ceil(2));
        let mut i = 0;
        while i < hex.len() {
            let hi = hex_nibble(hex[i]).unwrap_or(0);
            let lo = if i + 1 < hex.len() {
                hex_nibble(hex[i + 1]).unwrap_or(0)
            } else {
                0
            };
            out.push((hi << 4) | lo);
            i += 2;
        }
        Ok(PdfVal::Str(out))
    }

    fn parse_name(&mut self) -> Result<PdfVal, PdfError> {
        self.pos += 1; // /
        let mut out = Vec::new();
        while self.pos < self.data.len() && !is_ws_or_delim(self.data[self.pos]) {
            let b = self.data[self.pos];
            if b == b'#' && self.pos + 2 < self.data.len() {
                if let (Some(h), Some(l)) = (
                    hex_nibble(self.data[self.pos + 1]),
                    hex_nibble(self.data[self.pos + 2]),
                ) {
                    out.push((h << 4) | l);
                    self.pos += 3;
                    continue;
                }
            }
            out.push(b);
            self.pos += 1;
        }
        Ok(PdfVal::Name(String::from_utf8_lossy(&out).into_owned()))
    }

    fn parse_atom_or_ref(&mut self) -> Result<PdfVal, PdfError> {
        let start = self.pos;
        while self.pos < self.data.len() && !is_ws_or_delim(self.data[self.pos]) {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(PdfError(format!(
                "unexpected byte 0x{:02x} at {}",
                self.data[self.pos], self.pos
            )));
        }
        let tok = std::str::from_utf8(&self.data[start..self.pos])
            .map_err(|_| PdfError("invalid utf8 token".to_string()))?;
        match tok {
            "true" => Ok(PdfVal::Bool(true)),
            "false" => Ok(PdfVal::Bool(false)),
            "null" => Ok(PdfVal::Null),
            _ => {
                if let Ok(iv) = tok.parse::<i64>() {
                    // Look ahead for indirect reference: `id gen R`
                    if iv >= 0 {
                        let saved = self.pos;
                        self.skip_ws_and_comments();
                        if let Some(gen) = self.read_u32_token() {
                            self.skip_ws_and_comments();
                            if self.pos < self.data.len()
                                && self.data[self.pos] == b'R'
                                && (self.pos + 1 == self.data.len()
                                    || is_ws_or_delim(self.data[self.pos + 1]))
                            {
                                self.pos += 1;
                                return Ok(PdfVal::Ref(iv as u32, gen as u16));
                            }
                        }
                        self.pos = saved;
                    }
                    return Ok(PdfVal::Int(iv));
                }
                if let Ok(fv) = tok.parse::<f64>() {
                    return Ok(PdfVal::Real(fv));
                }
                Ok(PdfVal::Name(tok.to_string()))
            }
        }
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Collect only live indirect objects reachable from `root_id` (and optional `info_id`),
/// renumber cleanly, and write a single-revision PDF 1.7 file with zero historical %%EOF baggage.
pub fn write_clean_pdf(
    objects: &BTreeMap<u32, PdfVal>,
    root_id: u32,
    info_id: Option<u32>,
    compress_streams: bool,
) -> Vec<u8> {
    let mut reachable = BTreeSet::new();
    let mut stack = vec![root_id];
    if let Some(iid) = info_id {
        stack.push(iid);
    }
    while let Some(id) = stack.pop() {
        if !reachable.insert(id) {
            continue;
        }
        if let Some(val) = objects.get(&id) {
            collect_refs(val, &mut stack);
        }
    }

    let mut remap = BTreeMap::new();
    for (idx, &old_id) in reachable.iter().enumerate() {
        remap.insert(old_id, (idx + 1) as u32);
    }

    let mut out = Vec::new();
    out.extend_from_slice(b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n");

    let mut offsets: Vec<(u32, usize)> = Vec::with_capacity(reachable.len());
    for (&old_id, &new_id) in &remap {
        let Some(orig) = objects.get(&old_id) else {
            continue;
        };
        let mut val = remap_val(orig, &remap);
        if compress_streams {
            if let PdfVal::Stream { dict, data } = &mut val {
                if !dict.contains_key("Filter") && data.len() > 64 {
                    let comp = zlib_compress(data);
                    if comp.len() < data.len() {
                        *data = comp;
                        dict.insert(
                            "Filter".to_string(),
                            PdfVal::Name("FlateDecode".to_string()),
                        );
                    }
                }
                dict.insert("Length".to_string(), PdfVal::Int(data.len() as i64));
            }
        } else if let PdfVal::Stream { dict, data } = &mut val {
            dict.insert("Length".to_string(), PdfVal::Int(data.len() as i64));
        }

        offsets.push((new_id, out.len()));
        out.extend_from_slice(format!("{} 0 obj\n", new_id).as_bytes());
        serialize_val(&val, &mut out);
        out.extend_from_slice(b"\nendobj\n");
    }

    let xref_offset = out.len();
    let total = remap.len() + 1;
    out.extend_from_slice(format!("xref\n0 {}\n", total).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for (_, off) in &offsets {
        out.extend_from_slice(format!("{:010} 00000 n \n", off).as_bytes());
    }

    let new_root = remap[&root_id];
    out.extend_from_slice(b"trailer\n<<\n");
    out.extend_from_slice(format!("  /Size {}\n", total).as_bytes());
    out.extend_from_slice(format!("  /Root {} 0 R\n", new_root).as_bytes());
    if let Some(iid) = info_id.and_then(|i| remap.get(&i).copied()) {
        out.extend_from_slice(format!("  /Info {} 0 R\n", iid).as_bytes());
    }
    out.extend_from_slice(b">>\nstartxref\n");
    out.extend_from_slice(format!("{}\n%%EOF\n", xref_offset).as_bytes());
    out
}

fn collect_refs(val: &PdfVal, stack: &mut Vec<u32>) {
    match val {
        PdfVal::Ref(id, _) => stack.push(*id),
        PdfVal::Array(arr) => {
            for v in arr {
                collect_refs(v, stack);
            }
        }
        PdfVal::Dict(d) => {
            for v in d.values() {
                collect_refs(v, stack);
            }
        }
        PdfVal::Stream { dict, .. } => {
            for v in dict.values() {
                collect_refs(v, stack);
            }
        }
        _ => {}
    }
}

fn remap_val(val: &PdfVal, remap: &BTreeMap<u32, u32>) -> PdfVal {
    match val {
        PdfVal::Ref(id, _) => {
            if let Some(&nid) = remap.get(id) {
                PdfVal::Ref(nid, 0)
            } else {
                PdfVal::Null
            }
        }
        PdfVal::Array(arr) => PdfVal::Array(arr.iter().map(|v| remap_val(v, remap)).collect()),
        PdfVal::Dict(d) => PdfVal::Dict(
            d.iter()
                .map(|(k, v)| (k.clone(), remap_val(v, remap)))
                .collect(),
        ),
        PdfVal::Stream { dict, data } => PdfVal::Stream {
            dict: dict
                .iter()
                .map(|(k, v)| (k.clone(), remap_val(v, remap)))
                .collect(),
            data: data.clone(),
        },
        other => other.clone(),
    }
}

pub fn serialize_val(val: &PdfVal, out: &mut Vec<u8>) {
    match val {
        PdfVal::Null => out.extend_from_slice(b"null"),
        PdfVal::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        PdfVal::Int(i) => out.extend_from_slice(i.to_string().as_bytes()),
        PdfVal::Real(r) => {
            if (r.fract()).abs() < 1e-6 {
                out.extend_from_slice(format!("{:.1}", r).as_bytes());
            } else {
                out.extend_from_slice(format!("{:.4}", r).trim_end_matches('0').as_bytes());
            }
        }
        PdfVal::Str(bytes) => {
            out.push(b'(');
            for &b in bytes {
                match b {
                    b'(' => out.extend_from_slice(b"\\("),
                    b')' => out.extend_from_slice(b"\\)"),
                    b'\\' => out.extend_from_slice(b"\\\\"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    b'\t' => out.extend_from_slice(b"\\t"),
                    32..=126 => out.push(b),
                    other => out.extend_from_slice(format!("\\{:03o}", other).as_bytes()),
                }
            }
            out.push(b')');
        }
        PdfVal::Name(n) => {
            out.push(b'/');
            for &b in n.as_bytes() {
                if (33..=126).contains(&b) && !is_delim(b) && b != b'#' {
                    out.push(b);
                } else {
                    out.extend_from_slice(format!("#{:02X}", b).as_bytes());
                }
            }
        }
        PdfVal::Array(arr) => {
            out.push(b'[');
            for (i, v) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                serialize_val(v, out);
            }
            out.push(b']');
        }
        PdfVal::Dict(d) => {
            out.extend_from_slice(b"<< ");
            for (k, v) in d {
                serialize_val(&PdfVal::Name(k.clone()), out);
                out.push(b' ');
                serialize_val(v, out);
                out.push(b' ');
            }
            out.extend_from_slice(b">>");
        }
        PdfVal::Stream { dict, data } => {
            let mut d = dict.clone();
            d.insert("Length".to_string(), PdfVal::Int(data.len() as i64));
            serialize_val(&PdfVal::Dict(d), out);
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(data);
            out.extend_from_slice(b"\nendstream");
        }
        PdfVal::Ref(id, gen) => {
            out.extend_from_slice(format!("{} {} R", id, gen).as_bytes());
        }
    }
}
