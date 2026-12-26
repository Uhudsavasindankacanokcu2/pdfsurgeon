//! PDF page tree traversal, ToUnicode CMap decoder, and content-stream geometry engine.

use std::collections::BTreeMap;

use crate::pdf::{decode_pdf_string, decode_stream_bytes, resolve_in, Parser, PdfVal};

#[derive(Debug, Clone)]
pub struct Rect {
    pub x0: f64,
    pub y0: f64,
    pub x1: f64,
    pub y1: f64,
}

impl Rect {
    pub fn normalized(x0: f64, y0: f64, x1: f64, y1: f64) -> Self {
        Self {
            x0: x0.min(x1),
            y0: y0.min(y1),
            x1: x0.max(x1),
            y1: y0.max(y1),
        }
    }

    pub fn area(&self) -> f64 {
        (self.x1 - self.x0).max(0.0) * (self.y1 - self.y0).max(0.0)
    }

    pub fn intersection_area(&self, other: &Rect) -> f64 {
        let ix0 = self.x0.max(other.x0);
        let iy0 = self.y0.max(other.y0);
        let ix1 = self.x1.min(other.x1);
        let iy1 = self.y1.min(other.y1);
        if ix1 <= ix0 || iy1 <= iy0 {
            0.0
        } else {
            (ix1 - ix0) * (iy1 - iy0)
        }
    }

    pub fn overlap_ratio_over(&self, target: &Rect) -> f64 {
        let area = target.area();
        if area <= 1e-6 {
            return 0.0;
        }
        self.intersection_area(target) / area
    }
}

#[derive(Debug, Clone)]
pub struct TextSpan {
    pub page: usize,
    pub text: String,
    pub rect: Rect,
    pub font_name: String,
    pub font_size: f64,
    pub fill_rgb: (f64, f64, f64),
    pub render_mode: i64,
    pub stream_obj_id: u32,
    pub op_index: usize,
}

#[derive(Debug, Clone)]
pub struct FilledRect {
    pub page: usize,
    pub rect: Rect,
    pub fill_rgb: (f64, f64, f64),
    pub source: String, // "stream" or "annot:/Redact" / "annot:/Square"
    pub obj_id: u32,
}

#[derive(Debug, Clone)]
pub struct PageInfo {
    pub number: usize, // 1-indexed
    pub obj_id: u32,
    pub media_box: Rect,
    pub content_ids: Vec<u32>,
    pub spans: Vec<TextSpan>,
    pub filled_rects: Vec<FilledRect>,
    pub links: Vec<(Rect, String)>,
}

#[derive(Debug, Clone)]
pub struct ContentOp {
    pub operator: String,
    pub operands: Vec<PdfVal>,
}

pub fn extract_pages(
    objects: &BTreeMap<u32, PdfVal>,
    trailer: &BTreeMap<String, PdfVal>,
) -> Vec<PageInfo> {
    let root_id = trailer
        .get("Root")
        .and_then(|v| v.as_ref())
        .map(|(id, _)| id)
        .or_else(|| {
            objects.iter().find_map(|(&id, v)| {
                let d = v.as_dict()?;
                if d.get("Type").and_then(|t| t.as_name()) == Some("Catalog") {
                    Some(id)
                } else {
                    None
                }
            })
        });
    let Some(rid) = root_id else {
        return Vec::new();
    };
    let Some(cat) = objects.get(&rid).and_then(|v| v.as_dict()) else {
        return Vec::new();
    };
    let Some((pages_id, _)) = cat.get("Pages").and_then(|v| v.as_ref()) else {
        return Vec::new();
    };

    let mut leaf_pages: Vec<(u32, Rect, BTreeMap<String, PdfVal>)> = Vec::new();
    let default_box = Rect::normalized(0.0, 0.0, 612.0, 792.0);
    walk_page_tree(
        objects,
        pages_id,
        &default_box,
        &BTreeMap::new(),
        &mut leaf_pages,
        0,
    );

    let mut pages = Vec::with_capacity(leaf_pages.len());
    for (idx, (page_id, media_box, resources)) in leaf_pages.into_iter().enumerate() {
        let page_num = idx + 1;
        let cmaps = load_font_cmaps(objects, &resources);
        let content_ids = page_content_stream_ids(objects, page_id);
        let mut spans = Vec::new();
        let mut filled_rects = Vec::new();

        for &cid in &content_ids {
            if let Some(PdfVal::Stream { dict, data }) = objects.get(&cid) {
                if let Ok(raw) = decode_stream_bytes(dict, data) {
                    let ops = tokenize_content_stream(&raw);
                    interpret_content_ops(
                        page_num,
                        cid,
                        &ops,
                        &cmaps,
                        &mut spans,
                        &mut filled_rects,
                    );
                }
            }
        }

        // Also inspect page /Annots for /Redact, /Square, and /Link /URI
        let mut links = Vec::new();
        if let Some(pdict) = objects.get(&page_id).and_then(|v| v.as_dict()) {
            if let Some(annots_val) = pdict.get("Annots").and_then(|v| resolve_in(objects, v)) {
                if let Some(arr) = annots_val.as_array() {
                    for item in arr {
                        let obj_id = item.as_ref().map(|(id, _)| id).unwrap_or(page_id);
                        let Some(adict) = resolve_in(objects, item).and_then(|v| v.as_dict())
                        else {
                            continue;
                        };
                        let subtype = adict.get("Subtype").and_then(|v| v.as_name()).unwrap_or("");
                        let rect = adict
                            .get("Rect")
                            .and_then(|v| resolve_in(objects, v))
                            .and_then(parse_rect);
                        if let Some(r) = rect {
                            if subtype == "Redact" || subtype == "Square" || subtype == "Highlight"
                            {
                                let fill = extract_annot_color(adict);
                                filled_rects.push(FilledRect {
                                    page: page_num,
                                    rect: r.clone(),
                                    fill_rgb: fill,
                                    source: format!("annot:/{}", subtype),
                                    obj_id,
                                });
                            }
                            if subtype == "Link" {
                                if let Some(uri) = extract_link_uri(objects, adict) {
                                    links.push((r, uri));
                                }
                            }
                        }
                    }
                }
            }
        }

        pages.push(PageInfo {
            number: page_num,
            obj_id: page_id,
            media_box,
            content_ids,
            spans,
            filled_rects,
            links,
        });
    }
    pages
}

fn walk_page_tree(
    objects: &BTreeMap<u32, PdfVal>,
    node_id: u32,
    inherited_box: &Rect,
    inherited_res: &BTreeMap<String, PdfVal>,
    out: &mut Vec<(u32, Rect, BTreeMap<String, PdfVal>)>,
    depth: usize,
) {
    if depth > 32 {
        return;
    }
    let Some(dict) = objects.get(&node_id).and_then(|v| v.as_dict()) else {
        return;
    };
    let my_box = dict
        .get("MediaBox")
        .and_then(|v| resolve_in(objects, v))
        .and_then(parse_rect)
        .unwrap_or_else(|| inherited_box.clone());

    let mut my_res = inherited_res.clone();
    if let Some(res_dict) = dict
        .get("Resources")
        .and_then(|v| resolve_in(objects, v))
        .and_then(|v| v.as_dict())
    {
        for (k, v) in res_dict {
            my_res.insert(k.clone(), v.clone());
        }
    }

    let ntype = dict.get("Type").and_then(|v| v.as_name()).unwrap_or("");
    if ntype == "Page" {
        out.push((node_id, my_box, my_res));
        return;
    }
    if let Some(kids) = dict
        .get("Kids")
        .and_then(|v| resolve_in(objects, v))
        .and_then(|v| v.as_array())
    {
        for kid in kids {
            if let Some((kid_id, _)) = kid.as_ref() {
                walk_page_tree(objects, kid_id, &my_box, &my_res, out, depth + 1);
            }
        }
    }
}

pub fn parse_rect(val: &PdfVal) -> Option<Rect> {
    let arr = val.as_array()?;
    if arr.len() < 4 {
        return None;
    }
    Some(Rect::normalized(
        arr[0].as_f64()?,
        arr[1].as_f64()?,
        arr[2].as_f64()?,
        arr[3].as_f64()?,
    ))
}

fn extract_annot_color(dict: &BTreeMap<String, PdfVal>) -> (f64, f64, f64) {
    for key in ["IC", "C"] {
        if let Some(arr) = dict.get(key).and_then(|v| v.as_array()) {
            if arr.len() == 3 {
                return (
                    arr[0].as_f64().unwrap_or(0.0),
                    arr[1].as_f64().unwrap_or(0.0),
                    arr[2].as_f64().unwrap_or(0.0),
                );
            } else if arr.len() == 1 {
                let g = arr[0].as_f64().unwrap_or(0.0);
                return (g, g, g);
            }
        }
    }
    (0.0, 0.0, 0.0)
}

fn extract_link_uri(
    objects: &BTreeMap<u32, PdfVal>,
    adict: &BTreeMap<String, PdfVal>,
) -> Option<String> {
    let a = adict
        .get("A")
        .and_then(|v| resolve_in(objects, v))?
        .as_dict()?;
    if a.get("S").and_then(|v| v.as_name()) == Some("URI") {
        return a.get("URI").and_then(|v| resolve_in(objects, v))?.as_text();
    }
    None
}

fn page_content_stream_ids(objects: &BTreeMap<u32, PdfVal>, page_id: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let Some(dict) = objects.get(&page_id).and_then(|v| v.as_dict()) else {
        return out;
    };
    let Some(contents) = dict.get("Contents") else {
        return out;
    };
    match contents {
        PdfVal::Ref(id, _) => {
            if let Some(PdfVal::Array(arr)) = objects.get(id) {
                for item in arr {
                    if let Some((cid, _)) = item.as_ref() {
                        out.push(cid);
                    }
                }
            } else {
                out.push(*id);
            }
        }
        PdfVal::Array(arr) => {
            for item in arr {
                if let Some((cid, _)) = item.as_ref() {
                    out.push(cid);
                }
            }
        }
        _ => {}
    }
    out
}

fn load_font_cmaps(
    objects: &BTreeMap<u32, PdfVal>,
    resources: &BTreeMap<String, PdfVal>,
) -> BTreeMap<String, BTreeMap<u16, String>> {
    let mut map = BTreeMap::new();
    let Some(fonts) = resources
        .get("Font")
        .and_then(|v| resolve_in(objects, v))
        .and_then(|v| v.as_dict())
    else {
        return map;
    };
    for (fname, fref) in fonts {
        let Some(fdict) = resolve_in(objects, fref).and_then(|v| v.as_dict()) else {
            continue;
        };
        let Some(tu) = fdict.get("ToUnicode").and_then(|v| resolve_in(objects, v)) else {
            continue;
        };
        if let PdfVal::Stream { dict, data } = tu {
            if let Ok(raw) = decode_stream_bytes(dict, data) {
                let cmap = parse_tounicode_cmap(&raw);
                if !cmap.is_empty() {
                    map.insert(fname.clone(), cmap);
                }
            }
        }
    }
    map
}

fn parse_tounicode_cmap(data: &[u8]) -> BTreeMap<u16, String> {
    let text = String::from_utf8_lossy(data);
    let mut map = BTreeMap::new();
    let mut in_bfchar = false;
    let mut in_bfrange = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.ends_with("beginbfchar") {
            in_bfchar = true;
            continue;
        }
        if trimmed == "endbfchar" {
            in_bfchar = false;
            continue;
        }
        if trimmed.ends_with("beginbfrange") {
            in_bfrange = true;
            continue;
        }
        if trimmed == "endbfrange" {
            in_bfrange = false;
            continue;
        }
        if in_bfchar {
            let hexes = extract_angle_hexes(trimmed);
            if hexes.len() >= 2 {
                if let (Ok(code), Some(s)) = (
                    u16::from_str_radix(&hexes[0], 16),
                    hex_to_utf16_str(&hexes[1]),
                ) {
                    map.insert(code, s);
                }
            }
        } else if in_bfrange {
            let hexes = extract_angle_hexes(trimmed);
            if hexes.len() >= 3 {
                if let (Ok(start), Ok(end), Ok(dst_start)) = (
                    u16::from_str_radix(&hexes[0], 16),
                    u16::from_str_radix(&hexes[1], 16),
                    u16::from_str_radix(&hexes[2], 16),
                ) {
                    for (offset, code) in (start..=end.min(start.saturating_add(512))).enumerate() {
                        if let Some(ch) = char::from_u32(dst_start as u32 + offset as u32) {
                            map.insert(code, ch.to_string());
                        }
                    }
                }
            }
        }
    }
    map
}

fn extract_angle_hexes(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(s) = rest.find('<') {
        rest = &rest[s + 1..];
        if let Some(e) = rest.find('>') {
            out.push(rest[..e].trim().to_string());
            rest = &rest[e + 1..];
        } else {
            break;
        }
    }
    out
}

#[allow(clippy::manual_is_multiple_of)]
fn hex_to_utf16_str(hex: &str) -> Option<String> {
    if hex.len() % 4 == 0 && !hex.is_empty() {
        let mut units = Vec::new();
        for i in (0..hex.len()).step_by(4) {
            units.push(u16::from_str_radix(&hex[i..i + 4], 16).ok()?);
        }
        return Some(String::from_utf16_lossy(&units));
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    char::from_u32(val).map(|c| c.to_string())
}

pub fn tokenize_content_stream(data: &[u8]) -> Vec<ContentOp> {
    let mut ops = Vec::new();
    let mut operands = Vec::new();
    let mut p = Parser::new(data, 0);

    while p.pos < data.len() {
        p.skip_ws_and_comments();
        if p.pos >= data.len() {
            break;
        }
        let b = data[p.pos];
        if matches!(b, b'(' | b'<' | b'[' | b'/') {
            match p.parse_value() {
                Ok(v) => operands.push(v),
                Err(_) => p.pos += 1,
            }
            continue;
        }
        let start = p.pos;
        while p.pos < data.len()
            && !data[p.pos].is_ascii_whitespace()
            && !matches!(
                data[p.pos],
                b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'/' | b'%'
            )
        {
            p.pos += 1;
        }
        if p.pos == start {
            p.pos += 1;
            continue;
        }
        let tok = String::from_utf8_lossy(&data[start..p.pos]).into_owned();
        if tok == "true" {
            operands.push(PdfVal::Bool(true));
        } else if tok == "false" {
            operands.push(PdfVal::Bool(false));
        } else if tok == "null" {
            operands.push(PdfVal::Null);
        } else if let Ok(iv) = tok.parse::<i64>() {
            operands.push(PdfVal::Int(iv));
        } else if let Ok(fv) = tok.parse::<f64>() {
            operands.push(PdfVal::Real(fv));
        } else {
            ops.push(ContentOp {
                operator: tok,
                operands: std::mem::take(&mut operands),
            });
        }
    }
    ops
}

#[derive(Clone)]
struct GState {
    ctm: [f64; 6],
    fill_rgb: (f64, f64, f64),
    font_name: String,
    font_size: f64,
    render_mode: i64,
    leading: f64,
}

impl Default for GState {
    fn default() -> Self {
        Self {
            ctm: [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
            fill_rgb: (0.0, 0.0, 0.0),
            font_name: "F1".to_string(),
            font_size: 12.0,
            render_mode: 0,
            leading: 14.0,
        }
    }
}

fn mat_mul(a: [f64; 6], b: [f64; 6]) -> [f64; 6] {
    [
        a[0] * b[0] + a[1] * b[2],
        a[0] * b[1] + a[1] * b[3],
        a[2] * b[0] + a[3] * b[2],
        a[2] * b[1] + a[3] * b[3],
        a[4] * b[0] + a[5] * b[2] + b[4],
        a[4] * b[1] + a[5] * b[3] + b[5],
    ]
}

fn mat_apply(m: [f64; 6], x: f64, y: f64) -> (f64, f64) {
    (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5])
}

fn interpret_content_ops(
    page: usize,
    stream_obj_id: u32,
    ops: &[ContentOp],
    cmaps: &BTreeMap<String, BTreeMap<u16, String>>,
    spans: &mut Vec<TextSpan>,
    rects: &mut Vec<FilledRect>,
) {
    let mut stack: Vec<GState> = Vec::new();
    let mut gs = GState::default();
    let mut tm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
    let mut tlm = tm;
    let mut pending_rects: Vec<Rect> = Vec::new();

    for (op_idx, op) in ops.iter().enumerate() {
        match op.operator.as_str() {
            "q" => stack.push(gs.clone()),
            "Q" => {
                if let Some(prev) = stack.pop() {
                    gs = prev;
                }
            }
            "cm" if op.operands.len() >= 6 => {
                let m = [
                    op.operands[0].as_f64().unwrap_or(1.0),
                    op.operands[1].as_f64().unwrap_or(0.0),
                    op.operands[2].as_f64().unwrap_or(0.0),
                    op.operands[3].as_f64().unwrap_or(1.0),
                    op.operands[4].as_f64().unwrap_or(0.0),
                    op.operands[5].as_f64().unwrap_or(0.0),
                ];
                gs.ctm = mat_mul(m, gs.ctm);
            }
            "rg" if op.operands.len() >= 3 => {
                gs.fill_rgb = (
                    op.operands[0].as_f64().unwrap_or(0.0),
                    op.operands[1].as_f64().unwrap_or(0.0),
                    op.operands[2].as_f64().unwrap_or(0.0),
                );
            }
            "g" if !op.operands.is_empty() => {
                let g = op.operands[0].as_f64().unwrap_or(0.0);
                gs.fill_rgb = (g, g, g);
            }
            "k" if op.operands.len() >= 4 => {
                let c = op.operands[0].as_f64().unwrap_or(0.0);
                let m = op.operands[1].as_f64().unwrap_or(0.0);
                let y = op.operands[2].as_f64().unwrap_or(0.0);
                let k = op.operands[3].as_f64().unwrap_or(0.0);
                gs.fill_rgb = (
                    (1.0 - c) * (1.0 - k),
                    (1.0 - m) * (1.0 - k),
                    (1.0 - y) * (1.0 - k),
                );
            }
            "BT" => {
                tm = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
                tlm = tm;
            }
            "ET" => {}
            "Tf" if op.operands.len() >= 2 => {
                if let Some(name) = op.operands[0].as_name() {
                    gs.font_name = name.to_string();
                }
                gs.font_size = op.operands[1].as_f64().unwrap_or(12.0).abs();
            }
            "TL" if !op.operands.is_empty() => {
                gs.leading = op.operands[0].as_f64().unwrap_or(14.0);
            }
            "Tr" if !op.operands.is_empty() => {
                gs.render_mode = op.operands[0].as_i64().unwrap_or(0);
            }
            "Tm" if op.operands.len() >= 6 => {
                tm = [
                    op.operands[0].as_f64().unwrap_or(1.0),
                    op.operands[1].as_f64().unwrap_or(0.0),
                    op.operands[2].as_f64().unwrap_or(0.0),
                    op.operands[3].as_f64().unwrap_or(1.0),
                    op.operands[4].as_f64().unwrap_or(0.0),
                    op.operands[5].as_f64().unwrap_or(0.0),
                ];
                tlm = tm;
            }
            "Td" if op.operands.len() >= 2 => {
                let tx = op.operands[0].as_f64().unwrap_or(0.0);
                let ty = op.operands[1].as_f64().unwrap_or(0.0);
                tlm = mat_mul([1.0, 0.0, 0.0, 1.0, tx, ty], tlm);
                tm = tlm;
            }
            "TD" if op.operands.len() >= 2 => {
                let tx = op.operands[0].as_f64().unwrap_or(0.0);
                let ty = op.operands[1].as_f64().unwrap_or(0.0);
                gs.leading = -ty;
                tlm = mat_mul([1.0, 0.0, 0.0, 1.0, tx, ty], tlm);
                tm = tlm;
            }
            "T*" => {
                tlm = mat_mul([1.0, 0.0, 0.0, 1.0, 0.0, -gs.leading], tlm);
                tm = tlm;
            }
            "Tj" | "'" | "\"" if !op.operands.is_empty() => {
                if op.operator == "'" || op.operator == "\"" {
                    tlm = mat_mul([1.0, 0.0, 0.0, 1.0, 0.0, -gs.leading], tlm);
                    tm = tlm;
                }
                let raw = op.operands.last().and_then(|v| v.as_bytes()).unwrap_or(&[]);
                let text = decode_text_bytes(raw, cmaps.get(&gs.font_name));
                if !text.is_empty() {
                    let span = build_text_span(page, stream_obj_id, op_idx, text, &gs, tm);
                    let advance = (span.rect.x1 - span.rect.x0).max(0.0);
                    tm = mat_mul([1.0, 0.0, 0.0, 1.0, advance, 0.0], tm);
                    spans.push(span);
                }
            }
            "TJ" if !op.operands.is_empty() => {
                if let Some(arr) = op.operands[0].as_array() {
                    let mut combined = String::new();
                    for item in arr {
                        match item {
                            PdfVal::Str(bytes) => {
                                combined
                                    .push_str(&decode_text_bytes(bytes, cmaps.get(&gs.font_name)));
                            }
                            PdfVal::Int(adj) if *adj < -180 => combined.push(' '),
                            PdfVal::Real(adj) if *adj < -180.0 => combined.push(' '),
                            _ => {}
                        }
                    }
                    if !combined.is_empty() {
                        let span = build_text_span(page, stream_obj_id, op_idx, combined, &gs, tm);
                        let advance = (span.rect.x1 - span.rect.x0).max(0.0);
                        tm = mat_mul([1.0, 0.0, 0.0, 1.0, advance, 0.0], tm);
                        spans.push(span);
                    }
                }
            }
            "re" if op.operands.len() >= 4 => {
                let x = op.operands[0].as_f64().unwrap_or(0.0);
                let y = op.operands[1].as_f64().unwrap_or(0.0);
                let w = op.operands[2].as_f64().unwrap_or(0.0);
                let h = op.operands[3].as_f64().unwrap_or(0.0);
                let (p0x, p0y) = mat_apply(gs.ctm, x, y);
                let (p1x, p1y) = mat_apply(gs.ctm, x + w, y + h);
                pending_rects.push(Rect::normalized(p0x, p0y, p1x, p1y));
            }
            "f" | "F" | "f*" | "B" | "B*" | "b" | "b*" => {
                for r in pending_rects.drain(..) {
                    rects.push(FilledRect {
                        page,
                        rect: r,
                        fill_rgb: gs.fill_rgb,
                        source: "stream".to_string(),
                        obj_id: stream_obj_id,
                    });
                }
            }
            "n" | "S" | "s" => {
                pending_rects.clear();
            }
            _ => {}
        }
    }
}

fn decode_text_bytes(raw: &[u8], cmap: Option<&BTreeMap<u16, String>>) -> String {
    if let Some(m) = cmap {
        if !m.is_empty() {
            let mut out = String::new();
            let mut i = 0;
            while i < raw.len() {
                if i + 1 < raw.len() {
                    let two = u16::from_be_bytes([raw[i], raw[i + 1]]);
                    if let Some(s) = m.get(&two) {
                        out.push_str(s);
                        i += 2;
                        continue;
                    }
                }
                let one = raw[i] as u16;
                if let Some(s) = m.get(&one) {
                    out.push_str(s);
                } else if raw[i].is_ascii() {
                    out.push(raw[i] as char);
                }
                i += 1;
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    decode_pdf_string(raw)
}

fn build_text_span(
    page: usize,
    stream_obj_id: u32,
    op_index: usize,
    text: String,
    gs: &GState,
    tm: [f64; 6],
) -> TextSpan {
    let m = mat_mul(tm, gs.ctm);
    let scale_y = (m[1] * m[1] + m[3] * m[3]).sqrt().max(1e-6);
    let eff_size = gs.font_size * scale_y;
    let char_count = text.chars().count().max(1) as f64;
    let est_width = char_count * eff_size * 0.52;
    let (x0, y0) = (m[4], m[5] - eff_size * 0.2);
    let (x1, y1) = (m[4] + est_width, m[5] + eff_size * 0.9);
    TextSpan {
        page,
        text,
        rect: Rect::normalized(x0, y0, x1, y1),
        font_name: gs.font_name.clone(),
        font_size: eff_size,
        fill_rgb: gs.fill_rgb,
        render_mode: gs.render_mode,
        stream_obj_id,
        op_index,
    }
}

pub fn serialize_content_ops(ops: &[ContentOp]) -> Vec<u8> {
    let mut out = Vec::new();
    for op in ops {
        for operand in &op.operands {
            crate::pdf::serialize_val(operand, &mut out);
            out.push(b' ');
        }
        out.extend_from_slice(op.operator.as_bytes());
        out.push(b'\n');
    }
    out
}

/// Extract clean reading-order paragraphs from extracted pages.
pub fn pages_to_markdown(pages: &[PageInfo]) -> String {
    let mut out = String::new();
    for page in pages {
        if pages.len() > 1 {
            out.push_str(&format!("## Page {}\n\n", page.number));
        }
        let mut visible: Vec<&TextSpan> = page
            .spans
            .iter()
            .filter(|s| s.render_mode != 3 && s.font_size >= 1.5)
            .collect();
        // Sort top-to-bottom (higher y first in PDF coordinates), then left-to-right
        visible.sort_by(|a, b| {
            let y_cmp = (b.rect.y0 / 4.0)
                .round()
                .partial_cmp(&(a.rect.y0 / 4.0).round())
                .unwrap_or(std::cmp::Ordering::Equal);
            if y_cmp != std::cmp::Ordering::Equal {
                return y_cmp;
            }
            a.rect
                .x0
                .partial_cmp(&b.rect.x0)
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let mut last_y: Option<f64> = None;
        for span in visible {
            if let Some(py) = last_y {
                let dy = (py - span.rect.y0).abs();
                if dy > span.font_size * 1.8 {
                    out.push_str("\n\n");
                } else if dy > span.font_size * 0.45 {
                    out.push('\n');
                } else if !out.ends_with(' ') && !out.ends_with('\n') {
                    out.push(' ');
                }
            }
            out.push_str(span.text.trim());
            last_y = Some(span.rect.y0);
        }
        out.push_str("\n\n");
    }
    out.trim().to_string()
}
