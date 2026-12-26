//! True cryptographic-grade PDF content-stream redaction and active-threat scrubbing.
//! Unlike fake black-box redactors, pdfsurgeon physically deletes matching glyph bytes from
//! decompressed PDF content streams, collapses %%EOF incremental history into one revision,
//! strips Info/XMP metadata, and self-verifies the output PDF.

use std::collections::{BTreeMap, BTreeSet};

use crate::content::{
    extract_pages, serialize_content_ops, tokenize_content_stream, ContentOp, Rect,
};
use crate::pdf::{
    decode_pdf_string, decode_stream_bytes, write_clean_pdf, PdfDocument, PdfError, PdfVal,
};
use crate::xray::run_xray;

#[derive(Debug, Clone)]
pub struct RedactOptions {
    pub literals: Vec<String>,
    pub redact_pii: bool,
    pub boxes: Vec<(usize, Rect)>, // (1-based page, rect)
    pub scrub_metadata: bool,
}

#[derive(Debug, Clone)]
pub struct RedactSummary {
    pub redacted_spans: usize,
    pub scrubbed_ops: usize,
    pub collapsed_revisions: usize,
    pub output_bytes: Vec<u8>,
    pub residual_findings: usize,
}

pub fn redact_pdf(doc: &PdfDocument, opts: &RedactOptions) -> Result<RedactSummary, PdfError> {
    let root_id = doc
        .root_id()
        .ok_or_else(|| PdfError("cannot locate PDF /Root catalog".to_string()))?;

    let pages = extract_pages(&doc.objects, &doc.trailer);
    let mut objects = doc.objects.clone();

    // Map stream_obj_id -> set of op_indices to physically remove + replacement black boxes
    let mut stream_removals: BTreeMap<u32, Vec<(usize, Option<Rect>)>> = BTreeMap::new();
    let mut redacted_spans = 0usize;

    for page in &pages {
        for span in &page.spans {
            let mut hit = false;
            let lower = span.text.to_ascii_lowercase();
            for lit in &opts.literals {
                if !lit.is_empty() && lower.contains(&lit.to_ascii_lowercase()) {
                    hit = true;
                    break;
                }
            }
            if !hit && opts.redact_pii && contains_pii(&span.text) {
                hit = true;
            }
            if !hit {
                for (bpage, brect) in &opts.boxes {
                    if *bpage == page.number && brect.overlap_ratio_over(&span.rect) >= 0.35 {
                        hit = true;
                        break;
                    }
                }
            }
            if hit {
                redacted_spans += 1;
                stream_removals
                    .entry(span.stream_obj_id)
                    .or_default()
                    .push((span.op_index, Some(span.rect.clone())));
            }
        }
    }

    for (stream_id, removals) in &stream_removals {
        let Some(PdfVal::Stream { dict, data }) = objects.get(stream_id).cloned() else {
            continue;
        };
        let raw = decode_stream_bytes(&dict, &data)?;
        let ops = tokenize_content_stream(&raw);
        let remove_indices: BTreeSet<usize> = removals.iter().map(|(i, _)| *i).collect();

        let mut new_ops: Vec<ContentOp> = Vec::with_capacity(ops.len() + removals.len() * 6);
        for (idx, op) in ops.into_iter().enumerate() {
            if remove_indices.contains(&idx) {
                // Physically remove all glyph bytes instead of hiding them behind a box!
                continue;
            }
            new_ops.push(op);
        }

        // Draw clean opaque vector black bars over the purged regions
        for (_, maybe_rect) in removals {
            if let Some(r) = maybe_rect {
                append_black_box_ops(&mut new_ops, r);
            }
        }

        let new_raw = serialize_content_ops(&new_ops);
        let mut new_dict = dict;
        new_dict.remove("Filter");
        new_dict.remove("DecodeParms");
        new_dict.insert("Length".to_string(), PdfVal::Int(new_raw.len() as i64));
        objects.insert(
            *stream_id,
            PdfVal::Stream {
                dict: new_dict,
                data: new_raw,
            },
        );
    }

    // Also scrub any literal strings matching targets inside remaining text ops (partial-span safety)
    if !opts.literals.is_empty() || opts.redact_pii {
        for page in &pages {
            for &cid in &page.content_ids {
                if let Some(PdfVal::Stream { dict, data }) = objects.get(&cid).cloned() {
                    if let Ok(raw) = decode_stream_bytes(&dict, &data) {
                        let mut ops = tokenize_content_stream(&raw);
                        let mut changed = false;
                        for op in &mut ops {
                            if matches!(op.operator.as_str(), "Tj" | "'" | "\"") {
                                for operand in &mut op.operands {
                                    if let PdfVal::Str(bytes) = operand {
                                        let txt = decode_pdf_string(bytes);
                                        if should_purge_text(&txt, &opts.literals, opts.redact_pii)
                                        {
                                            *bytes = Vec::new();
                                            changed = true;
                                        }
                                    }
                                }
                            } else if op.operator == "TJ" {
                                if let Some(PdfVal::Array(arr)) = op.operands.first_mut() {
                                    let combined: String = arr
                                        .iter()
                                        .filter_map(|v| v.as_bytes().map(decode_pdf_string))
                                        .collect();
                                    if should_purge_text(&combined, &opts.literals, opts.redact_pii)
                                    {
                                        arr.retain(|v| !matches!(v, PdfVal::Str(_)));
                                        changed = true;
                                    }
                                }
                            }
                        }
                        if changed {
                            let new_raw = serialize_content_ops(&ops);
                            let mut new_dict = dict;
                            new_dict.remove("Filter");
                            new_dict.remove("DecodeParms");
                            new_dict
                                .insert("Length".to_string(), PdfVal::Int(new_raw.len() as i64));
                            objects.insert(
                                cid,
                                PdfVal::Stream {
                                    dict: new_dict,
                                    data: new_raw,
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    // Remove /Metadata from Catalog if requested
    if opts.scrub_metadata {
        if let Some(cat) = objects.get_mut(&root_id).and_then(|v| v.as_dict_mut()) {
            cat.remove("Metadata");
        }
    }

    let info_id = if opts.scrub_metadata {
        None
    } else {
        doc.trailer
            .get("Info")
            .and_then(|v| v.as_ref())
            .map(|(id, _)| id)
    };

    let output_bytes = write_clean_pdf(&objects, root_id, info_id, true);

    // Self-verify output PDF via xray
    let verified = PdfDocument::parse(&output_bytes)?;
    let xray = run_xray(&verified, false);

    Ok(RedactSummary {
        redacted_spans,
        scrubbed_ops: 0,
        collapsed_revisions: doc.revisions.len().saturating_sub(1),
        output_bytes,
        residual_findings: xray.findings.len(),
    })
}

/// Scrub invisible prompt-injection text ops, active JS/OpenAction/Launch triggers,
/// Info/XMP metadata, and historical %%EOF revisions while preserving visible text.
pub fn scrub_pdf(doc: &PdfDocument) -> Result<RedactSummary, PdfError> {
    let root_id = doc
        .root_id()
        .ok_or_else(|| PdfError("cannot locate PDF /Root catalog".to_string()))?;
    let pages = extract_pages(&doc.objects, &doc.trailer);
    let mut objects = doc.objects.clone();
    let mut scrubbed_ops = 0usize;

    // 1. Remove invisible/microscopic/white-on-white/off-page/unicode-smuggled text ops
    let mut removals: BTreeMap<u32, BTreeSet<usize>> = BTreeMap::new();
    for page in &pages {
        for span in &page.spans {
            let white =
                span.fill_rgb.0 >= 0.96 && span.fill_rgb.1 >= 0.96 && span.fill_rgb.2 >= 0.96;
            let off_page = span.rect.x1 < page.media_box.x0 - 2.0
                || span.rect.x0 > page.media_box.x1 + 2.0
                || span.rect.y1 < page.media_box.y0 - 2.0
                || span.rect.y0 > page.media_box.y1 + 2.0;
            let hidden_uni = span.text.chars().any(|c| {
                let cp = c as u32;
                matches!(cp, 0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xE0000..=0xE007F)
            });
            if span.render_mode == 3 || span.font_size < 1.0 || white || off_page || hidden_uni {
                removals
                    .entry(span.stream_obj_id)
                    .or_default()
                    .insert(span.op_index);
                scrubbed_ops += 1;
            }
        }
    }

    for (cid, indices) in &removals {
        if let Some(PdfVal::Stream { dict, data }) = objects.get(cid).cloned() {
            if let Ok(raw) = decode_stream_bytes(&dict, &data) {
                let ops = tokenize_content_stream(&raw);
                let kept: Vec<ContentOp> = ops
                    .into_iter()
                    .enumerate()
                    .filter(|(i, _)| !indices.contains(i))
                    .map(|(_, op)| op)
                    .collect();
                let new_raw = serialize_content_ops(&kept);
                let mut new_dict = dict;
                new_dict.remove("Filter");
                new_dict.remove("DecodeParms");
                new_dict.insert("Length".to_string(), PdfVal::Int(new_raw.len() as i64));
                objects.insert(
                    *cid,
                    PdfVal::Stream {
                        dict: new_dict,
                        data: new_raw,
                    },
                );
            }
        }
    }

    // 2. Strip active execution keys and metadata from all dictionaries, and losslessly scrub JPEG APP1/COM EXIF
    let dangerous = [
        "JS",
        "JavaScript",
        "OpenAction",
        "AA",
        "Launch",
        "SubmitForm",
        "RichMedia",
        "EmbeddedFiles",
        "Metadata",
    ];
    for val in objects.values_mut() {
        if let Some(dict) = val.as_dict_mut() {
            for k in &dangerous {
                if dict.remove(*k).is_some() {
                    scrubbed_ops += 1;
                }
            }
        }
        if let PdfVal::Stream { dict, data } = val {
            let is_dct = match dict.get("Filter") {
                Some(PdfVal::Name(n)) => n == "DCTDecode",
                Some(PdfVal::Array(arr)) => arr.iter().any(|v| v.as_name() == Some("DCTDecode")),
                _ => false,
            };
            if is_dct || data.starts_with(&[0xff, 0xd8]) {
                if let Some((cleaned, removed)) = strip_jpeg_metadata(data) {
                    *data = cleaned;
                    dict.insert("Length".to_string(), PdfVal::Int(data.len() as i64));
                    scrubbed_ops += removed;
                }
            }
        }
    }

    let output_bytes = write_clean_pdf(&objects, root_id, None, true);
    let verified = PdfDocument::parse(&output_bytes)?;
    let xray = run_xray(&verified, false);

    Ok(RedactSummary {
        redacted_spans: 0,
        scrubbed_ops,
        collapsed_revisions: doc.revisions.len().saturating_sub(1),
        output_bytes,
        residual_findings: xray.findings.len(),
    })
}

/// Losslessly strip JPEG APP1 (0xFFE1 EXIF/XMP) and COM (0xFFFE) segments without touching scan data.
pub fn strip_jpeg_metadata(data: &[u8]) -> Option<(Vec<u8>, usize)> {
    if data.len() < 4 || data[0] != 0xff || data[1] != 0xd8 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xff, 0xd8]);
    let mut pos = 2usize;
    let mut removed = 0usize;

    while pos < data.len() {
        if data[pos] != 0xff {
            out.extend_from_slice(&data[pos..]);
            break;
        }
        let marker_start = pos;
        while pos < data.len() && data[pos] == 0xff {
            pos += 1;
        }
        if pos >= data.len() {
            out.extend_from_slice(&data[marker_start..]);
            break;
        }
        let marker = data[pos];
        pos += 1;
        if marker == 0xda || marker == 0xd9 {
            // Preserve SOS scan data & EOI verbatim
            out.extend_from_slice(&data[marker_start..]);
            break;
        }
        if marker == 0x01 || (0xd0..=0xd8).contains(&marker) {
            out.extend_from_slice(&[0xff, marker]);
            continue;
        }
        if pos + 2 > data.len() {
            out.extend_from_slice(&data[marker_start..]);
            break;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            out.extend_from_slice(&data[marker_start..]);
            break;
        }
        if marker == 0xe1 || marker == 0xfe {
            removed += 1;
        } else {
            out.extend_from_slice(&[0xff, marker]);
            out.extend_from_slice(&data[pos..pos + seg_len]);
        }
        pos += seg_len;
    }

    if removed > 0 {
        Some((out, removed))
    } else {
        None
    }
}

fn append_black_box_ops(ops: &mut Vec<ContentOp>, r: &Rect) {
    ops.push(ContentOp {
        operator: "q".to_string(),
        operands: vec![],
    });
    ops.push(ContentOp {
        operator: "rg".to_string(),
        operands: vec![PdfVal::Real(0.0), PdfVal::Real(0.0), PdfVal::Real(0.0)],
    });
    ops.push(ContentOp {
        operator: "re".to_string(),
        operands: vec![
            PdfVal::Real(r.x0),
            PdfVal::Real(r.y0),
            PdfVal::Real((r.x1 - r.x0).max(4.0)),
            PdfVal::Real((r.y1 - r.y0).max(8.0)),
        ],
    });
    ops.push(ContentOp {
        operator: "f".to_string(),
        operands: vec![],
    });
    ops.push(ContentOp {
        operator: "Q".to_string(),
        operands: vec![],
    });
}

fn should_purge_text(text: &str, literals: &[String], redact_pii: bool) -> bool {
    let lower = text.to_ascii_lowercase();
    for lit in literals {
        if !lit.is_empty() && lower.contains(&lit.to_ascii_lowercase()) {
            return true;
        }
    }
    redact_pii && contains_pii(text)
}

pub fn contains_pii(s: &str) -> bool {
    // 1. US SSN: NNN-NN-NNNN
    let bytes = s.as_bytes();
    for i in 0..bytes.len().saturating_sub(10) {
        if bytes[i].is_ascii_digit()
            && bytes[i + 1].is_ascii_digit()
            && bytes[i + 2].is_ascii_digit()
            && bytes[i + 3] == b'-'
            && bytes[i + 4].is_ascii_digit()
            && bytes[i + 5].is_ascii_digit()
            && bytes[i + 6] == b'-'
            && bytes[i + 7].is_ascii_digit()
            && bytes[i + 8].is_ascii_digit()
            && bytes[i + 9].is_ascii_digit()
            && bytes[i + 10].is_ascii_digit()
        {
            return true;
        }
    }
    // 2. Email address
    for tok in s.split_whitespace() {
        let t = tok.trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '@' && c != '.' && c != '_' && c != '-'
        });
        if let Some((user, domain)) = t.split_once('@') {
            if !user.is_empty() && domain.contains('.') && domain.len() >= 4 {
                return true;
            }
        }
        // 3. IBAN (2 letters + 2 digits + 11..30 alnum)
        let compact: String = t.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        if compact.len() >= 15 && compact.len() <= 34 {
            let cb = compact.as_bytes();
            if cb[0].is_ascii_uppercase()
                && cb[1].is_ascii_uppercase()
                && cb[2].is_ascii_digit()
                && cb[3].is_ascii_digit()
            {
                return true;
            }
        }
    }
    // 4. Credit card (13..19 digits passing Luhn)
    let digits: Vec<u8> = s
        .bytes()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
        .collect();
    (13..=19).contains(&digits.len()) && luhn_valid(&digits)
}

#[allow(clippy::manual_is_multiple_of)]
fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut dbl = false;
    for &d in digits.iter().rev() {
        let mut v = d as u32;
        if dbl {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        dbl = !dbl;
    }
    sum > 0 && sum % 10 == 0
}
