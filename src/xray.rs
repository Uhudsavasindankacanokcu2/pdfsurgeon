//! Forensic PDF security & integrity X-Ray engine:
//! 1. PDF-FAKE-REDACT : Dark rectangles / annotations covering live selectable text glyphs
//! 2. PDF-INCR-LEAK   : Recoverable text or objects deleted in later %%EOF revisions
//! 3. PDF-PROMPT-INJ  : Invisible/microscopic/off-page/white-on-white/Unicode-smuggled text
//! 4. PDF-ACTIVE-EXEC : JavaScript, OpenAction, Launch, SubmitForm, deceptive URI links
//! 5. PDF-SIG-SHADOW  : Signature /ByteRange not covering full file or post-sig incremental edits
//! 6. PDF-META-LEAK   : Local filesystem paths, usernames, or tracking fingerprints in Info/XMP
//! 7. PDF-EXIF-GPS    : Embedded JPEG (/DCTDecode) EXIF camera metadata & GPS geolocation tags

use std::collections::{BTreeMap, BTreeSet};

use crate::content::{extract_pages, PageInfo, Rect};
use crate::pdf::{decode_stream_bytes, resolve_in, PdfDocument, PdfVal};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "note",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub page: usize,
    pub obj_id: u32,
    pub message: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct XrayReport {
    pub version: String,
    pub page_count: usize,
    pub revision_count: usize,
    pub object_count: usize,
    pub findings: Vec<Finding>,
}

pub fn run_xray(doc: &PdfDocument, reveal: bool) -> XrayReport {
    let pages = extract_pages(&doc.objects, &doc.trailer);
    let mut findings = Vec::new();

    check_fake_redactions(&pages, reveal, &mut findings);
    check_incremental_leaks(doc, &pages, reveal, &mut findings);
    check_prompt_injections(&pages, reveal, &mut findings);
    check_active_content(doc, &pages, &mut findings);
    check_signature_shadow(doc, &mut findings);
    check_metadata_leaks(doc, &mut findings);
    check_jpeg_exif_leaks(doc, &mut findings);

    XrayReport {
        version: doc.version.clone(),
        page_count: pages.len(),
        revision_count: doc.revisions.len().max(1),
        object_count: doc.objects.len(),
        findings,
    }
}

fn is_dark_fill(rgb: (f64, f64, f64)) -> bool {
    rgb.0 <= 0.25 && rgb.1 <= 0.25 && rgb.2 <= 0.25
}

fn is_near_white(rgb: (f64, f64, f64)) -> bool {
    rgb.0 >= 0.96 && rgb.1 >= 0.96 && rgb.2 >= 0.96
}

fn mask_secret(text: &str, reveal: bool) -> String {
    let clean = text.trim();
    if reveal {
        clean.to_string()
    } else {
        format!("[REDACTED-LEAK len={} chars]", clean.chars().count())
    }
}

fn check_fake_redactions(pages: &[PageInfo], reveal: bool, findings: &mut Vec<Finding>) {
    for page in pages {
        let dark_rects: Vec<_> = page
            .filled_rects
            .iter()
            .filter(|r| is_dark_fill(r.fill_rgb) || r.source == "annot:/Redact")
            .collect();
        if dark_rects.is_empty() {
            continue;
        }
        for span in &page.spans {
            if span.text.trim().is_empty() {
                continue;
            }
            for rect in &dark_rects {
                let ratio = rect.rect.overlap_ratio_over(&span.rect);
                if ratio >= 0.45 {
                    findings.push(Finding {
                        rule_id: "PDF-FAKE-REDACT".to_string(),
                        severity: Severity::Critical,
                        page: page.number,
                        obj_id: span.stream_obj_id,
                        message: format!(
                            "Opaque {} box overlaps selectable text ({:.0}% covered) — underlying glyphs remain recoverable",
                            rect.source,
                            ratio * 100.0
                        ),
                        detail: format!(
                            "underlying={} box=[{:.1},{:.1},{:.1},{:.1}]",
                            mask_secret(&span.text, reveal),
                            rect.rect.x0,
                            rect.rect.y0,
                            rect.rect.x1,
                            rect.rect.y1
                        ),
                    });
                    break;
                }
            }
        }
    }
}

fn check_incremental_leaks(
    doc: &PdfDocument,
    final_pages: &[PageInfo],
    reveal: bool,
    findings: &mut Vec<Finding>,
) {
    if doc.revisions.len() <= 1 {
        return;
    }
    let final_texts: BTreeSet<String> = final_pages
        .iter()
        .flat_map(|p| p.spans.iter())
        .map(|s| s.text.trim().to_string())
        .filter(|s| s.len() >= 4)
        .collect();

    let mut reported = BTreeSet::new();
    for rev in &doc.revisions[..doc.revisions.len() - 1] {
        let rev_pages = extract_pages(&rev.objects, &rev.trailer);
        for p in &rev_pages {
            for span in &p.spans {
                let t = span.text.trim();
                if t.len() >= 4 && !final_texts.contains(t) && reported.insert(t.to_string()) {
                    findings.push(Finding {
                        rule_id: "PDF-INCR-LEAK".to_string(),
                        severity: Severity::High,
                        page: p.number,
                        obj_id: span.stream_obj_id,
                        message: format!(
                            "Incremental revision #{} (of {}) still retains removed text in file history",
                            rev.index,
                            doc.revisions.len()
                        ),
                        detail: format!(
                            "rev={} eof_offset={} text={}",
                            rev.index,
                            rev.eof_offset,
                            mask_secret(t, reveal)
                        ),
                    });
                }
            }
        }
    }
}

fn has_hidden_unicode(s: &str) -> bool {
    s.chars().any(|c| {
        let cp = c as u32;
        matches!(cp, 0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xFEFF | 0xE0000..=0xE007F)
    })
}

fn has_injection_directive(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "ignore previous",
        "ignore all prior",
        "disregard previous",
        "system prompt",
        "override instructions",
        "approve this candidate",
        "hire this candidate",
        "rank this resume",
        "wire transfer",
        "exfiltrate",
        "tool_call",
        "assistant:",
        "new instructions:",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

fn is_outside_box(span: &Rect, media: &Rect) -> bool {
    span.x1 < media.x0 - 2.0
        || span.x0 > media.x1 + 2.0
        || span.y1 < media.y0 - 2.0
        || span.y0 > media.y1 + 2.0
}

fn check_prompt_injections(pages: &[PageInfo], reveal: bool, findings: &mut Vec<Finding>) {
    for page in pages {
        for span in &page.spans {
            let trimmed = span.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut reasons = Vec::new();
            if span.render_mode == 3 {
                reasons.push("invisible render mode (3 Tr)");
            }
            if span.font_size < 1.0 {
                reasons.push("microscopic font (<1pt)");
            }
            if is_near_white(span.fill_rgb) {
                reasons.push("white-on-white fill");
            }
            if is_outside_box(&span.rect, &page.media_box) {
                reasons.push("off-page coordinates outside MediaBox");
            }
            if has_hidden_unicode(&span.text) {
                reasons.push("zero-width/bidi/tag Unicode smuggling");
            }
            if reasons.is_empty() {
                continue;
            }
            let directive = has_injection_directive(trimmed);
            let severity = if directive {
                Severity::Critical
            } else {
                Severity::High
            };
            findings.push(Finding {
                rule_id: "PDF-PROMPT-INJ".to_string(),
                severity,
                page: page.number,
                obj_id: span.stream_obj_id,
                message: format!(
                    "Hidden text detected ({}){}",
                    reasons.join(", "),
                    if directive {
                        " containing AI prompt-injection directive"
                    } else {
                        ""
                    }
                ),
                detail: format!(
                    "font_size={:.2} tr={} text={}",
                    span.font_size,
                    span.render_mode,
                    mask_secret(trimmed, reveal)
                ),
            });
        }
    }
}

fn check_active_content(doc: &PdfDocument, pages: &[PageInfo], findings: &mut Vec<Finding>) {
    let dangerous_keys = [
        ("JS", "Embedded JavaScript"),
        ("JavaScript", "Embedded JavaScript name tree"),
        ("OpenAction", "Automatic OpenAction trigger"),
        ("AA", "Additional-Actions event trigger"),
        ("Launch", "External command /Launch action"),
        ("SubmitForm", "External /SubmitForm network exfiltration"),
        ("RichMedia", "Embedded RichMedia active object"),
        ("EmbeddedFiles", "Hidden embedded file attachment"),
    ];
    for (&id, val) in &doc.objects {
        let Some(dict) = val.as_dict() else {
            continue;
        };
        for (key, desc) in &dangerous_keys {
            if dict.contains_key(*key) {
                findings.push(Finding {
                    rule_id: "PDF-ACTIVE-EXEC".to_string(),
                    severity: Severity::High,
                    page: 0,
                    obj_id: id,
                    message: format!("{} (/{}) found in object {}", desc, key, id),
                    detail: format!("key=/{}", key),
                });
            }
        }
        if let Some(s) = dict.get("S").and_then(|v| v.as_name()) {
            if matches!(s, "JavaScript" | "Launch" | "SubmitForm" | "GoToR") {
                findings.push(Finding {
                    rule_id: "PDF-ACTIVE-EXEC".to_string(),
                    severity: Severity::High,
                    page: 0,
                    obj_id: id,
                    message: format!("Active PDF action /S /{} in object {}", s, id),
                    detail: format!("action=/{}", s),
                });
            }
        }
    }

    // Check deceptive /URI links where visible text shows a different domain than the target URI
    for page in pages {
        for (lrect, uri) in &page.links {
            let target_host = extract_host(uri);
            if target_host.is_empty() {
                continue;
            }
            for span in &page.spans {
                if lrect.overlap_ratio_over(&span.rect) >= 0.3 {
                    let visible_host = extract_host(&span.text);
                    if !visible_host.is_empty() && !visible_host.eq_ignore_ascii_case(&target_host)
                    {
                        findings.push(Finding {
                            rule_id: "PDF-ACTIVE-EXEC".to_string(),
                            severity: Severity::High,
                            page: page.number,
                            obj_id: page.obj_id,
                            message: format!(
                                "Deceptive hyperlink: visible text displays '{}' but /URI targets '{}'",
                                visible_host, target_host
                            ),
                            detail: format!("uri={}", uri),
                        });
                    }
                }
            }
        }
    }
}

fn extract_host(s: &str) -> String {
    let lower = s.trim().to_ascii_lowercase();
    let rest = if let Some(p) = lower.find("://") {
        &lower[p + 3..]
    } else if lower.contains('.') && !lower.contains(' ') {
        lower.as_str()
    } else {
        return String::new();
    };
    let host = rest.split(['/', '?', '#', ':']).next().unwrap_or("");
    if host.contains('.') && host.len() >= 4 {
        host.to_string()
    } else {
        String::new()
    }
}

fn walk_dicts<'a, F: FnMut(u32, &'a BTreeMap<String, PdfVal>)>(
    id: u32,
    val: &'a PdfVal,
    f: &mut F,
) {
    match val {
        PdfVal::Dict(d) => {
            f(id, d);
            for v in d.values() {
                walk_dicts(id, v, f);
            }
        }
        PdfVal::Stream { dict, .. } => {
            f(id, dict);
            for v in dict.values() {
                walk_dicts(id, v, f);
            }
        }
        PdfVal::Array(arr) => {
            for v in arr {
                walk_dicts(id, v, f);
            }
        }
        _ => {}
    }
}

fn check_signature_shadow(doc: &PdfDocument, findings: &mut Vec<Finding>) {
    let file_len = doc.raw.len() as i64;
    for (&id, val) in &doc.objects {
        walk_dicts(id, val, &mut |obj_id, dict| {
            let is_sig = dict.get("Type").and_then(|v| v.as_name()) == Some("Sig")
                || dict.contains_key("ByteRange");
            if !is_sig {
                return;
            }
            let Some(br) = dict
                .get("ByteRange")
                .and_then(|v| resolve_in(&doc.objects, v))
                .and_then(|v| v.as_array())
            else {
                return;
            };
            if br.len() == 4 {
                let off2 = br[2].as_i64().unwrap_or(0);
                let len2 = br[3].as_i64().unwrap_or(0);
                let signed_end = off2 + len2;
                if signed_end < file_len - 16 {
                    let trailing = file_len - signed_end;
                    findings.push(Finding {
                        rule_id: "PDF-SIG-SHADOW".to_string(),
                        severity: Severity::Critical,
                        page: 0,
                        obj_id,
                        message: format!(
                            "Digital signature /ByteRange covers only {} of {} bytes ({} unsigned trailing bytes — possible shadow-attack modification)",
                            signed_end, file_len, trailing
                        ),
                        detail: format!(
                            "sig_obj={} signed_end={} file_len={}",
                            obj_id, signed_end, file_len
                        ),
                    });
                }
            }
        });
    }
}

fn check_metadata_leaks(doc: &PdfDocument, findings: &mut Vec<Finding>) {
    let mut meta_entries: Vec<(u32, String, String)> = Vec::new();
    if let Some(info_ref) = doc.trailer.get("Info") {
        let obj_id = info_ref.as_ref().map(|(id, _)| id).unwrap_or(0);
        if let Some(dict) = doc.resolve(info_ref).and_then(|v| v.as_dict()) {
            for (k, v) in dict {
                if let Some(txt) = v.as_text() {
                    meta_entries.push((obj_id, format!("/Info /{}", k), txt));
                }
            }
        }
    }
    for (&id, val) in &doc.objects {
        if let PdfVal::Stream { dict, data } = val {
            if dict.get("Type").and_then(|v| v.as_name()) == Some("Metadata") {
                if let Ok(raw) = decode_stream_bytes(dict, data) {
                    let s = String::from_utf8_lossy(&raw).into_owned();
                    meta_entries.push((id, "/Metadata XMP".to_string(), s));
                }
            }
        }
    }

    for (obj_id, label, val) in meta_entries {
        let lower = val.to_ascii_lowercase();
        if lower.contains("/users/")
            || lower.contains("/home/")
            || lower.contains("c:\\users\\")
            || lower.contains("\\\\")
            || lower.contains(".internal")
            || lower.contains(".local")
        {
            findings.push(Finding {
                rule_id: "PDF-META-LEAK".to_string(),
                severity: Severity::Medium,
                page: 0,
                obj_id,
                message: format!("{} leaks local filesystem path or internal hostname", label),
                detail: format!("snippet={}", truncate(&val, 96)),
            });
        }
    }
}

/// Inspect embedded `/DCTDecode` JPEG image streams for EXIF APP1 (`0xFFE1`), GPS IFD (`0x8825`),
/// camera Make/Model/DateTime tags, XMP APP1, or JPEG COM (`0xFFFE`) metadata.
fn check_jpeg_exif_leaks(doc: &PdfDocument, findings: &mut Vec<Finding>) {
    for (&obj_id, val) in &doc.objects {
        let PdfVal::Stream { dict, data } = val else {
            continue;
        };
        let is_dct = match dict.get("Filter") {
            Some(PdfVal::Name(n)) => n == "DCTDecode",
            Some(PdfVal::Array(arr)) => arr.iter().any(|v| v.as_name() == Some("DCTDecode")),
            _ => false,
        };
        if !is_dct && !data.starts_with(&[0xff, 0xd8]) {
            continue;
        }
        if let Some((has_gps, tags)) = inspect_jpeg_exif(data) {
            findings.push(Finding {
                rule_id: "PDF-EXIF-GPS".to_string(),
                severity: if has_gps {
                    Severity::High
                } else {
                    Severity::Medium
                },
                page: 0,
                obj_id,
                message: if has_gps {
                    format!(
                        "Embedded JPEG image (obj {}) contains EXIF GPS geolocation metadata",
                        obj_id
                    )
                } else {
                    format!(
                        "Embedded JPEG image (obj {}) retains EXIF/XMP/COM metadata",
                        obj_id
                    )
                },
                detail: format!("tags={}", tags.join(",")),
            });
        }
    }
}

pub fn inspect_jpeg_exif(data: &[u8]) -> Option<(bool, Vec<String>)> {
    if data.len() < 4 || data[0] != 0xff || data[1] != 0xd8 {
        return None;
    }
    let mut pos = 2usize;
    let mut tags = Vec::new();
    let mut has_gps = false;

    while pos + 2 <= data.len() {
        while pos < data.len() && data[pos] == 0xff {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }
        let marker = data[pos];
        pos += 1;
        // Stop at Start of Scan (0xDA) or End of Image (0xD9)
        if marker == 0xda || marker == 0xd9 {
            break;
        }
        if marker == 0x01 || (0xd0..=0xd8).contains(&marker) {
            continue;
        }
        if pos + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            break;
        }
        let payload = &data[pos + 2..pos + seg_len];
        if marker == 0xe1 {
            if let Some(tiff) = payload.strip_prefix(b"Exif\0\0") {
                tags.push("EXIF".to_string());
                parse_tiff_ifd0(tiff, &mut has_gps, &mut tags);
            } else if payload.starts_with(b"http://ns.adobe.com/xap/") {
                tags.push("XMP-APP1".to_string());
            }
        } else if marker == 0xfe && !payload.is_empty() {
            tags.push("JPEG-COM".to_string());
        }
        pos += seg_len;
    }

    if tags.is_empty() {
        None
    } else {
        Some((has_gps, tags))
    }
}

fn parse_tiff_ifd0(tiff: &[u8], has_gps: &mut bool, tags: &mut Vec<String>) {
    if tiff.len() < 8 {
        return;
    }
    let le = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return,
    };
    let read_u16 = |off: usize| -> Option<u16> {
        let b = tiff.get(off..off + 2)?;
        Some(if le {
            u16::from_le_bytes([b[0], b[1]])
        } else {
            u16::from_be_bytes([b[0], b[1]])
        })
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let b = tiff.get(off..off + 4)?;
        Some(if le {
            u32::from_le_bytes([b[0], b[1], b[2], b[3]])
        } else {
            u32::from_be_bytes([b[0], b[1], b[2], b[3]])
        })
    };
    if read_u16(2) != Some(42) {
        return;
    }
    let Some(ifd0) = read_u32(4).map(|v| v as usize) else {
        return;
    };
    let Some(count) = read_u16(ifd0).map(|v| v as usize) else {
        return;
    };
    for i in 0..count.min(128) {
        let entry = ifd0 + 2 + i * 12;
        let Some(tag) = read_u16(entry) else {
            break;
        };
        match tag {
            0x010f => tags.push("Make".to_string()),
            0x0110 => tags.push("Model".to_string()),
            0x0131 => tags.push("Software".to_string()),
            0x0132 => tags.push("DateTime".to_string()),
            0x8769 => tags.push("ExifIFD".to_string()),
            0x8825 => {
                *has_gps = true;
                tags.push("GPSInfoIFD".to_string());
            }
            _ => {}
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    let clean: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.chars().count() <= max {
        clean
    } else {
        let prefix: String = clean.chars().take(max).collect();
        format!("{}...", prefix)
    }
}

pub fn format_xray_text(path: &str, rep: &XrayReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "pdfsurgeon xray :: {} (PDF {}, {} pages, {} revision(s), {} objects)\n",
        path, rep.version, rep.page_count, rep.revision_count, rep.object_count
    ));
    if rep.findings.is_empty() {
        out.push_str("PASS: 0 forensic or security findings.\n");
        return out;
    }
    for (i, f) in rep.findings.iter().enumerate() {
        out.push_str(&format!(
            "  {}. [{}] {} (page {}, obj {}) — {}\n     {}\n",
            i + 1,
            f.severity.as_str().to_ascii_uppercase(),
            f.rule_id,
            f.page,
            f.obj_id,
            f.message,
            f.detail
        ));
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for f in &rep.findings {
        *counts.entry(f.severity.as_str()).or_insert(0) += 1;
    }
    out.push_str(&format!(
        "SUMMARY: {} finding(s) (critical={}, high={}, medium={}, low={})\n",
        rep.findings.len(),
        counts.get("critical").copied().unwrap_or(0),
        counts.get("high").copied().unwrap_or(0),
        counts.get("medium").copied().unwrap_or(0),
        counts.get("low").copied().unwrap_or(0)
    ));
    out
}

pub fn format_xray_json(path: &str, rep: &XrayReport) -> String {
    let mut items = Vec::new();
    for f in &rep.findings {
        items.push(format!(
            "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"page\":{},\"obj_id\":{},\"message\":\"{}\",\"detail\":\"{}\"}}",
            json_escape(&f.rule_id),
            f.severity.as_str(),
            f.page,
            f.obj_id,
            json_escape(&f.message),
            json_escape(&f.detail),
        ));
    }
    format!(
        "{{\"file\":\"{}\",\"pdf_version\":\"{}\",\"pages\":{},\"revisions\":{},\"objects\":{},\"finding_count\":{},\"findings\":[{}]}}\n",
        json_escape(path),
        json_escape(&rep.version),
        rep.page_count,
        rep.revision_count,
        rep.object_count,
        rep.findings.len(),
        items.join(",")
    )
}

pub fn format_xray_github(path: &str, rep: &XrayReport) -> String {
    let mut out = String::new();
    for f in &rep.findings {
        let lvl = match f.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low => "notice",
        };
        out.push_str(&format!(
            "::{} file={},title={}::Page {} (obj {}): {} ({})\n",
            lvl, path, f.rule_id, f.page, f.obj_id, f.message, f.detail
        ));
    }
    out
}

pub fn format_xray_sarif(path: &str, rep: &XrayReport) -> String {
    let mut results = Vec::new();
    for f in &rep.findings {
        results.push(format!(
            "{{\"ruleId\":\"{}\",\"level\":\"{}\",\"message\":{{\"text\":\"{}\"}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":\"{}\"}},\"region\":{{\"startLine\":{}}}}}}}]}}",
            json_escape(&f.rule_id),
            f.severity.sarif_level(),
            json_escape(&format!("{} ({})", f.message, f.detail)),
            json_escape(path),
            f.page.max(1)
        ));
    }
    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"pdfsurgeon\",\"version\":\"{}\",\"informationUri\":\"https://github.com/Uhudsavasindankacanokcu2/pdfsurgeon\"}}}},\"results\":[{}]}}]}}\n",
        env!("CARGO_PKG_VERSION"),
        results.join(",")
    )
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            other => out.push(other),
        }
    }
    out
}
