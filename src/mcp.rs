//! Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for pdfsurgeon.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};

use crate::content::{extract_pages, pages_to_markdown};
use crate::diff::{diff_pdfs, format_diff_json};
use crate::forms::{fill_forms, format_forms_json, inspect_forms};
use crate::pdf::PdfDocument;
use crate::redact::{redact_pdf, scrub_pdf, RedactOptions};
use crate::verify::{format_verify_json, verify_signatures};
use crate::xray::{format_xray_json, json_escape, run_xray};

pub fn run_mcp_server() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line in stdin.lock().lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let id = extract_json_id(trimmed);
        let method = extract_json_str(trimmed, "method").unwrap_or_default();

        if method == "notifications/initialized" || method == "initialized" {
            continue;
        }

        let response = match method.as_str() {
            "initialize" => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"pdfsurgeon\",\"version\":\"{}\"}}}}}}",
                id,
                env!("CARGO_PKG_VERSION")
            ),
            "tools/list" => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{}]}}}}\n",
                id,
                tools_manifest()
            )
            .trim()
            .to_string(),
            "tools/call" => {
                let name = extract_json_str(trimmed, "name").unwrap_or_default();
                let res = dispatch_tool(&name, trimmed);
                match res {
                    Ok(text) => format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}],\"isError\":false}}}}",
                        id,
                        json_escape(&text)
                    ),
                    Err(err) => format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"{}\"}}],\"isError\":true}}}}",
                        id,
                        json_escape(&err)
                    ),
                }
            }
            _ => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"method not found: {}\"}}}}",
                id,
                json_escape(&method)
            ),
        };
        writeln!(out, "{}", response)?;
        out.flush()?;
    }
    Ok(())
}

fn tools_manifest() -> &'static str {
    concat!(
        "{\"name\":\"pdfsurgeon_xray\",\"description\":\"Audit a PDF for fake black-box redactions, hidden %%EOF revisions, invisible prompt injections, active JS/Launch triggers, signature ByteRange shadow attacks, and metadata leaks.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"reveal\":{\"type\":\"boolean\"}},\"required\":[\"path\"]}},",
        "{\"name\":\"pdfsurgeon_extract\",\"description\":\"Extract visible reading-order Markdown text from a PDF (filtering invisible prompt injections).\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},",
        "{\"name\":\"pdfsurgeon_forms\",\"description\":\"List all AcroForm fields, types, current values, and page coordinates in a PDF.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}},",
        "{\"name\":\"pdfsurgeon_fill\",\"description\":\"Fill AcroForm fields in a PDF and write a clean output PDF with generated appearance streams.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"output\":{\"type\":\"string\"},\"field\":{\"type\":\"string\"},\"value\":{\"type\":\"string\"},\"flatten\":{\"type\":\"boolean\"}},\"required\":[\"path\",\"output\",\"field\",\"value\"]}},",
        "{\"name\":\"pdfsurgeon_redact\",\"description\":\"Physically purge matching text or PII from PDF content streams, collapse %%EOF history, strip metadata, and self-verify zero leaks.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"output\":{\"type\":\"string\"},\"text\":{\"type\":\"string\"},\"pii\":{\"type\":\"boolean\"}},\"required\":[\"path\",\"output\"]}},",
        "{\"name\":\"pdfsurgeon_scrub\",\"description\":\"Scrub invisible prompt-injection text, active scripts, metadata, and incremental history from a PDF while preserving visible content.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"},\"output\":{\"type\":\"string\"}},\"required\":[\"path\",\"output\"]}},",
        "{\"name\":\"pdfsurgeon_diff\",\"description\":\"Diff two PDF versions across page reflows and flag financial, numeric, and modal obligation shifts.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"old_path\":{\"type\":\"string\"},\"new_path\":{\"type\":\"string\"}},\"required\":[\"old_path\",\"new_path\"]}},",
        "{\"name\":\"pdfsurgeon_verify\",\"description\":\"Verify PDF PKCS#7/CMS digital signatures, /ByteRange SHA-256/384/512 digest integrity, RSA cryptographic signature math, X.509 signer details, and unsigned trailing shadow bytes.\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"path\":{\"type\":\"string\"}},\"required\":[\"path\"]}}"
    )
}

fn dispatch_tool(name: &str, raw_json: &str) -> Result<String, String> {
    match name {
        "pdfsurgeon_xray" => {
            let path = extract_json_str(raw_json, "path").ok_or("missing path")?;
            let reveal = extract_json_bool(raw_json, "reveal").unwrap_or(false);
            let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {}", path, e))?;
            let doc = PdfDocument::parse(&bytes).map_err(|e| e.to_string())?;
            let rep = run_xray(&doc, reveal);
            Ok(format_xray_json(&path, &rep))
        }
        "pdfsurgeon_extract" => {
            let path = extract_json_str(raw_json, "path").ok_or("missing path")?;
            let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {}", path, e))?;
            let doc = PdfDocument::parse(&bytes).map_err(|e| e.to_string())?;
            let pages = extract_pages(&doc.objects, &doc.trailer);
            Ok(pages_to_markdown(&pages))
        }
        "pdfsurgeon_forms" => {
            let path = extract_json_str(raw_json, "path").ok_or("missing path")?;
            let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {}", path, e))?;
            let doc = PdfDocument::parse(&bytes).map_err(|e| e.to_string())?;
            let fields = inspect_forms(&doc);
            Ok(format_forms_json(&path, &fields))
        }
        "pdfsurgeon_fill" => {
            let path = extract_json_str(raw_json, "path").ok_or("missing path")?;
            let output = extract_json_str(raw_json, "output").ok_or("missing output")?;
            let field = extract_json_str(raw_json, "field").ok_or("missing field")?;
            let value = extract_json_str(raw_json, "value").ok_or("missing value")?;
            let flatten = extract_json_bool(raw_json, "flatten").unwrap_or(false);
            let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {}", path, e))?;
            let doc = PdfDocument::parse(&bytes).map_err(|e| e.to_string())?;
            let mut map = BTreeMap::new();
            map.insert(field, value);
            let (out_bytes, count) = fill_forms(&doc, &map, flatten).map_err(|e| e.to_string())?;
            std::fs::write(&output, &out_bytes).map_err(|e| format!("write {}: {}", output, e))?;
            Ok(format!(
                "{{\"output\":\"{}\",\"filled_fields\":{},\"flattened\":{},\"bytes\":{}}}",
                json_escape(&output),
                count,
                flatten,
                out_bytes.len()
            ))
        }
        "pdfsurgeon_redact" => {
            let path = extract_json_str(raw_json, "path").ok_or("missing path")?;
            let output = extract_json_str(raw_json, "output").ok_or("missing output")?;
            let text = extract_json_str(raw_json, "text");
            let pii = extract_json_bool(raw_json, "pii").unwrap_or(false);
            let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {}", path, e))?;
            let doc = PdfDocument::parse(&bytes).map_err(|e| e.to_string())?;
            let opts = RedactOptions {
                literals: text.into_iter().collect(),
                redact_pii: pii,
                boxes: Vec::new(),
                scrub_metadata: true,
            };
            let res = redact_pdf(&doc, &opts).map_err(|e| e.to_string())?;
            std::fs::write(&output, &res.output_bytes)
                .map_err(|e| format!("write {}: {}", output, e))?;
            Ok(format!(
                "{{\"output\":\"{}\",\"redacted_spans\":{},\"collapsed_revisions\":{},\"residual_findings\":{},\"bytes\":{}}}",
                json_escape(&output),
                res.redacted_spans,
                res.collapsed_revisions,
                res.residual_findings,
                res.output_bytes.len()
            ))
        }
        "pdfsurgeon_scrub" => {
            let path = extract_json_str(raw_json, "path").ok_or("missing path")?;
            let output = extract_json_str(raw_json, "output").ok_or("missing output")?;
            let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {}", path, e))?;
            let doc = PdfDocument::parse(&bytes).map_err(|e| e.to_string())?;
            let res = scrub_pdf(&doc).map_err(|e| e.to_string())?;
            std::fs::write(&output, &res.output_bytes)
                .map_err(|e| format!("write {}: {}", output, e))?;
            Ok(format!(
                "{{\"output\":\"{}\",\"scrubbed_ops\":{},\"collapsed_revisions\":{},\"residual_findings\":{},\"bytes\":{}}}",
                json_escape(&output),
                res.scrubbed_ops,
                res.collapsed_revisions,
                res.residual_findings,
                res.output_bytes.len()
            ))
        }
        "pdfsurgeon_diff" => {
            let old_path = extract_json_str(raw_json, "old_path").ok_or("missing old_path")?;
            let new_path = extract_json_str(raw_json, "new_path").ok_or("missing new_path")?;
            let old_b =
                std::fs::read(&old_path).map_err(|e| format!("read {}: {}", old_path, e))?;
            let new_b =
                std::fs::read(&new_path).map_err(|e| format!("read {}: {}", new_path, e))?;
            let old_doc = PdfDocument::parse(&old_b).map_err(|e| e.to_string())?;
            let new_doc = PdfDocument::parse(&new_b).map_err(|e| e.to_string())?;
            let rep = diff_pdfs(&old_doc, &new_doc);
            Ok(format_diff_json(&old_path, &new_path, &rep))
        }
        "pdfsurgeon_verify" => {
            let path = extract_json_str(raw_json, "path").ok_or("missing path")?;
            let bytes = std::fs::read(&path).map_err(|e| format!("read {}: {}", path, e))?;
            let doc = PdfDocument::parse(&bytes).map_err(|e| e.to_string())?;
            let rep = verify_signatures(&doc);
            Ok(format_verify_json(&path, &rep))
        }
        other => Err(format!("unknown tool: {}", other)),
    }
}

fn extract_json_id(s: &str) -> String {
    let key = "\"id\"";
    let Some(pos) = s.find(key) else {
        return "null".to_string();
    };
    let rest = &s[pos + key.len()..];
    let Some(colon) = rest.find(':') else {
        return "null".to_string();
    };
    let val = rest[colon + 1..].trim_start();
    if let Some(after) = val.strip_prefix('"') {
        if let Some(end) = after.find('"') {
            return format!("\"{}\"", &after[..end]);
        }
    }
    let num: String = val
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    if num.is_empty() {
        "null".to_string()
    } else {
        num
    }
}

pub fn extract_json_str(s: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let mut search = s;
    while let Some(pos) = search.find(&pat) {
        let rest = &search[pos + pat.len()..];
        let trimmed = rest.trim_start();
        if let Some(after_colon) = trimmed.strip_prefix(':') {
            let v = after_colon.trim_start();
            if let Some(body) = v.strip_prefix('"') {
                let mut out = String::new();
                let mut chars = body.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        match chars.next() {
                            Some('n') => out.push('\n'),
                            Some('r') => out.push('\r'),
                            Some('t') => out.push('\t'),
                            Some('"') => out.push('"'),
                            Some('\\') => out.push('\\'),
                            Some(other) => out.push(other),
                            None => break,
                        }
                    } else if c == '"' {
                        return Some(out);
                    } else {
                        out.push(c);
                    }
                }
            }
        }
        search = &search[pos + pat.len()..];
    }
    None
}

fn extract_json_bool(s: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{}\"", key);
    let pos = s.find(&pat)?;
    let rest = s[pos + pat.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}
