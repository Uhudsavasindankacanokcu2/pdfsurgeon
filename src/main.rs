use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::process;

use pdfsurgeon::content::{extract_pages, pages_to_markdown, Rect};
use pdfsurgeon::diff::{diff_pdfs, format_diff_html, format_diff_json, format_diff_text};
use pdfsurgeon::forms::{fill_forms, format_forms_json, format_forms_text, inspect_forms};
use pdfsurgeon::mcp::run_mcp_server;
use pdfsurgeon::pdf::PdfDocument;
use pdfsurgeon::redact::{redact_pdf, scrub_pdf, RedactOptions};
use pdfsurgeon::selftest::{run_bench, run_self_tests};
use pdfsurgeon::verify::{format_verify_json, format_verify_text, verify_signatures};
use pdfsurgeon::xray::{
    format_xray_github, format_xray_json, format_xray_sarif, format_xray_text, json_escape,
    run_xray, Severity,
};

fn usage() {
    println!(
        "pdfsurgeon {} — Pure-Rust surgical PDF engine for humans and AI agents

USAGE:
  pdfsurgeon xray <file.pdf> [--reveal] [--format text|json|sarif|github] [--fail-on low|medium|high|critical]
  pdfsurgeon redact <in.pdf> -o <out.pdf> [--text S]... [--pii] [--box page:x0,y0,x1,y1]... [--keep-metadata]
  pdfsurgeon scrub <in.pdf> -o <out.pdf>
  pdfsurgeon forms <file.pdf> [--format text|json]
  pdfsurgeon fill <in.pdf> -o <out.pdf> [--data fields.json] [--set key=value]... [--flatten]
  pdfsurgeon diff <old.pdf> <new.pdf> [--format text|json] [--html report.html]
  pdfsurgeon verify <file.pdf> [--format text|json] [--fail-on-invalid]
  pdfsurgeon extract <file.pdf> [--format markdown|json]
  pdfsurgeon mcp
  pdfsurgeon test
  pdfsurgeon bench [--pages N] [--iterations N]
  pdfsurgeon version",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return;
    }
    let code = match args[0].as_str() {
        "xray" => cmd_xray(&args[1..]),
        "redact" => cmd_redact(&args[1..]),
        "scrub" => cmd_scrub(&args[1..]),
        "forms" => cmd_forms(&args[1..]),
        "fill" => cmd_fill(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "extract" => cmd_extract(&args[1..]),
        "mcp" => match run_mcp_server() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("pdfsurgeon mcp error: {}", e);
                1
            }
        },
        "test" => match run_self_tests() {
            Ok(n) => {
                println!("PASS: {}/{} pdfsurgeon self-tests passed.", n, n);
                0
            }
            Err(e) => {
                eprintln!("FAIL: {}", e);
                1
            }
        },
        "bench" => cmd_bench(&args[1..]),
        "version" | "--version" | "-V" => {
            println!("pdfsurgeon {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        other => {
            eprintln!("unknown subcommand: {}", other);
            usage();
            2
        }
    };
    process::exit(code);
}

fn cmd_xray(args: &[String]) -> i32 {
    let mut path = String::new();
    let mut reveal = false;
    let mut format = "text".to_string();
    let mut fail_on: Option<Severity> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--reveal" => reveal = true,
            "--format" if i + 1 < args.len() => {
                i += 1;
                format = args[i].clone();
            }
            "--fail-on" if i + 1 < args.len() => {
                i += 1;
                fail_on = Severity::parse(&args[i]);
                if fail_on.is_none() {
                    eprintln!("invalid --fail-on severity: {}", args[i]);
                    return 2;
                }
            }
            s if !s.starts_with('-') && path.is_empty() => path = s.to_string(),
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    if path.is_empty() {
        eprintln!("usage: pdfsurgeon xray <file.pdf>");
        return 2;
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", path, e);
            return 1;
        }
    };
    let doc = match PdfDocument::parse(&bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", path, e);
            return 1;
        }
    };
    let rep = run_xray(&doc, reveal);
    let out = match format.as_str() {
        "json" => format_xray_json(&path, &rep),
        "sarif" => format_xray_sarif(&path, &rep),
        "github" => format_xray_github(&path, &rep),
        _ => format_xray_text(&path, &rep),
    };
    print!("{}", out);
    if let Some(threshold) = fail_on {
        if rep.findings.iter().any(|f| f.severity >= threshold) {
            return 1;
        }
    }
    0
}

fn cmd_redact(args: &[String]) -> i32 {
    let mut input = String::new();
    let mut output = String::new();
    let mut literals = Vec::new();
    let mut redact_pii = false;
    let mut boxes = Vec::new();
    let mut scrub_metadata = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" if i + 1 < args.len() => {
                i += 1;
                output = args[i].clone();
            }
            "--text" if i + 1 < args.len() => {
                i += 1;
                literals.push(args[i].clone());
            }
            "--pii" => redact_pii = true,
            "--keep-metadata" => scrub_metadata = false,
            "--box" if i + 1 < args.len() => {
                i += 1;
                match parse_box_arg(&args[i]) {
                    Ok(b) => boxes.push(b),
                    Err(e) => {
                        eprintln!("invalid --box: {}", e);
                        return 2;
                    }
                }
            }
            s if !s.starts_with('-') && input.is_empty() => input = s.to_string(),
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    if input.is_empty() || output.is_empty() {
        eprintln!("usage: pdfsurgeon redact <in.pdf> -o <out.pdf> [--text S] [--pii] [--box page:x0,y0,x1,y1]");
        return 2;
    }
    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", input, e);
            return 1;
        }
    };
    let doc = match PdfDocument::parse(&bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", input, e);
            return 1;
        }
    };
    let opts = RedactOptions {
        literals,
        redact_pii,
        boxes,
        scrub_metadata,
    };
    match redact_pdf(&doc, &opts) {
        Ok(res) => {
            if let Err(e) = fs::write(&output, &res.output_bytes) {
                eprintln!("cannot write {}: {}", output, e);
                return 1;
            }
            println!(
                "REDACTED: {} -> {} ({} span(s) purged, {} revision(s) collapsed, {} residual findings, {} bytes)",
                input,
                output,
                res.redacted_spans,
                res.collapsed_revisions,
                res.residual_findings,
                res.output_bytes.len()
            );
            0
        }
        Err(e) => {
            eprintln!("redact failed: {}", e);
            1
        }
    }
}

fn parse_box_arg(s: &str) -> Result<(usize, Rect), String> {
    let (p_str, coords) = s.split_once(':').ok_or("expected page:x0,y0,x1,y1")?;
    let page = p_str.parse::<usize>().map_err(|_| "invalid page number")?;
    let nums: Vec<f64> = coords
        .split(',')
        .map(|n| n.trim().parse::<f64>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid box coordinates")?;
    if nums.len() != 4 {
        return Err("box needs exactly 4 coordinates".to_string());
    }
    Ok((page, Rect::normalized(nums[0], nums[1], nums[2], nums[3])))
}

fn cmd_scrub(args: &[String]) -> i32 {
    let mut input = String::new();
    let mut output = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" if i + 1 < args.len() => {
                i += 1;
                output = args[i].clone();
            }
            s if !s.starts_with('-') && input.is_empty() => input = s.to_string(),
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    if input.is_empty() || output.is_empty() {
        eprintln!("usage: pdfsurgeon scrub <in.pdf> -o <out.pdf>");
        return 2;
    }
    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", input, e);
            return 1;
        }
    };
    let doc = match PdfDocument::parse(&bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", input, e);
            return 1;
        }
    };
    match scrub_pdf(&doc) {
        Ok(res) => {
            if let Err(e) = fs::write(&output, &res.output_bytes) {
                eprintln!("cannot write {}: {}", output, e);
                return 1;
            }
            println!(
                "SCRUBBED: {} -> {} ({} hidden/active op(s) stripped, {} revision(s) collapsed, {} residual findings)",
                input, output, res.scrubbed_ops, res.collapsed_revisions, res.residual_findings
            );
            0
        }
        Err(e) => {
            eprintln!("scrub failed: {}", e);
            1
        }
    }
}

fn cmd_forms(args: &[String]) -> i32 {
    let mut path = String::new();
    let mut format = "text".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                i += 1;
                format = args[i].clone();
            }
            s if !s.starts_with('-') && path.is_empty() => path = s.to_string(),
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    if path.is_empty() {
        eprintln!("usage: pdfsurgeon forms <file.pdf>");
        return 2;
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", path, e);
            return 1;
        }
    };
    let doc = match PdfDocument::parse(&bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", path, e);
            return 1;
        }
    };
    let fields = inspect_forms(&doc);
    if format == "json" {
        print!("{}", format_forms_json(&path, &fields));
    } else {
        print!("{}", format_forms_text(&path, &fields));
    }
    0
}

fn cmd_fill(args: &[String]) -> i32 {
    let mut input = String::new();
    let mut output = String::new();
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    let mut flatten = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" | "--output" if i + 1 < args.len() => {
                i += 1;
                output = args[i].clone();
            }
            "--flatten" => flatten = true,
            "--set" if i + 1 < args.len() => {
                i += 1;
                if let Some((k, v)) = args[i].split_once('=') {
                    values.insert(k.to_string(), v.to_string());
                } else {
                    eprintln!("--set expects key=value");
                    return 2;
                }
            }
            "--data" if i + 1 < args.len() => {
                i += 1;
                let raw = match fs::read_to_string(&args[i]) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("cannot read {}: {}", args[i], e);
                        return 1;
                    }
                };
                for (k, v) in parse_flat_json_object(&raw) {
                    values.insert(k, v);
                }
            }
            s if !s.starts_with('-') && input.is_empty() => input = s.to_string(),
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    if input.is_empty() || output.is_empty() {
        eprintln!("usage: pdfsurgeon fill <in.pdf> -o <out.pdf> [--data fields.json] [--set k=v] [--flatten]");
        return 2;
    }
    let bytes = match fs::read(&input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", input, e);
            return 1;
        }
    };
    let doc = match PdfDocument::parse(&bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", input, e);
            return 1;
        }
    };
    match fill_forms(&doc, &values, flatten) {
        Ok((out_bytes, count)) => {
            if let Err(e) = fs::write(&output, &out_bytes) {
                eprintln!("cannot write {}: {}", output, e);
                return 1;
            }
            println!(
                "FILLED: {} -> {} ({} field(s), flatten={}, {} bytes)",
                input,
                output,
                count,
                flatten,
                out_bytes.len()
            );
            0
        }
        Err(e) => {
            eprintln!("fill failed: {}", e);
            1
        }
    }
}

fn parse_flat_json_object(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            if let Some((k, next)) = read_json_quoted(raw, i) {
                i = next;
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b':' {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b'"' {
                        if let Some((v, next_v)) = read_json_quoted(raw, i) {
                            map.insert(k, v);
                            i = next_v;
                            continue;
                        }
                    } else {
                        let start = i;
                        while i < bytes.len() && bytes[i] != b',' && bytes[i] != b'}' {
                            i += 1;
                        }
                        let v = raw[start..i].trim().to_string();
                        if !v.is_empty() {
                            map.insert(k, v);
                        }
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    map
}

fn read_json_quoted(s: &str, start: usize) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut iter = s[start + 1..].char_indices();
    while let Some((off, c)) = iter.next() {
        if c == '\\' {
            if let Some((_, esc)) = iter.next() {
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    other => out.push(other),
                }
            }
        } else if c == '"' {
            return Some((out, start + 1 + off + 1));
        } else {
            out.push(c);
        }
    }
    None
}

fn cmd_diff(args: &[String]) -> i32 {
    let mut old_path = String::new();
    let mut new_path = String::new();
    let mut format = "text".to_string();
    let mut html_out: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                i += 1;
                format = args[i].clone();
            }
            "--html" if i + 1 < args.len() => {
                i += 1;
                html_out = Some(args[i].clone());
            }
            s if !s.starts_with('-') => {
                if old_path.is_empty() {
                    old_path = s.to_string();
                } else if new_path.is_empty() {
                    new_path = s.to_string();
                }
            }
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    if old_path.is_empty() || new_path.is_empty() {
        eprintln!(
            "usage: pdfsurgeon diff <old.pdf> <new.pdf> [--format text|json] [--html report.html]"
        );
        return 2;
    }
    let b1 = match fs::read(&old_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", old_path, e);
            return 1;
        }
    };
    let b2 = match fs::read(&new_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", new_path, e);
            return 1;
        }
    };
    let d1 = match PdfDocument::parse(&b1) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", old_path, e);
            return 1;
        }
    };
    let d2 = match PdfDocument::parse(&b2) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", new_path, e);
            return 1;
        }
    };
    let rep = diff_pdfs(&d1, &d2);
    if let Some(hp) = html_out {
        let html = format_diff_html(&old_path, &new_path, &rep);
        if let Err(e) = fs::write(&hp, html) {
            eprintln!("cannot write {}: {}", hp, e);
            return 1;
        }
    }
    if format == "json" {
        print!("{}", format_diff_json(&old_path, &new_path, &rep));
    } else {
        print!("{}", format_diff_text(&old_path, &new_path, &rep));
    }
    0
}

fn cmd_extract(args: &[String]) -> i32 {
    let mut path = String::new();
    let mut format = "markdown".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                i += 1;
                format = args[i].clone();
            }
            s if !s.starts_with('-') && path.is_empty() => path = s.to_string(),
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    if path.is_empty() {
        eprintln!("usage: pdfsurgeon extract <file.pdf> [--format markdown|json]");
        return 2;
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", path, e);
            return 1;
        }
    };
    let doc = match PdfDocument::parse(&bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", path, e);
            return 1;
        }
    };
    let pages = extract_pages(&doc.objects, &doc.trailer);
    if format == "json" {
        let md = pages_to_markdown(&pages);
        println!(
            "{{\"file\":\"{}\",\"pages\":{},\"markdown\":\"{}\"}}",
            json_escape(&path),
            pages.len(),
            json_escape(&md)
        );
    } else {
        println!("{}", pages_to_markdown(&pages));
    }
    0
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut path = String::new();
    let mut format = "text".to_string();
    let mut fail_on_invalid = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" if i + 1 < args.len() => {
                i += 1;
                format = args[i].clone();
            }
            "--json" => format = "json".to_string(),
            "--fail-on-invalid" => fail_on_invalid = true,
            s if !s.starts_with('-') && path.is_empty() => path = s.to_string(),
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    if path.is_empty() {
        eprintln!("usage: pdfsurgeon verify <file.pdf> [--format text|json] [--fail-on-invalid]");
        return 2;
    }
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("cannot read {}: {}", path, e);
            return 1;
        }
    };
    let doc = match PdfDocument::parse(&bytes) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("cannot parse {}: {}", path, e);
            return 1;
        }
    };
    let rep = verify_signatures(&doc);
    match format.as_str() {
        "json" => print!("{}", format_verify_json(&path, &rep)),
        _ => print!("{}", format_verify_text(&path, &rep)),
    }
    if fail_on_invalid && !rep.all_valid {
        return 1;
    }
    0
}

fn cmd_bench(args: &[String]) -> i32 {
    let mut pages = 25usize;
    let mut iterations = 20usize;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pages" if i + 1 < args.len() => {
                i += 1;
                pages = args[i].parse().unwrap_or(25);
            }
            "--iterations" if i + 1 < args.len() => {
                i += 1;
                iterations = args[i].parse().unwrap_or(20);
            }
            other => {
                eprintln!("unexpected argument: {}", other);
                return 2;
            }
        }
        i += 1;
    }
    match run_bench(pages, iterations) {
        Ok(s) => {
            print!("{}", s);
            0
        }
        Err(e) => {
            eprintln!("bench failed: {}", e);
            1
        }
    }
}
