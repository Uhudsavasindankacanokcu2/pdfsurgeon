//! Reflow-tolerant PDF contract & document diff engine with modal/numeric shift flags
//! and offline standalone HTML redline report generation.

use std::collections::BTreeMap;

use crate::content::{extract_pages, PageInfo};
use crate::pdf::PdfDocument;
use crate::xray::json_escape;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffKind {
    Insert,
    Delete,
    Replace,
}

#[derive(Debug, Clone)]
pub struct DiffHunk {
    pub kind: DiffKind,
    pub old_page: usize,
    pub new_page: usize,
    pub old_text: String,
    pub new_text: String,
    pub risk_tags: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PdfDiffReport {
    pub old_pages: usize,
    pub new_pages: usize,
    pub old_tokens: usize,
    pub new_tokens: usize,
    pub hunks: Vec<DiffHunk>,
}

#[derive(Debug, Clone)]
struct Token {
    word: String,
    page: usize,
}

pub fn diff_pdfs(old_doc: &PdfDocument, new_doc: &PdfDocument) -> PdfDiffReport {
    let old_pages = extract_pages(&old_doc.objects, &old_doc.trailer);
    let new_pages = extract_pages(&new_doc.objects, &new_doc.trailer);

    let old_tokens = tokenize_pages_reflow(&old_pages);
    let new_tokens = tokenize_pages_reflow(&new_pages);

    let ops = lcs_diff(&old_tokens, &new_tokens);
    let hunks = coalesce_hunks(&ops);

    PdfDiffReport {
        old_pages: old_pages.len(),
        new_pages: new_pages.len(),
        old_tokens: old_tokens.len(),
        new_tokens: new_tokens.len(),
        hunks,
    }
}

/// Extract reading-order tokens across all pages while filtering repeating headers/footers
/// and standalone page-number tokens so page reflows do not create noisy false diffs.
fn tokenize_pages_reflow(pages: &[PageInfo]) -> Vec<Token> {
    let mut line_freq: BTreeMap<String, usize> = BTreeMap::new();
    let mut per_page_lines: Vec<(usize, Vec<String>)> = Vec::new();

    for page in pages {
        let mut visible: Vec<_> = page
            .spans
            .iter()
            .filter(|s| s.render_mode != 3 && s.font_size >= 1.5)
            .collect();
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
        let lines: Vec<String> = visible
            .into_iter()
            .map(|s| s.text.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if pages.len() >= 3 {
            if let Some(first) = lines.first() {
                *line_freq.entry(first.clone()).or_insert(0) += 1;
            }
            if let Some(last) = lines.last() {
                *line_freq.entry(last.clone()).or_insert(0) += 1;
            }
        }
        per_page_lines.push((page.number, lines));
    }

    let mut tokens = Vec::new();
    for (pnum, lines) in per_page_lines {
        for line in lines {
            if pages.len() >= 3 && line_freq.get(&line).copied().unwrap_or(0) >= 3 {
                continue; // strip repeating running header/footer
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("page ") && lower.split_whitespace().count() <= 4 {
                continue;
            }
            for w in line.split_whitespace() {
                tokens.push(Token {
                    word: w.to_string(),
                    page: pnum,
                });
            }
        }
    }
    tokens
}

enum EditOp<'a> {
    Equal(&'a Token, &'a Token),
    Delete(&'a Token),
    Insert(&'a Token),
}

fn lcs_diff<'a>(a: &'a [Token], b: &'a [Token]) -> Vec<EditOp<'a>> {
    // Strip common prefix and suffix first for fast performance on large contracts
    let mut prefix = 0usize;
    while prefix < a.len() && prefix < b.len() && a[prefix].word == b[prefix].word {
        prefix += 1;
    }
    let mut a_end = a.len();
    let mut b_end = b.len();
    while a_end > prefix && b_end > prefix && a[a_end - 1].word == b[b_end - 1].word {
        a_end -= 1;
        b_end -= 1;
    }

    let mut ops = Vec::with_capacity(a.len() + b.len());
    for i in 0..prefix {
        ops.push(EditOp::Equal(&a[i], &b[i]));
    }

    let am = &a[prefix..a_end];
    let bm = &b[prefix..b_end];
    let n = am.len();
    let m = bm.len();

    if n * m <= 2_500_000 {
        let mut dp = vec![0u32; (n + 1) * (m + 1)];
        let stride = m + 1;
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                if am[i].word == bm[j].word {
                    dp[i * stride + j] = dp[(i + 1) * stride + (j + 1)] + 1;
                } else {
                    dp[i * stride + j] = dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)]);
                }
            }
        }
        let mut i = 0;
        let mut j = 0;
        while i < n && j < m {
            if am[i].word == bm[j].word {
                ops.push(EditOp::Equal(&am[i], &bm[j]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
                ops.push(EditOp::Delete(&am[i]));
                i += 1;
            } else {
                ops.push(EditOp::Insert(&bm[j]));
                j += 1;
            }
        }
        while i < n {
            ops.push(EditOp::Delete(&am[i]));
            i += 1;
        }
        while j < m {
            ops.push(EditOp::Insert(&bm[j]));
            j += 1;
        }
    } else {
        // Fallback linear sync for massive >500-page diffs
        for t in am {
            ops.push(EditOp::Delete(t));
        }
        for t in bm {
            ops.push(EditOp::Insert(t));
        }
    }

    for k in 0..(a.len() - a_end) {
        ops.push(EditOp::Equal(&a[a_end + k], &b[b_end + k]));
    }
    ops
}

fn coalesce_hunks(ops: &[EditOp<'_>]) -> Vec<DiffHunk> {
    let mut hunks = Vec::new();
    let mut del_words: Vec<String> = Vec::new();
    let mut ins_words: Vec<String> = Vec::new();
    let mut old_page = 1usize;
    let mut new_page = 1usize;

    let flush = |del: &mut Vec<String>,
                 ins: &mut Vec<String>,
                 opg: usize,
                 npg: usize,
                 out: &mut Vec<DiffHunk>| {
        if del.is_empty() && ins.is_empty() {
            return;
        }
        let old_text = del.join(" ");
        let new_text = ins.join(" ");
        let kind = match (del.is_empty(), ins.is_empty()) {
            (false, false) => DiffKind::Replace,
            (false, true) => DiffKind::Delete,
            (true, false) => DiffKind::Insert,
            (true, true) => return,
        };
        let risk_tags = classify_shift(&old_text, &new_text);
        out.push(DiffHunk {
            kind,
            old_page: opg,
            new_page: npg,
            old_text,
            new_text,
            risk_tags,
        });
        del.clear();
        ins.clear();
    };

    for op in ops {
        match op {
            EditOp::Equal(ot, nt) => {
                flush(
                    &mut del_words,
                    &mut ins_words,
                    old_page,
                    new_page,
                    &mut hunks,
                );
                old_page = ot.page;
                new_page = nt.page;
            }
            EditOp::Delete(ot) => {
                if del_words.is_empty() {
                    old_page = ot.page;
                }
                del_words.push(ot.word.clone());
            }
            EditOp::Insert(nt) => {
                if ins_words.is_empty() {
                    new_page = nt.page;
                }
                ins_words.push(nt.word.clone());
            }
        }
    }
    flush(
        &mut del_words,
        &mut ins_words,
        old_page,
        new_page,
        &mut hunks,
    );
    hunks
}

fn classify_shift(old_text: &str, new_text: &str) -> Vec<String> {
    let mut tags = Vec::new();
    let ol = old_text.to_ascii_lowercase();
    let nl = new_text.to_ascii_lowercase();
    let combined = format!("{} {}", ol, nl);

    if combined.chars().any(|c| c.is_ascii_digit()) {
        if combined.contains('$')
            || combined.contains("usd")
            || combined.contains("eur")
            || combined.contains('%')
        {
            tags.push("FINANCIAL-CHANGE".to_string());
        } else {
            tags.push("NUMERIC-CHANGE".to_string());
        }
    }
    let modals = [
        "shall",
        "must",
        "may",
        "will",
        "not",
        "without",
        "sole",
        "exclusive",
        "irrevocable",
    ];
    for m in modals {
        let in_old = ol
            .split_whitespace()
            .any(|w| w.trim_matches(|c: char| !c.is_alphabetic()) == m);
        let in_new = nl
            .split_whitespace()
            .any(|w| w.trim_matches(|c: char| !c.is_alphabetic()) == m);
        if in_old != in_new {
            tags.push("MODAL-OBLIGATION-SHIFT".to_string());
            break;
        }
    }
    let traps = [
        "arbitration",
        "indemnify",
        "non-compete",
        "auto-renew",
        "perpetual",
        "waive",
        "intellectual property",
    ];
    for t in traps {
        if nl.contains(t) && !ol.contains(t) {
            tags.push(format!("NEW-CLAUSE:{}", t.to_ascii_uppercase()));
        }
    }
    tags
}

pub fn format_diff_text(old_path: &str, new_path: &str, rep: &PdfDiffReport) -> String {
    let mut out = format!(
        "pdfsurgeon diff :: {} ({}p, {} words) -> {} ({}p, {} words)\n",
        old_path, rep.old_pages, rep.old_tokens, new_path, rep.new_pages, rep.new_tokens
    );
    if rep.hunks.is_empty() {
        out.push_str("IDENTICAL: 0 textual differences across page reflows.\n");
        return out;
    }
    for (i, h) in rep.hunks.iter().enumerate() {
        let tag_str = if h.risk_tags.is_empty() {
            String::new()
        } else {
            format!(" [{}]", h.risk_tags.join(", "))
        };
        out.push_str(&format!(
            "  {}. {:?} (p.{} -> p.{}){}\n",
            i + 1,
            h.kind,
            h.old_page,
            h.new_page,
            tag_str
        ));
        if !h.old_text.is_empty() {
            out.push_str(&format!("     - {}\n", h.old_text));
        }
        if !h.new_text.is_empty() {
            out.push_str(&format!("     + {}\n", h.new_text));
        }
    }
    out.push_str(&format!("SUMMARY: {} change hunk(s)\n", rep.hunks.len()));
    out
}

pub fn format_diff_json(old_path: &str, new_path: &str, rep: &PdfDiffReport) -> String {
    let mut items = Vec::new();
    for h in &rep.hunks {
        let tags: Vec<String> = h
            .risk_tags
            .iter()
            .map(|t| format!("\"{}\"", json_escape(t)))
            .collect();
        items.push(format!(
            "{{\"kind\":\"{:?}\",\"old_page\":{},\"new_page\":{},\"old_text\":\"{}\",\"new_text\":\"{}\",\"risk_tags\":[{}]}}",
            h.kind,
            h.old_page,
            h.new_page,
            json_escape(&h.old_text),
            json_escape(&h.new_text),
            tags.join(",")
        ));
    }
    format!(
        "{{\"old_file\":\"{}\",\"new_file\":\"{}\",\"old_pages\":{},\"new_pages\":{},\"change_count\":{},\"changes\":[{}]}}\n",
        json_escape(old_path),
        json_escape(new_path),
        rep.old_pages,
        rep.new_pages,
        rep.hunks.len(),
        items.join(",")
    )
}

pub fn format_diff_html(old_path: &str, new_path: &str, rep: &PdfDiffReport) -> String {
    let mut rows = String::new();
    for (i, h) in rep.hunks.iter().enumerate() {
        let badges: String = h
            .risk_tags
            .iter()
            .map(|t| format!("<span class=\"tag\">{}</span>", html_escape(t)))
            .collect();
        rows.push_str(&format!(
            "<tr><td>{}</td><td>p.{} &rarr; p.{}</td><td class=\"del\">{}</td><td class=\"ins\">{}</td><td>{}</td></tr>\n",
            i + 1,
            h.old_page,
            h.new_page,
            html_escape(&h.old_text),
            html_escape(&h.new_text),
            badges
        ));
    }
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>pdfsurgeon diff</title><style>body{{font-family:system-ui,-apple-system,sans-serif;background:#0d1117;color:#e6edf3;padding:24px;max-width:1100px;margin:auto}}h1{{font-size:20px}}table{{width:100%;border-collapse:collapse;margin-top:16px}}th,td{{border:1px solid #30363d;padding:10px;text-align:left;vertical-align:top;font-size:14px}}th{{background:#161b22}}.del{{background:rgba(248,81,73,.14);color:#ffa198}}.ins{{background:rgba(46,160,67,.16);color:#7ee787}}.tag{{display:inline-block;background:#d29922;color:#0d1117;font-weight:600;border-radius:4px;padding:2px 6px;margin:2px;font-size:11px}}</style></head><body><h1>pdfsurgeon diff: {} &rarr; {}</h1><p>{} change hunk(s) across reflow ({}p &rarr; {}p).</p><table><thead><tr><th>#</th><th>Pages</th><th>Removed</th><th>Added</th><th>Risk Flags</th></tr></thead><tbody>{}</tbody></table></body></html>\n",
        html_escape(old_path),
        html_escape(new_path),
        rep.hunks.len(),
        rep.old_pages,
        rep.new_pages,
        rows
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
