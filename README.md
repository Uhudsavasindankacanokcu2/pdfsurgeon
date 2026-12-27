<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg" />
    <img alt="pdfsurgeon" src="assets/logo-dark.svg" width="420" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Uhudsavasindankacanokcu2/pdfsurgeon/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Uhudsavasindankacanokcu2/pdfsurgeon/actions/workflows/ci.yml/badge.svg" /></a>
  <a href="https://github.com/Uhudsavasindankacanokcu2/pdfsurgeon/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/pdfsurgeon" /></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg" /></a>
  <a href="https://github.com/sponsors/Uhudsavasindankacanokcu2"><img alt="Sponsor" src="https://img.shields.io/badge/Sponsor-%E2%9D%A4-ea4aaa" /></a>
</p>

# pdfsurgeon

A standalone pure-Rust PDF binary with zero external crates.

Most PDF tools either require a desktop suite or only scrape one-way text. `pdfsurgeon` parses and rewrites PDF 1.4-1.7 object graphs, FlateDecode streams, `/ToUnicode` CMaps, AcroForms, embedded JPEG EXIF segments, and multi-revision `%%EOF` histories locally.

<p align="center">
  <img alt="pdfsurgeon terminal demo" src="assets/terminal.svg" width="800" />
</p>

## Why It Exists

- **Catch fake black-box redactions (`PDF-FAKE-REDACT`):** Detects opaque rectangles painted over still-selectable text glyphs and tells you which object leaks underlying characters (`--reveal` for authorized forensic recovery).
- **Expose hidden `%%EOF` incremental saves (`PDF-INCR-LEAK`):** Reconstructs earlier PDF revisions still embedded inside a file and flags deleted text that remains recoverable.
- **Stop invisible AI prompt injections (`PDF-PROMPT-INJ`):** Flags `3 Tr` invisible text, `<1pt` microscopic glyphs, white-on-white text, off-page text outside `MediaBox`, and Unicode Bidi/Tag smuggling — and strips them cleanly with `scrub`.
- **Audit active scripts, signature shadows, metadata & JPEG EXIF (`PDF-ACTIVE-EXEC`, `PDF-SIG-SHADOW`, `PDF-META-LEAK`, `PDF-EXIF-GPS`):** Flags `/JS`, `/OpenAction`, `/Launch`, deceptive `/URI` domains, unsigned trailing bytes past `/ByteRange`, leaked paths in `/Info`/XMP, and embedded `/DCTDecode` JPEG camera/GPS EXIF tags (losslessly stripped by `scrub`).
- **Physically redact (`redact`):** Deletes matching glyph bytes from decompressed content streams, collapses incremental history into a single clean revision, scrubs metadata, and self-verifies `0` residual leaks.
- **Fill & flatten AcroForms (`forms`, `fill`):** Exports every form field as JSON, populates values with generated `/AP` appearance streams, and optionally flattens them into page content.
- **Verify PKCS#7/CMS digital signatures (`verify`):** Clean-room FIPS 180-4 SHA-256/384/512 + ASN.1 DER CMS/X.509 parser + big-uint RSA PKCS#1 v1.5 signature verification over PDF `/ByteRange` slices, flagging tampered bytes and unsigned trailing shadow edits with zero external crypto crates.
- **Diff revised contracts across page reflows (`diff`):** Normalizes repeating headers/footers and page numbers, runs word-level diffing, flags `FINANCIAL-CHANGE`, `NUMERIC-CHANGE`, `MODAL-OBLIGATION-SHIFT`, and new trap clauses (`ARBITRATION`, `INDEMNIFY`, `NON-COMPETE`), and writes an offline HTML redline report.

## Benchmarks

Measured on a 25-page FlateDecode PDF (`pdfsurgeon bench --pages 25 --iterations 20`, full details in [benchmarks/RESULTS.md](benchmarks/RESULTS.md)):

| Metric | Measured Result |
| --- | --- |
| Release binary (`darwin/arm64`) | **732 KB** (0 Cargo crates) |
| `pdfsurgeon xray` | **0.65 ms/doc** (**38,683 pages/sec**) |
| `pdfsurgeon redact --pii` | **1.57 ms/doc** (50 PII spans purged, 0 residual leaks) |
| `pdfsurgeon diff` | **0.66 ms/pair** (reflow-normalized hunks + risk tags) |

## Install

```sh
# Homebrew
brew install Uhudsavasindankacanokcu2/tap/pdfsurgeon

# Verified release installer (SHA256SUMS checked)
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/pdfsurgeon/main/scripts/install.sh | sh

# From source (Rust 1.85+, zero crates downloaded)
cargo install --path .
```

## Quick Start

```sh
# 1. Forensic security audit (text, json, sarif, or github annotations)
pdfsurgeon xray filing.pdf --fail-on high
pdfsurgeon xray filing.pdf --format sarif > pdfsurgeon.sarif

# 2. Physically purge PII or literal phrases and collapse revision history
pdfsurgeon redact filing.pdf -o filing-clean.pdf --pii --text "Project Mercury"

# 3. Strip invisible prompt injections, /JS, /OpenAction, and metadata
pdfsurgeon scrub resume.pdf -o resume-safe.pdf

# 4. Inspect and fill AcroForm fields (with optional flattening)
pdfsurgeon forms application.pdf --format json
pdfsurgeon fill application.pdf -o filled.pdf --set full_name="Ada Lovelace" --flatten

# 5. Diff two contract versions across page reflows
pdfsurgeon diff contract-v1.pdf contract-v2.pdf --html redline.html

# 6. Verify PKCS#7 / X.509 digital signatures & /ByteRange digest integrity
pdfsurgeon verify signed-contract.pdf --fail-on-invalid

# 7. Extract visible reading-order Markdown (ignoring invisible glyphs)
pdfsurgeon extract report.pdf --format markdown

# 8. Run built-in 20-case adversarial & cryptographic self-test suite
pdfsurgeon test
```

## AI Agent Integration (MCP + Multi-Host Skills)

Run as a stdio JSON-RPC 2.0 MCP server (`pdfsurgeon mcp`) exposing `pdfsurgeon_xray`, `pdfsurgeon_extract`, `pdfsurgeon_forms`, `pdfsurgeon_fill`, `pdfsurgeon_redact`, `pdfsurgeon_scrub`, `pdfsurgeon_diff`, and `pdfsurgeon_verify`:

```json
{
  "mcpServers": {
    "pdfsurgeon": {
      "command": "pdfsurgeon",
      "args": ["mcp"]
    }
  }
}
```

Native plugin manifests and skills are included for Antigravity (`plugin.json`), Claude Code (`.claude-plugin/`), Codex (`.codex-plugin/`), Gemini CLI (`gemini-extension.json`), Cursor (`.cursor/rules/pdfsurgeon.mdc`), Hermes (`plugin.yaml`), GitHub Actions (`action.yml`), and `pre-commit` (`.pre-commit-hooks.yaml`).

## License & Support

MIT — see [LICENSE](LICENSE). Security reports go via [SECURITY.md](SECURITY.md). If `pdfsurgeon` saves you from a redaction leak or Acrobat license, consider [sponsoring development](https://github.com/sponsors/Uhudsavasindankacanokcu2).
