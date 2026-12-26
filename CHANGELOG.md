# Changelog

## v1.0.0 — 2026-12-27

- Clean-room RFC 1950/1951 `zlib`/`DEFLATE` codec, `ASCIIHexDecode`, `ASCII85Decode`, and PNG Predictor unfiltering with zero external crates.
- PDF 1.4–1.7 object parser, `/ToUnicode` CMap decoding, `/Type /ObjStm` unpacking, multi-revision `%%EOF` history reconstruction, and clean single-revision serializer.
- Forensic `xray` engine with 6 rules: `PDF-FAKE-REDACT`, `PDF-INCR-LEAK`, `PDF-PROMPT-INJ`, `PDF-ACTIVE-EXEC`, `PDF-SIG-SHADOW`, and `PDF-META-LEAK` (text, JSON, SARIF 2.1.0, GitHub annotations).
- Cryptographic-grade `redact` (physical glyph purge + vector bars + revision collapse + post-write `xray` verification) and `scrub` (prompt-injection & active-script removal).
- Deterministic AcroForm `forms` inspection and `fill` with `/AP` appearance generation and `--flatten`.
- Reflow-tolerant contract `diff` with financial, numeric, and modal obligation shift tagging plus standalone HTML redline output.
- Stdio JSON-RPC 2.0 MCP server (`pdfsurgeon mcp`), 14 offline self-tests (`pdfsurgeon test`), and multi-agent plugin manifests.
