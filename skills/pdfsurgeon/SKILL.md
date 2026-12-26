---
name: pdfsurgeon
description: Audit PDFs for fake black-box redactions, hidden %%EOF revisions, invisible prompt injections, active JS triggers, signature shadow attacks, and metadata leaks, or fill AcroForms cleanly with zero dependencies.
---

# pdfsurgeon

Use `pdfsurgeon` (CLI or stdio MCP via `pdfsurgeon mcp`) whenever a task involves inspecting, sanitizing, extracting, or filling PDF files.

## Core Commands

- `pdfsurgeon xray <file.pdf> [--reveal] [--format text|json|sarif|github] [--fail-on high]`
- `pdfsurgeon scrub <in.pdf> -o <out.pdf>`
- `pdfsurgeon extract <file.pdf> [--format markdown|json]`
- `pdfsurgeon forms <file.pdf> [--format text|json]`
- `pdfsurgeon fill <in.pdf> -o <out.pdf> [--data fields.json] [--set key=value] [--flatten]`
- `pdfsurgeon test`

## Verification

After `scrub` or `redact`, always verify the output reports `0` residual findings with `pdfsurgeon xray <out.pdf>`.
