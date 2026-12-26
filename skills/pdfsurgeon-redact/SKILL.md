---
name: pdfsurgeon-redact
description: Physically remove sensitive text or PII from PDF content streams, collapse multi-revision %%EOF history, strip Info/XMP metadata, and verify zero recoverable bytes.
---

# pdfsurgeon-redact

Use `pdfsurgeon redact` when preparing legal, FOIA, medical, HR, or financial PDFs for external release.

## Workflow

1. Run `pdfsurgeon xray <in.pdf>` to inspect existing fake redactions, incremental revisions, and metadata leaks.
2. Run `pdfsurgeon redact <in.pdf> -o <out.pdf> --pii` (add `--text "literal"` or `--box page:x0,y0,x1,y1` as needed).
3. Confirm the output prints `0 residual findings` and re-check with `pdfsurgeon xray <out.pdf> --fail-on low`.
