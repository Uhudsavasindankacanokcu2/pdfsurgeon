---
name: pdfsurgeon-diff
description: Compare two PDF contract or policy revisions across page reflows, flag financial/numeric and modal obligation shifts, and emit an offline HTML redline report.
---

# pdfsurgeon-diff

Use `pdfsurgeon diff` when reviewing revised leases, employment offers, MSAs, or regulatory filings delivered as PDFs.

## Workflow

1. Run `pdfsurgeon diff <old.pdf> <new.pdf> --html redline.html` (or `--format json` for structured parsing).
2. Inspect flagged hunks tagged `FINANCIAL-CHANGE`, `NUMERIC-CHANGE`, `MODAL-OBLIGATION-SHIFT`, or `NEW-CLAUSE:*`.
3. Optionally pair with `pdfsurgeon xray <new.pdf>` to ensure no invisible text or active triggers were introduced in the revision.
