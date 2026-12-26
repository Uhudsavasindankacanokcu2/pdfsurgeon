# pdfsurgeon Benchmark Results

All numbers below were measured directly with `pdfsurgeon bench --pages 25 --iterations 20` on an Apple Silicon M2 (8 GB RAM, macOS, Rust `1.97.0`, `--release` LTO stripped binary).

## Binary Footprint

| Metric | Measured Value |
| --- | --- |
| Release binary size (`darwin/arm64`, stripped LTO) | **732 KB** |
| External Cargo dependencies | **0** |
| Built-in adversarial self-tests (`pdfsurgeon test`) | **14 / 14 PASS** |

## Throughput on 25-Page FlateDecode PDF (`12,675` bytes, `20` iterations)

| Operation | Median Latency | Throughput / Outcome |
| --- | --- | --- |
| `pdfsurgeon xray` | **0.65 ms / doc** | **38,683 pages/sec**, 26 forensic findings detected |
| `pdfsurgeon redact --pii` | **1.57 ms / doc** | 50 PII spans physically purged, 1-revision rewrite, **0 residual leaks** |
| `pdfsurgeon diff` | **0.66 ms / pair** | 3 reflow-normalized contract hunks with financial/modal tags |

Reproduce locally:

```sh
cargo build --release
./target/release/pdfsurgeon test
./target/release/pdfsurgeon bench --pages 25 --iterations 20
```
