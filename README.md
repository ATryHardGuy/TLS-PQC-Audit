# tls-pqc-audit

A Rust TLS and post-quantum (PQC) readiness auditor with a CLI and an `egui`-based fleet inspection and diff console.

## Features

- Multi-target TLS posture grading and fleet summary view
- Side-by-side report comparison (`ReportDiff`) for grade, protocol, PQC label, leaf certificate fingerprint, and weak cipher deltas
- Native file export dialogs (`rfd`) for JSON, CSV, and Markdown
- Multi-theme GUI presets: `OLED HUD`, `Amber Cluster`, `High-Contrast Light`, and `Fallout Pip-Boy`

## Scope & PQC Caveat

PQC posture labels marked as estimates (such as `EST` / provider estimates) reflect heuristic classification rather than a cryptographic wire KeyShare proof. Treat those fields as directional guidance alongside full handshake and certificate inspection.

## Build & Run

```bash
cargo test
cargo run --bin tls-pqc-audit -- --help
cargo run --bin tls-pqc-gui
