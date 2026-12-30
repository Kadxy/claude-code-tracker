# Claude Code Tracker

Automated, **100% black-box** release & wire-compatibility tracker for official Claude Code CLI builds.

Monitors `downloads.claude.ai/claude-code-releases/latest` and `/stable` every hour (with `repository_dispatch` & `workflow_dispatch` support), runs each new release across Linux (`x64`/`arm64`), macOS (`arm64`), and Windows (`x64`) inside a completely offline local `HTTPS_PROXY` + `NODE_EXTRA_CA_CERTS` harness, and publishes structured JSON snapshots for enterprise proxy / SSL-inspection compatibility monitoring.

> **Methodology & Scope**: Strictly black-box network observation only. No binary reverse-engineering, decompilation, or extraction of prompt prose. Zero network traffic is sent to Anthropic during probing; all HTTP responses are synthesized locally on `127.0.0.1`.

## What Is Tracked

- **Official Channels & Distribution Metadata** (`latest`, `stable`, `manifest.json`): channel pointers, rollback detection, git commit, build timestamp, `sdkCompat`, and SHA-256 checksums / sizes for all published platforms.
- **L1 TLS Fingerprints (Cross-Platform)**: 6-vector canonical `structuralHash` (GREASE & ephemeral session-resumption stripped), `JA3`, `JA4`, cipher suites, curves/PQ groups, supported versions, ALPN, and signature algorithms — cross-matched black-box against official `oven-sh/bun` releases.
- **L2–L5 Redacted Protocol Schema**: contacted hosts & endpoints, HTTP header names/order, `User-Agent`, `anthropic-version`, `anthropic-beta` flags, default model IDs, redacted top-level JSON schema keys, and OAuth refresh wire shape.

## Current Channels

- **`latest`**: [`2.1.358`](data/versions/2.1.358.json) ([`data/latest.json`](data/latest.json))
- **`stable`**: [`2.1.352`](data/versions/2.1.352.json) ([`data/stable.json`](data/stable.json))
- **Channel pointers & rollback log**: [`data/channels.json`](data/channels.json)
- **Last Updated**: `2026-12-30T10:39:50Z`
- **Other Machine-Readable Files**:
  - Known TLS hash registry: [`data/known-hashes.json`](data/known-hashes.json)
  - Official Bun runtime fingerprints & SHA-256s: [`data/bun-runtimes.json`](data/bun-runtimes.json)
  - Full version archive: [`data/versions/`](data/versions/)

## Tracked Releases

| Version | Channel | Build Date | Matched Bun | TLS Structural Hashes | Cross-Platform | Default Models | TLS Drift |
| :--- | :---: | :---: | :---: | :--- | :---: | :--- | :---: |
| [`2.1.358`](data/versions/2.1.358.json) | `latest` | 2026-12-24 | `1.5.0` | `01321105644b5373`, `d731d1657410deac` | ✅ | `claude-opus-5-6` | No |
| [`2.1.352`](data/versions/2.1.352.json) | `stable` | 2026-12-17 | `1.5.0` | `1e8df24aafbd9e7e`, `d731d1657410deac` | ✅ | `claude-opus-5-5` | No |

## Official Bun Runtime Fingerprints (Black-Box Baseline)

| Bun Version | `fetch()` | `fetch()` P-384 | `fetch()` Strict (`ALL:!kRSA`) | `node:tls + ALPN` | `node:tls + ALPN` P-384 | `node:tls` (no ALPN) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `Bun 1.5.0` | `d731d1657410deac` | `6ff96ff7526d9a2a` | `253b15b552213685` | `01321105644b5373` | `a9476499e7128d5e` | `1e8df24aafbd9e7e` |
| `Bun 1.4.5` | `715e64ea9e73ad90` | `26905bfe56e7e5f0` | `62e788cb5c39487d` | `a1cc5b8a8379e538` | `6277fa36526e7774` | `e49e61a3c4ecc0ef` |

## Local Usage

```bash
# Run unit tests
go test -race ./...
python3 -m unittest discover -s scripts -p "test_*.py"

# Probe a local Claude Code binary completely offline
go run ./cmd/probe --mode claude --claude-bin /path/to/claude --version 2.1.358
```
