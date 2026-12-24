# Claude Code Tracker

Automated, **100% black-box** release & wire-compatibility tracker for official Claude Code CLI builds.

Monitors `downloads.claude.ai/claude-code-releases/latest` every hour (with `repository_dispatch` & `workflow_dispatch` support), runs each new release across Linux (`x64`/`arm64`), macOS (`arm64`), and Windows (`x64`) inside a completely offline local `HTTPS_PROXY` + `NODE_EXTRA_CA_CERTS` harness, and publishes structured JSON snapshots for enterprise proxy / SSL-inspection compatibility monitoring.

> **Methodology & Scope**: Strictly black-box network observation only. No binary reverse-engineering, decompilation, or extraction of prompt prose. Zero network traffic is sent to Anthropic during probing; all HTTP responses are synthesized locally on `127.0.0.1`.

## What Is Tracked

- **Official Distribution Metadata** (`manifest.json`): version, git commit, build timestamp, `sdkCompat`, and SHA-256 checksums / sizes for all published platforms.
- **L1 TLS Fingerprints (Cross-Platform)**: 6-vector canonical `structuralHash` (GREASE & ephemeral session-resumption stripped), `JA3`, `JA4`, cipher suites, curves/PQ groups, supported versions, ALPN, and signature algorithms — cross-matched black-box against official `oven-sh/bun` releases.
- **L2–L5 Redacted Protocol Schema**: contacted hosts & endpoints, HTTP header names/order, `User-Agent`, `anthropic-version`, `anthropic-beta` flags, default model IDs, redacted top-level JSON schema keys, and OAuth refresh wire shape.

## Latest Release

- **Version**: `2.1.358`
- **Last Tracked**: `2026-12-24T07:44:00Z`
- **Machine-Readable Endpoints**:
  - Latest summary: [`data/latest.json`](data/latest.json)
  - Known TLS hash registry: [`data/known-hashes.json`](data/known-hashes.json)
  - Official Bun runtime fingerprints & SHA-256s: [`data/bun-runtimes.json`](data/bun-runtimes.json)
  - Full version archive: [`data/versions/`](data/versions/)

## Recent Releases

| Version | Build Date | Matched Bun | TLS Structural Hashes | Cross-Platform | Default Models | TLS Drift |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: |
| [`2.1.358`](data/versions/2.1.358.json) | 2026-12-24 | `1.5.0` | `01321105644b5373`, `d731d1657410deac` | ✅ | `claude-opus-5-6` | No |

## Official Bun Runtime Fingerprints (Black-Box Baseline)

| Bun Version | `fetch()` | `node:tls + ALPN http/1.1` | `node:tls` (no ALPN) |
| :--- | :---: | :---: | :---: |
| `Bun 1.5.0` | `d731d1657410deac` | `01321105644b5373` | `1e8df24aafbd9e7e` |
| `Bun 1.4.5` | `715e64ea9e73ad90` | `a1cc5b8a8379e538` | `e49e61a3c4ecc0ef` |

## Local Usage

```bash
# Run unit tests
go test -race ./...

# Probe a local Claude Code binary completely offline
go run ./cmd/probe --mode claude --claude-bin /path/to/claude --version 2.1.358
```
