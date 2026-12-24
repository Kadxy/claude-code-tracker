#!/usr/bin/env python3
"""
Aggregates official Claude Code manifest metadata, multi-platform black-box probe
reports, and official Bun runtime fingerprints into versioned JSON snapshots,
drift alerts, and README.md release tables.
"""

from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def read_json(path: Path, default: Any = None) -> Any:
    if not path.is_file():
        return default
    return json.loads(path.read_text("utf-8"))


def write_json(path: Path, obj: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def semver_key(v: str) -> tuple[int, ...]:
    out = []
    for part in v.split("."):
        try:
            out.append(int(part.split("-")[0]))
        except ValueError:
            out.append(0)
    return tuple(out)


def build_bun_hash_index(bun_doc: dict[str, Any]) -> dict[str, list[dict[str, str]]]:
    idx: dict[str, list[dict[str, str]]] = {}
    for rt in bun_doc.get("runtimes", []):
        ver = rt.get("version", "")
        for stack_name, fp in (rt.get("stacks") or {}).items():
            sh = (fp or {}).get("structuralHash")
            if not sh:
                continue
            idx.setdefault(sh, []).append({
                "bunVersion": ver,
                "stack": stack_name,
            })
    return idx


def render_readme(repo_root: Path, latest_doc: dict[str, Any], known_hashes: dict[str, Any], bun_doc: dict[str, Any]) -> str:
    versions_dir = repo_root / "data" / "versions"
    version_files = sorted(
        [p for p in versions_dir.glob("*.json")],
        key=lambda p: semver_key(p.stem),
        reverse=True,
    )

    rows = []
    for vf in version_files[:25]:
        vdoc = read_json(vf, {})
        ver = vdoc.get("version", vf.stem)
        bdate = str(vdoc.get("buildDate") or "")[:10]
        buns = ", ".join(vdoc.get("matchedBunVersions") or []) or "unknown"
        hashes = ", ".join(f"`{h}`" for h in (vdoc.get("tls", {}).get("allStructuralHashes") or []))
        xplat = "✅" if vdoc.get("tls", {}).get("crossPlatformConsistent") else "⚠️"
        models = ", ".join(f"`{m}`" for m in (vdoc.get("protocol", {}).get("defaultModels") or [])) or "—"
        drifted = "🚨 Yes" if vdoc.get("drift", {}).get("hasTlsDrift") else "No"
        rows.append(f"| [`{ver}`](data/versions/{ver}.json) | {bdate} | `{buns}` | {hashes} | {xplat} | {models} | {drifted} |")

    table_md = "\n".join(rows) if rows else "| _Pending first run_ | — | — | — | — | — | — |"

    bun_rows = []
    for rt in bun_doc.get("runtimes", []):
        ver = rt.get("version", "")
        st = rt.get("stacks") or {}
        f_h = (st.get("fetch") or {}).get("structuralHash", "—")
        na_h = (st.get("node-https-alpn") or {}).get("structuralHash", "—")
        n_h = (st.get("node-https") or {}).get("structuralHash", "—")
        bun_rows.append(f"| `Bun {ver}` | `{f_h}` | `{na_h}` | `{n_h}` |")
    bun_table_md = "\n".join(bun_rows) if bun_rows else "| — | — | — | — |"

    latest_ver = latest_doc.get("version", "—")
    latest_updated = latest_doc.get("trackedAt", "—")

    return f"""# Claude Code Tracker

Automated, **100% black-box** release & wire-compatibility tracker for official Claude Code CLI builds.

Monitors `downloads.claude.ai/claude-code-releases/latest` every hour (with `repository_dispatch` & `workflow_dispatch` support), runs each new release across Linux (`x64`/`arm64`), macOS (`arm64`), and Windows (`x64`) inside a completely offline local `HTTPS_PROXY` + `NODE_EXTRA_CA_CERTS` harness, and publishes structured JSON snapshots for enterprise proxy / SSL-inspection compatibility monitoring.

> **Methodology & Scope**: Strictly black-box network observation only. No binary reverse-engineering, decompilation, or extraction of prompt prose. Zero network traffic is sent to Anthropic during probing; all HTTP responses are synthesized locally on `127.0.0.1`.

## What Is Tracked

- **Official Distribution Metadata** (`manifest.json`): version, git commit, build timestamp, `sdkCompat`, and SHA-256 checksums / sizes for all published platforms.
- **L1 TLS Fingerprints (Cross-Platform)**: 6-vector canonical `structuralHash` (GREASE & ephemeral session-resumption stripped), `JA3`, `JA4`, cipher suites, curves/PQ groups, supported versions, ALPN, and signature algorithms — cross-matched black-box against official `oven-sh/bun` releases.
- **L2–L5 Redacted Protocol Schema**: contacted hosts & endpoints, HTTP header names/order, `User-Agent`, `anthropic-version`, `anthropic-beta` flags, default model IDs, redacted top-level JSON schema keys, and OAuth refresh wire shape.

## Latest Release

- **Version**: `{latest_ver}`
- **Last Tracked**: `{latest_updated}`
- **Machine-Readable Endpoints**:
  - Latest summary: [`data/latest.json`](data/latest.json)
  - Known TLS hash registry: [`data/known-hashes.json`](data/known-hashes.json)
  - Official Bun runtime fingerprints & SHA-256s: [`data/bun-runtimes.json`](data/bun-runtimes.json)
  - Full version archive: [`data/versions/`](data/versions/)

## Recent Releases

| Version | Build Date | Matched Bun | TLS Structural Hashes | Cross-Platform | Default Models | TLS Drift |
| :--- | :---: | :---: | :--- | :---: | :--- | :---: |
{table_md}

## Official Bun Runtime Fingerprints (Black-Box Baseline)

| Bun Version | `fetch()` | `node:tls + ALPN http/1.1` | `node:tls` (no ALPN) |
| :--- | :---: | :---: | :---: |
{bun_table_md}

## Local Usage

```bash
# Run unit tests
go test -race ./...

# Probe a local Claude Code binary completely offline
go run ./cmd/probe --mode claude --claude-bin /path/to/claude --version 2.1.358
```
"""


def build_drift_issue_md(version_doc: dict[str, Any], bun_doc: dict[str, Any]) -> str:
    ver = version_doc["version"]
    drift = version_doc["drift"]
    lines = [
        f"## Drift Detected in Claude Code `{ver}`",
        "",
        f"- **Build Date**: `{version_doc.get('buildDate')}`",
        f"- **Commit**: `{version_doc.get('commit')}`",
        f"- **Matched Official Bun**: `{', '.join(version_doc.get('matchedBunVersions') or []) or 'NONE (new/unmatched TLS stack)'}`",
        f"- **Cross-Platform TLS Consistent**: `{version_doc['tls']['crossPlatformConsistent']}`",
        "",
    ]

    if drift.get("newTlsHashes"):
        lines.append("### New TLS `structuralHash` Values")
        for h in drift["newTlsHashes"]:
            lines.append(f"- `{h}`")
        lines.append("")

    if drift.get("crossPlatformDivergence"):
        lines.append("### Cross-Platform TLS Divergence")
        for plat, hashes in version_doc["tls"]["byPlatformHashes"].items():
            lines.append(f"- `{plat}`: {', '.join(f'`{h}`' for h in hashes)}")
        lines.append("")

    if drift.get("newHosts"):
        lines.append("### Newly Observed Hosts")
        for h in drift["newHosts"]:
            lines.append(f"- `{h}`")
        lines.append("")

    if drift.get("oauthChanges"):
        lines.append("### OAuth Refresh Wire Changes")
        for ch in drift["oauthChanges"]:
            lines.append(f"- {ch}")
        lines.append("")

    if drift.get("betaAdded") or drift.get("betaRemoved"):
        lines.append("### `anthropic-beta` Flag Diff")
        if drift.get("betaAdded"):
            lines.append("- **Added**: " + ", ".join(f"`{b}`" for b in drift["betaAdded"]))
        if drift.get("betaRemoved"):
            lines.append("- **Removed**: " + ", ".join(f"`{b}`" for b in drift["betaRemoved"]))
        lines.append("")

    if drift.get("newModels"):
        lines.append("### Newly Observed Models")
        for m in drift["newModels"]:
            lines.append(f"- `{m}`")
        lines.append("")

    # Include latest official Bun runtime snippet for fast reference
    if bun_doc.get("runtimes"):
        top_bun = bun_doc["runtimes"][0]
        snippet = {
            "version": top_bun.get("version"),
            "archiveSha256": top_bun.get("archiveSha256"),
            "structuralHashes": top_bun.get("structuralHashes"),
        }
        lines.extend([
            f"### Latest Official Bun Reference (`Bun {top_bun.get('version')}`)",
            "```json",
            json.dumps(snippet, indent=2),
            "```",
            "",
        ])

    lines.append(f"Full snapshot: `data/versions/{ver}.json`")
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--probes-dir", required=True, help="Directory containing <platform>.json probe outputs")
    ap.add_argument("--bun-runtimes", required=True)
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--drift-report-md", default="")
    ap.add_argument("--github-output", default="")
    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve()
    manifest = read_json(Path(args.manifest))
    bun_doc = read_json(Path(args.bun_runtimes), {"runtimes": []})
    bun_idx = build_bun_hash_index(bun_doc)

    version = str(manifest["version"])
    prev_latest = read_json(repo_root / "data" / "latest.json", {}) or {}
    prev_ver = prev_latest.get("version")
    prev_ver_doc = (
        read_json(repo_root / "data" / "versions" / f"{prev_ver}.json", {})
        if prev_ver and prev_ver != version
        else {}
    )
    known_hashes_doc = read_json(repo_root / "data" / "known-hashes.json", {"hashes": {}, "knownHosts": []}) or {"hashes": {}, "knownHosts": []}
    known_hashes: dict[str, Any] = known_hashes_doc.get("hashes", {})
    known_hosts_set = set(known_hashes_doc.get("knownHosts", []))
    is_bootstrap = len(known_hashes) == 0

    # Load all platform probes
    probes_dir = Path(args.probes_dir)
    platform_reports: dict[str, dict[str, Any]] = {}
    for p in sorted(probes_dir.glob("*.json")):
        rep = read_json(p)
        if rep and rep.get("platform"):
            platform_reports[rep["platform"]] = rep
    if not platform_reports:
        raise SystemExit(f"No platform probe JSON files found in {probes_dir}")

    # Consolidate TLS fingerprints across platforms
    by_platform_hashes: dict[str, list[str]] = {}
    merged_tls: dict[str, dict[str, Any]] = {}
    all_hosts: set[str] = set()
    all_endpoints: set[str] = set()
    all_uas: set[str] = set()
    all_anthropic_versions: set[str] = set()
    all_betas: set[str] = set()
    all_models: set[str] = set()
    oauth_summary = None
    messages_schema = None

    for plat, rep in sorted(platform_reports.items()):
        p_hashes = sorted({t["structuralHash"] for t in rep.get("tlsFingerprints", [])})
        by_platform_hashes[plat] = p_hashes
        all_hosts.update(rep.get("connectHosts", []))

        summ = rep.get("summary", {})
        all_endpoints.update(summ.get("endpoints", []))
        all_uas.update(summ.get("userAgents", []))
        all_anthropic_versions.update(summ.get("anthropicVersions", []))
        all_betas.update(summ.get("anthropicBetas", []))
        all_models.update(summ.get("defaultModels", []))
        if oauth_summary is None and summ.get("oauthRefresh"):
            oauth_summary = summ["oauthRefresh"]

        for r in rep.get("requests", []):
            if r.get("method") == "POST" and str(r.get("path", "")).startswith("/v1/messages") and "count_tokens" not in str(r.get("path", "")):
                if messages_schema is None:
                    messages_schema = {
                        "path": r.get("path"),
                        "queryKeys": r.get("queryKeys", []),
                        "tlsStructuralHash": r.get("tlsStructuralHash"),
                        "tlsJa4": r.get("tlsJa4"),
                        "headerOrder": r.get("headerOrder", []),
                        "headers": r.get("headers", {}),
                        "bodySchema": r.get("bodySchema"),
                    }

        for t in rep.get("tlsFingerprints", []):
            sh = t["structuralHash"]
            if sh not in merged_tls:
                entry = dict(t)
                entry["platforms"] = [plat]
                entry["matchedBun"] = bun_idx.get(sh, [])
                merged_tls[sh] = entry
            else:
                e = merged_tls[sh]
                e["platforms"] = sorted(set(e["platforms"]) | {plat})
                e["hosts"] = sorted(set(e.get("hosts", [])) | set(t.get("hosts", [])))
                e["endpoints"] = sorted(set(e.get("endpoints", [])) | set(t.get("endpoints", [])))
                e["scenarios"] = sorted(set(e.get("scenarios", [])) | set(t.get("scenarios", [])))

    all_struct_hashes = sorted(merged_tls.keys())
    unique_hash_sets = {tuple(v) for v in by_platform_hashes.values()}
    cross_platform_consistent = len(unique_hash_sets) <= 1

    # Determine matched Bun versions (Bun versions matching all observed hashes, or union of matches)
    matched_buns: set[str] = set()
    unmatched_hashes: list[str] = []
    for sh in all_struct_hashes:
        hits = bun_idx.get(sh, [])
        if hits:
            for h in hits:
                matched_buns.add(h["bunVersion"])
        else:
            unmatched_hashes.append(sh)

    # Drift detection
    new_tls_hashes = [sh for sh in all_struct_hashes if sh not in known_hashes]
    new_hosts = sorted(h for h in all_hosts if h not in known_hosts_set) if not is_bootstrap else []

    prev_proto = prev_ver_doc.get("protocol", {})
    prev_betas = set(prev_proto.get("anthropicBetas", []))
    prev_models = set(prev_proto.get("defaultModels", []))
    prev_oauth = prev_proto.get("oauthRefresh") or {}

    beta_added = sorted(all_betas - prev_betas) if prev_betas else []
    beta_removed = sorted(prev_betas - all_betas) if prev_betas else []
    new_models = sorted(all_models - prev_models) if prev_models else []

    oauth_changes: list[str] = []
    if prev_oauth and oauth_summary:
        for k in ("host", "path", "userAgent", "contentType", "grantType", "clientId", "scopes"):
            if prev_oauth.get(k) != oauth_summary.get(k):
                oauth_changes.append(f"`{k}` changed: `{prev_oauth.get(k)}` → `{oauth_summary.get(k)}`")

    has_tls_drift = (not is_bootstrap and len(new_tls_hashes) > 0) or (not cross_platform_consistent) or (len(unmatched_hashes) > 0)
    has_breaking_drift = has_tls_drift or len(new_hosts) > 0 or len(oauth_changes) > 0

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Build slim per-platform summary for version JSON (avoid duplicating verbose raw request lists unnecessarily while keeping full details per platform)
    platforms_probe_summary = {}
    for plat, rep in sorted(platform_reports.items()):
        platforms_probe_summary[plat] = {
            "cliVersionOutput": rep.get("cliVersionOutput"),
            "goos": rep.get("goos"),
            "goarch": rep.get("goarch"),
            "probedAt": rep.get("probedAt"),
            "structuralHashes": by_platform_hashes[plat],
            "ja3Hashes": rep.get("summary", {}).get("ja3Hashes", []),
            "ja4Hashes": rep.get("summary", {}).get("ja4Hashes", []),
            "userAgents": rep.get("summary", {}).get("userAgents", []),
            "connectHosts": rep.get("connectHosts", []),
            "scenarioErrors": rep.get("scenarioErrors"),
        }

    version_doc = {
        "version": version,
        "trackedAt": now_iso,
        "commit": manifest.get("commit"),
        "buildDate": manifest.get("buildDate"),
        "rollbackIndex": manifest.get("rollbackIndex"),
        "manifestSignatureEnforcement": manifest.get("manifestSignatureEnforcement"),
        "sdkCompat": manifest.get("sdkCompat"),
        "manifestPlatforms": manifest.get("platforms", {}),
        "matchedBunVersions": sorted(matched_buns, key=semver_key, reverse=True),
        "unmatchedTlsHashes": unmatched_hashes,
        "tls": {
            "allStructuralHashes": all_struct_hashes,
            "crossPlatformConsistent": cross_platform_consistent,
            "byPlatformHashes": by_platform_hashes,
            "fingerprints": [merged_tls[sh] for sh in all_struct_hashes],
        },
        "protocol": {
            "connectHosts": sorted(all_hosts),
            "endpoints": sorted(all_endpoints),
            "userAgents": sorted(all_uas),
            "anthropicVersions": sorted(all_anthropic_versions),
            "anthropicBetas": sorted(all_betas),
            "defaultModels": sorted(all_models),
            "messagesRequest": messages_schema,
            "oauthRefresh": oauth_summary,
        },
        "platformsProbed": platforms_probe_summary,
        "drift": {
            "comparedToVersion": prev_ver if prev_ver_doc else None,
            "isBootstrap": is_bootstrap,
            "hasTlsDrift": has_tls_drift,
            "hasBreakingDrift": has_breaking_drift,
            "newTlsHashes": [] if is_bootstrap else new_tls_hashes,
            "crossPlatformDivergence": not cross_platform_consistent,
            "newHosts": new_hosts,
            "oauthChanges": oauth_changes,
            "betaAdded": beta_added,
            "betaRemoved": beta_removed,
            "newModels": new_models,
        },
    }

    # Update cumulative known-hashes registry
    for sh in all_struct_hashes:
        t = merged_tls[sh]
        if sh not in known_hashes:
            known_hashes[sh] = {
                "structuralHash": sh,
                "ja3Hash": t.get("ja3Hash"),
                "ja4": t.get("ja4"),
                "alpn": t.get("alpn"),
                "cipherCount": len(t.get("cipherSuites", [])),
                "sigAlgCount": len(t.get("signatureAlgorithms", [])),
                "firstSeenVersion": version,
                "firstSeenAt": now_iso,
                "lastSeenVersion": version,
                "matchedBun": bun_idx.get(sh, []),
            }
        else:
            known_hashes[sh]["lastSeenVersion"] = version
            known_hashes[sh]["matchedBun"] = bun_idx.get(sh, [])

    known_hashes_out = {
        "updatedAt": now_iso,
        "knownHosts": sorted(known_hosts_set | all_hosts),
        "hashes": {k: known_hashes[k] for k in sorted(known_hashes.keys())},
    }

    latest_out = {
        "version": version,
        "trackedAt": now_iso,
        "commit": manifest.get("commit"),
        "buildDate": manifest.get("buildDate"),
        "matchedBunVersions": version_doc["matchedBunVersions"],
        "structuralHashes": all_struct_hashes,
        "crossPlatformConsistent": cross_platform_consistent,
        "defaultModels": sorted(all_models),
        "connectHosts": sorted(all_hosts),
        "hasTlsDrift": has_tls_drift,
        "hasBreakingDrift": has_breaking_drift,
        "manifestPlatforms": manifest.get("platforms", {}),
        "versionFile": f"data/versions/{version}.json",
    }

    # Persist all artifacts
    write_json(repo_root / "data" / "versions" / f"{version}.json", version_doc)
    write_json(repo_root / "data" / "latest.json", latest_out)
    write_json(repo_root / "data" / "known-hashes.json", known_hashes_out)
    write_json(repo_root / "data" / "bun-runtimes.json", bun_doc)

    readme = render_readme(repo_root, latest_out, known_hashes_out, bun_doc)
    (repo_root / "README.md").write_text(readme, encoding="utf-8")

    if args.drift_report_md:
        drift_md = build_drift_issue_md(version_doc, bun_doc)
        Path(args.drift_report_md).write_text(drift_md, encoding="utf-8")

    if args.github_output:
        with open(args.github_output, "a", encoding="utf-8") as fh:
            fh.write(f"version={version}\n")
            fh.write(f"has_tls_drift={'true' if has_tls_drift else 'false'}\n")
            fh.write(f"has_breaking_drift={'true' if has_breaking_drift else 'false'}\n")
            fh.write(f"cross_platform_consistent={'true' if cross_platform_consistent else 'false'}\n")
            fh.write(f"matched_buns={','.join(version_doc['matchedBunVersions'])}\n")
            fh.write(f"structural_hashes={','.join(all_struct_hashes)}\n")

    print(
        f"[aggregate] version={version} hashes={all_struct_hashes} "
        f"buns={version_doc['matchedBunVersions']} xplat={cross_platform_consistent} "
        f"tls_drift={has_tls_drift} breaking_drift={has_breaking_drift}"
    )


if __name__ == "__main__":
    main()
