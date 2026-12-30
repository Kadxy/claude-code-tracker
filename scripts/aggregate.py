#!/usr/bin/env python3
"""
Aggregates official Claude Code manifest metadata, multi-platform black-box probe
reports, official Bun runtime fingerprints, and latest/stable channel pointers
into versioned JSON snapshots, drift alerts, and README.md release tables.

Supports two execution modes:
  1. Full probe mode (--manifest + --probes-dir + --bun-runtimes): records a newly
     probed version snapshot, evaluates drift, updates channel pointers, and renders README.
  2. Channel-sync-only mode (--sync-channels-only): skips re-probing when official
     `latest` rolls back to an already-tracked version or `stable` advances to an
     already-tracked previous `latest`, updating channels.json / latest.json / stable.json / README.md.
"""

from __future__ import annotations

import argparse
import json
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
    for part in str(v or "").split("."):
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


def build_channel_summary(vdoc: dict[str, Any], channel_name: str, now_iso: str) -> dict[str, Any]:
    ver = vdoc["version"]
    return {
        "channel": channel_name,
        "version": ver,
        "trackedAt": vdoc.get("trackedAt") or now_iso,
        "channelUpdatedAt": now_iso,
        "commit": vdoc.get("commit"),
        "buildDate": vdoc.get("buildDate"),
        "matchedBunVersions": vdoc.get("matchedBunVersions", []),
        "structuralHashes": (vdoc.get("tls") or {}).get("allStructuralHashes", []),
        "crossPlatformConsistent": (vdoc.get("tls") or {}).get("crossPlatformConsistent", True),
        "defaultModels": (vdoc.get("protocol") or {}).get("defaultModels", []),
        "connectHosts": (vdoc.get("protocol") or {}).get("connectHosts", []),
        "hasTlsDrift": (vdoc.get("drift") or {}).get("hasTlsDrift", False),
        "hasBreakingDrift": (vdoc.get("drift") or {}).get("hasBreakingDrift", False),
        "manifestPlatforms": vdoc.get("manifestPlatforms", {}),
        "versionFile": f"data/versions/{ver}.json",
    }


def resolve_tracked_channels(
    versions_dir: Path,
    prev_channels: dict[str, Any],
    official_latest: str,
    official_stable: str,
    probed_version: str = "",
) -> tuple[str, str]:
    """Only point channels at versions whose snapshot file actually exists in data/versions/."""
    prev_latest = str(prev_channels.get("latest") or "").strip()
    prev_stable = str(prev_channels.get("stable") or "").strip()

    if official_latest and (versions_dir / f"{official_latest}.json").is_file():
        resolved_latest = official_latest
    elif probed_version and (versions_dir / f"{probed_version}.json").is_file() and (
        not prev_latest
        or (
            semver_key(probed_version) > semver_key(prev_latest)
            and (not official_latest or semver_key(probed_version) <= semver_key(official_latest))
        )
    ):
        resolved_latest = probed_version
    else:
        resolved_latest = prev_latest

    if official_stable and (versions_dir / f"{official_stable}.json").is_file():
        resolved_stable = official_stable
    else:
        resolved_stable = prev_stable

    return resolved_latest, resolved_stable


def update_channels(
    prev_channels: dict[str, Any],
    official_latest: str,
    official_stable: str,
    now_iso: str,
) -> tuple[dict[str, Any], bool, str | None]:
    """Updates official channel pointers and detects latest rollbacks cleanly."""
    prev_latest = str(prev_channels.get("latest") or "").strip()
    prev_stable = str(prev_channels.get("stable") or "").strip()
    recalled = set(prev_channels.get("recalledVersions") or [])
    history = list(prev_channels.get("history") or [])

    cur_latest = official_latest or prev_latest
    cur_stable = official_stable or prev_stable

    rolled_back = False
    recalled_ver: str | None = None

    if prev_latest and cur_latest and cur_latest != prev_latest:
        if semver_key(cur_latest) < semver_key(prev_latest):
            rolled_back = True
            recalled_ver = prev_latest
            recalled.add(prev_latest)
            history.insert(0, {
                "at": now_iso,
                "event": "latest_rollback",
                "from": prev_latest,
                "to": cur_latest,
            })
        else:
            # If a previously recalled version is ever re-promoted, clear its recalled flag
            recalled.discard(cur_latest)
            history.insert(0, {
                "at": now_iso,
                "event": "latest_update",
                "from": prev_latest,
                "to": cur_latest,
            })
    elif cur_latest and not prev_latest:
        history.insert(0, {
            "at": now_iso,
            "event": "latest_init",
            "to": cur_latest,
        })

    if cur_stable and cur_stable != prev_stable:
        history.insert(0, {
            "at": now_iso,
            "event": "stable_update" if prev_stable else "stable_init",
            "from": prev_stable or None,
            "to": cur_stable,
        })

    channels_doc = {
        "updatedAt": now_iso,
        "latest": cur_latest,
        "stable": cur_stable,
        "recalledVersions": sorted(recalled, key=semver_key, reverse=True),
        "history": history[:50],
    }
    return channels_doc, rolled_back, recalled_ver


def render_readme(
    repo_root: Path,
    channels_doc: dict[str, Any],
    bun_doc: dict[str, Any],
) -> str:
    versions_dir = repo_root / "data" / "versions"
    version_files = sorted(
        [p for p in versions_dir.glob("*.json")],
        key=lambda p: semver_key(p.stem),
        reverse=True,
    )

    cur_latest = channels_doc.get("latest", "")
    cur_stable = channels_doc.get("stable", "")
    recalled = set(channels_doc.get("recalledVersions") or [])

    rows = []
    for vf in version_files[:30]:
        vdoc = read_json(vf, {})
        ver = vdoc.get("version", vf.stem)
        badges = []
        if ver == cur_latest:
            badges.append("`latest`")
        if ver == cur_stable:
            badges.append("`stable`")
        if ver in recalled and ver != cur_latest:
            badges.append("⏪ `rolled back`")
        channel_col = ", ".join(badges) if badges else "—"

        bdate = str(vdoc.get("buildDate") or "")[:10]
        buns = ", ".join(vdoc.get("matchedBunVersions") or []) or "unknown"
        hashes = ", ".join(f"`{h}`" for h in (vdoc.get("tls", {}).get("allStructuralHashes") or []))
        xplat = "✅" if vdoc.get("tls", {}).get("crossPlatformConsistent") else "⚠️"
        models = ", ".join(f"`{m}`" for m in (vdoc.get("protocol", {}).get("defaultModels") or [])) or "—"
        drifted = "🚨 Yes" if vdoc.get("drift", {}).get("hasTlsDrift") else "No"
        rows.append(
            f"| [`{ver}`](data/versions/{ver}.json) | {channel_col} | {bdate} | `{buns}` | {hashes} | {xplat} | {models} | {drifted} |"
        )

    table_md = "\n".join(rows) if rows else "| _Pending first run_ | — | — | — | — | — | — | — |"

    bun_rows = []
    for rt in bun_doc.get("runtimes", []):
        ver = rt.get("version", "")
        st = rt.get("stacks") or {}
        f_h = (st.get("fetch") or {}).get("structuralHash", "—")
        fp384_h = (st.get("fetch-p384") or {}).get("structuralHash", "—")
        fstrict_h = (st.get("fetch-strict") or {}).get("structuralHash", "—")
        na_h = (st.get("node-https-alpn") or {}).get("structuralHash", "—")
        nap384_h = (st.get("node-https-alpn-p384") or {}).get("structuralHash", "—")
        n_h = (st.get("node-https") or {}).get("structuralHash", "—")
        bun_rows.append(
            f"| `Bun {ver}` | `{f_h}` | `{fp384_h}` | `{fstrict_h}` | `{na_h}` | `{nap384_h}` | `{n_h}` |"
        )
    bun_table_md = "\n".join(bun_rows) if bun_rows else "| — | — | — | — | — | — | — |"

    updated_at = channels_doc.get("updatedAt", "—")
    latest_link = f"[`{cur_latest}`](data/versions/{cur_latest}.json)" if cur_latest and (versions_dir / f"{cur_latest}.json").is_file() else f"`{cur_latest or '—'}`"
    stable_link = f"[`{cur_stable}`](data/versions/{cur_stable}.json)" if cur_stable and (versions_dir / f"{cur_stable}.json").is_file() else f"`{cur_stable or '—'}`"

    return f"""# Claude Code Tracker

Automated, **100% black-box** release & wire-compatibility tracker for official Claude Code CLI builds.

Monitors `downloads.claude.ai/claude-code-releases/latest` and `/stable` every hour (with `repository_dispatch` & `workflow_dispatch` support), runs each new release across Linux (`x64`/`arm64`), macOS (`arm64`), and Windows (`x64`) inside a completely offline local `HTTPS_PROXY` + `NODE_EXTRA_CA_CERTS` harness, and publishes structured JSON snapshots for enterprise proxy / SSL-inspection compatibility monitoring.

> **Methodology & Scope**: Strictly black-box network observation only. No binary reverse-engineering, decompilation, or extraction of prompt prose. Zero network traffic is sent to Anthropic during probing; all HTTP responses are synthesized locally on `127.0.0.1`.

## What Is Tracked

- **Official Channels & Distribution Metadata** (`latest`, `stable`, `manifest.json`): channel pointers, rollback detection, git commit, build timestamp, `sdkCompat`, and SHA-256 checksums / sizes for all published platforms.
- **L1 TLS Fingerprints (Cross-Platform)**: 6-vector canonical `structuralHash` (GREASE & ephemeral session-resumption stripped), `JA3`, `JA4`, cipher suites, curves/PQ groups, supported versions, ALPN, and signature algorithms — cross-matched black-box against official `oven-sh/bun` releases.
- **L2–L5 Redacted Protocol Schema**: contacted hosts & endpoints, HTTP header names/order, `User-Agent`, `anthropic-version`, `anthropic-beta` flags, default model IDs, redacted top-level JSON schema keys, and OAuth refresh wire shape.

## Current Channels

- **`latest`**: {latest_link} ([`data/latest.json`](data/latest.json))
- **`stable`**: {stable_link} ([`data/stable.json`](data/stable.json))
- **Channel pointers & rollback log**: [`data/channels.json`](data/channels.json)
- **Last Updated**: `{updated_at}`
- **Other Machine-Readable Files**:
  - Known TLS hash registry: [`data/known-hashes.json`](data/known-hashes.json)
  - Official Bun runtime fingerprints & SHA-256s: [`data/bun-runtimes.json`](data/bun-runtimes.json)
  - Full version archive: [`data/versions/`](data/versions/)

## Tracked Releases

| Version | Channel | Build Date | Matched Bun | TLS Structural Hashes | Cross-Platform | Default Models | TLS Drift |
| :--- | :---: | :---: | :---: | :--- | :---: | :--- | :---: |
{table_md}

## Official Bun Runtime Fingerprints (Black-Box Baseline)

| Bun Version | `fetch()` | `fetch()` P-384 | `fetch()` Strict (`ALL:!kRSA`) | `node:tls + ALPN` | `node:tls + ALPN` P-384 | `node:tls` (no ALPN) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
{bun_table_md}

## Local Usage

```bash
# Run unit tests
go test -race ./...
python3 -m unittest discover -s scripts -p "test_*.py"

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


def sync_channel_files(
    repo_root: Path,
    channels_doc: dict[str, Any],
    now_iso: str,
) -> None:
    versions_dir = repo_root / "data" / "versions"
    write_json(repo_root / "data" / "channels.json", channels_doc)

    cur_latest = channels_doc.get("latest", "")
    if cur_latest:
        lv = read_json(versions_dir / f"{cur_latest}.json")
        if lv:
            write_json(repo_root / "data" / "latest.json", build_channel_summary(lv, "latest", now_iso))

    cur_stable = channels_doc.get("stable", "")
    if cur_stable:
        sv = read_json(versions_dir / f"{cur_stable}.json")
        if sv:
            write_json(repo_root / "data" / "stable.json", build_channel_summary(sv, "stable", now_iso))


def find_previous_version_doc(versions_dir: Path, target_version: str) -> tuple[str | None, dict[str, Any]]:
    """Finds the highest already-tracked version strictly older than target_version for fair drift comparison."""
    target_key = semver_key(target_version)
    candidates = []
    for p in versions_dir.glob("*.json"):
        v = p.stem
        if v == target_version:
            continue
        k = semver_key(v)
        if k < target_key:
            candidates.append((k, v, p))
    if not candidates:
        return None, {}
    candidates.sort(reverse=True)
    _, prev_ver, prev_path = candidates[0]
    return prev_ver, read_json(prev_path, {}) or {}


def write_outputs(path: str, kv: dict[str, str]) -> None:
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        for k, v in kv.items():
            fh.write(f"{k}={v}\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="")
    ap.add_argument("--probes-dir", default="", help="Directory containing <platform>.json probe outputs")
    ap.add_argument("--bun-runtimes", default="")
    ap.add_argument("--official-latest", default="", help="Current official /latest channel version")
    ap.add_argument("--official-stable", default="", help="Current official /stable channel version")
    ap.add_argument("--sync-channels-only", action="store_true", help="Only update channel pointers and README without probing")
    ap.add_argument("--repo-root", default=".")
    ap.add_argument("--drift-report-md", default="")
    ap.add_argument("--github-output", default="")
    args = ap.parse_args()

    repo_root = Path(args.repo_root).resolve()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # Seed channels from previous channels.json or legacy latest.json
    prev_channels = read_json(repo_root / "data" / "channels.json", None)
    if prev_channels is None:
        legacy_latest = read_json(repo_root / "data" / "latest.json", {}) or {}
        prev_channels = {
            "latest": legacy_latest.get("version", ""),
            "stable": "",
            "recalledVersions": [],
            "history": [],
        }

    official_latest = args.official_latest.strip()
    official_stable = args.official_stable.strip()

    versions_dir = repo_root / "data" / "versions"

    # Mode 2: channel-sync-only (rollback or stable promotion of already-tracked version)
    if args.sync_channels_only:
        bun_doc = read_json(repo_root / "data" / "bun-runtimes.json", {"runtimes": []})
        resolved_latest, resolved_stable = resolve_tracked_channels(
            versions_dir, prev_channels, official_latest, official_stable
        )
        channels_doc, rolled_back, recalled_ver = update_channels(
            prev_channels, resolved_latest, resolved_stable, now_iso
        )
        sync_channel_files(repo_root, channels_doc, now_iso)
        readme = render_readme(repo_root, channels_doc, bun_doc)
        (repo_root / "README.md").write_text(readme, encoding="utf-8")

        commit_msg = f"track(channels): latest={channels_doc['latest']} stable={channels_doc['stable']}"
        if rolled_back and recalled_ver:
            commit_msg = f"track(rollback): latest {recalled_ver} -> {channels_doc['latest']}"

        write_outputs(args.github_output, {
            "version": channels_doc["latest"],
            "commit_message": commit_msg,
            "has_tls_drift": "false",
            "has_breaking_drift": "false",
            "latest_rolled_back": "true" if rolled_back else "false",
            "recalled_version": recalled_ver or "",
            "matched_buns": "",
            "structural_hashes": "",
        })
        print(
            f"[aggregate] channels-only latest={channels_doc['latest']} "
            f"stable={channels_doc['stable']} rolled_back={rolled_back}"
        )
        return

    # Mode 1: full probe aggregation
    if not args.manifest or not args.probes_dir:
        raise SystemExit("--manifest and --probes-dir are required unless --sync-channels-only is set")

    manifest = read_json(Path(args.manifest))
    bun_doc = read_json(Path(args.bun_runtimes), {"runtimes": []}) if args.bun_runtimes else read_json(repo_root / "data" / "bun-runtimes.json", {"runtimes": []})
    bun_idx = build_bun_hash_index(bun_doc)

    version = str(manifest["version"])
    versions_dir = repo_root / "data" / "versions"
    prev_ver, prev_ver_doc = find_previous_version_doc(versions_dir, version)

    known_hashes_doc = read_json(repo_root / "data" / "known-hashes.json", {"hashes": {}, "knownHosts": []}) or {"hashes": {}, "knownHosts": []}
    known_hashes: dict[str, Any] = known_hashes_doc.get("hashes", {})
    known_hosts_set = set(known_hashes_doc.get("knownHosts", []))
    is_bootstrap = len(known_hashes) == 0

    # Is this a historical backfill (strictly older than current official latest)?
    effective_latest = official_latest or prev_channels.get("latest") or version
    is_backfill = bool(effective_latest) and semver_key(version) < semver_key(effective_latest)

    probes_dir = Path(args.probes_dir)
    platform_reports: dict[str, dict[str, Any]] = {}
    for p in sorted(probes_dir.glob("*.json")):
        rep = read_json(p)
        if rep and rep.get("platform"):
            platform_reports[rep["platform"]] = rep
    if not platform_reports:
        raise SystemExit(f"No platform probe JSON files found in {probes_dir}")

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

    matched_buns: set[str] = set()
    unmatched_hashes: list[str] = []
    for sh in all_struct_hashes:
        hits = bun_idx.get(sh, [])
        if hits:
            for h in hits:
                matched_buns.add(h["bunVersion"])
        else:
            unmatched_hashes.append(sh)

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

    # Backfilling an older historical version (e.g. initial stable 2.1.352) should not raise false alerts
    # for already-known Bun hashes, though truly unmatched hashes or cross-platform divergence still flag.
    has_tls_drift = (
        (not is_bootstrap and not is_backfill and len(new_tls_hashes) > 0)
        or (not cross_platform_consistent)
        or (len(unmatched_hashes) > 0)
    )
    has_breaking_drift = has_tls_drift or (not is_backfill and (len(new_hosts) > 0 or len(oauth_changes) > 0))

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
            "isBackfill": is_backfill,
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

    # Update cumulative known-hashes registry (preserve oldest firstSeenVersion & newest lastSeenVersion)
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
            if semver_key(version) < semver_key(known_hashes[sh].get("firstSeenVersion", version)):
                known_hashes[sh]["firstSeenVersion"] = version
            if semver_key(version) >= semver_key(known_hashes[sh].get("lastSeenVersion", "")):
                known_hashes[sh]["lastSeenVersion"] = version
            known_hashes[sh]["matchedBun"] = bun_idx.get(sh, [])

    known_hashes_out = {
        "updatedAt": now_iso,
        "knownHosts": sorted(known_hosts_set | all_hosts),
        "hashes": {k: known_hashes[k] for k in sorted(known_hashes.keys())},
    }

    # Persist version snapshot, bun catalog, known hashes first
    write_json(versions_dir / f"{version}.json", version_doc)
    write_json(repo_root / "data" / "known-hashes.json", known_hashes_out)
    write_json(repo_root / "data" / "bun-runtimes.json", bun_doc)

    # Update official channel pointers only for versions that have actually been persisted
    resolved_latest, resolved_stable = resolve_tracked_channels(
        versions_dir, prev_channels, official_latest, official_stable, probed_version=version
    )
    channels_doc, rolled_back, recalled_ver = update_channels(
        prev_channels,
        resolved_latest,
        resolved_stable,
        now_iso,
    )
    sync_channel_files(repo_root, channels_doc, now_iso)

    readme = render_readme(repo_root, channels_doc, bun_doc)
    (repo_root / "README.md").write_text(readme, encoding="utf-8")

    if args.drift_report_md:
        drift_md = build_drift_issue_md(version_doc, bun_doc)
        Path(args.drift_report_md).write_text(drift_md, encoding="utf-8")

    commit_msg = f"track(release): Claude Code {version}"
    if is_backfill and version == channels_doc.get("stable"):
        commit_msg = f"track(stable): backfill Claude Code {version}"
    elif is_backfill:
        commit_msg = f"track(backfill): Claude Code {version}"

    write_outputs(args.github_output, {
        "version": version,
        "commit_message": commit_msg,
        "has_tls_drift": "true" if has_tls_drift else "false",
        "has_breaking_drift": "true" if has_breaking_drift else "false",
        "cross_platform_consistent": "true" if cross_platform_consistent else "false",
        "latest_rolled_back": "true" if rolled_back else "false",
        "recalled_version": recalled_ver or "",
        "matched_buns": ",".join(version_doc["matchedBunVersions"]),
        "structural_hashes": ",".join(all_struct_hashes),
    })

    print(
        f"[aggregate] version={version} latest={channels_doc['latest']} stable={channels_doc['stable']} "
        f"hashes={all_struct_hashes} buns={version_doc['matchedBunVersions']} "
        f"xplat={cross_platform_consistent} backfill={is_backfill} rolled_back={rolled_back} "
        f"tls_drift={has_tls_drift} breaking_drift={has_breaking_drift}"
    )


if __name__ == "__main__":
    main()
