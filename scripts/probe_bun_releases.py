#!/usr/bin/env python3
"""
Black-box official Bun runtime TLS prober & SHASUMS256 catalog builder.

Checks the latest official `oven-sh/bun` GitHub Release (plus baseline versions)
and runs `./probe --mode bun` for any Bun version not yet recorded in
`data/bun-runtimes.json`. Extracts verified 4-platform archive SHA-256 digests
from official `SHASUMS256.txt`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

BASELINE_VERSIONS = ["1.5.0", "1.4.5"]

PLATFORM_ASSETS = {
    "linux/amd64": "bun-linux-x64.zip",
    "linux/arm64": "bun-linux-aarch64.zip",
    "darwin/amd64": "bun-darwin-x64.zip",
    "darwin/arm64": "bun-darwin-aarch64.zip",
}


def http_get_bytes(url: str, headers: dict[str, str] | None = None) -> bytes:
    hdrs = {"User-Agent": "claude-code-tracker/1.0"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def github_headers() -> dict[str, str]:
    tok = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    h = {"Accept": "application/vnd.github+json"}
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def latest_bun_release() -> tuple[str, str]:
    raw = http_get_bytes("https://api.github.com/repos/oven-sh/bun/releases/latest", github_headers())
    doc = json.loads(raw.decode("utf-8"))
    tag = str(doc.get("tag_name") or "").strip()
    pub = str(doc.get("published_at") or "").strip()
    ver = tag.removeprefix("bun-v").removeprefix("v")
    return ver, pub


def fetch_bun_release_meta(ver: str) -> tuple[str, dict[str, str]]:
    tag = f"bun-v{ver}"
    pub = ""
    try:
        raw = http_get_bytes(f"https://api.github.com/repos/oven-sh/bun/releases/tags/{tag}", github_headers())
        doc = json.loads(raw.decode("utf-8"))
        pub = str(doc.get("published_at") or "").strip()
    except Exception:
        pass

    sums_url = f"https://github.com/oven-sh/bun/releases/download/{tag}/SHASUMS256.txt"
    sums_text = http_get_bytes(sums_url).decode("utf-8", "replace")
    by_name: dict[str, str] = {}
    for line in sums_text.splitlines():
        parts = line.strip().split()
        if len(parts) >= 2 and len(parts[0]) == 64:
            fname = parts[1].lstrip("*")
            by_name[fname] = parts[0].lower()

    archive_sha: dict[str, str] = {}
    for plat, asset in PLATFORM_ASSETS.items():
        if asset in by_name:
            archive_sha[plat] = by_name[asset]
    return pub, archive_sha


def host_bun_platform() -> tuple[str, str]:
    sys_name = platform.system().lower()
    mach = platform.machine().lower()
    arch = "arm64" if mach in ("arm64", "aarch64") else "amd64"
    key = f"{sys_name}/{arch}"
    if key not in PLATFORM_ASSETS:
        raise RuntimeError(f"Unsupported host platform for Bun probe: {key}")
    return key, PLATFORM_ASSETS[key]


def probe_one_bun(probe_bin: str, ver: str) -> dict:
    tag = f"bun-v{ver}"
    pub, archive_sha = fetch_bun_release_meta(ver)
    host_key, asset_name = host_bun_platform()
    expected_sha = archive_sha.get(host_key, "")
    if not expected_sha:
        raise RuntimeError(f"Missing SHASUMS256 entry for {asset_name} in {tag}")

    dl_url = f"https://github.com/oven-sh/bun/releases/download/{tag}/{asset_name}"
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"bun-{ver}-"))
    try:
        zip_path = tmp_dir / asset_name
        print(f"[bun] downloading {dl_url}...", file=sys.stderr)
        data = http_get_bytes(dl_url)
        actual_sha = hashlib.sha256(data).hexdigest()
        if actual_sha != expected_sha:
            raise RuntimeError(f"SHA-256 mismatch for {asset_name}: got {actual_sha}, expected {expected_sha}")
        zip_path.write_bytes(data)

        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(tmp_dir)

        bun_exe = None
        for p in tmp_dir.rglob("bun"):
            if p.is_file():
                bun_exe = p
                break
        if bun_exe is None:
            raise RuntimeError(f"bun binary not found inside {asset_name}")
        os.chmod(bun_exe, 0o755)

        out_json = tmp_dir / "bun-probe.json"
        subprocess.run(
            [probe_bin, "--mode", "bun", "--bun-bin", str(bun_exe), "--bun-version", ver, "--out", str(out_json)],
            check=True,
        )
        probed = json.loads(out_json.read_text("utf-8"))
        return {
            "version": probed.get("bunVersion") or ver,
            "tag": tag,
            "publishedAt": pub,
            "probedAt": probed.get("probedAt"),
            "archiveSha256": archive_sha,
            "structuralHashes": probed.get("structuralHashes", []),
            "stacks": probed.get("stacks", {}),
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--probe-bin", required=True)
    ap.add_argument("--existing", default="data/bun-runtimes.json")
    ap.add_argument("--out", required=True)
    ap.add_argument("--extra-versions", default="", help="Comma-separated extra Bun versions to probe")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    existing_map: dict[str, dict] = {}
    existing_path = Path(args.existing)
    if existing_path.is_file():
        try:
            doc = json.loads(existing_path.read_text("utf-8"))
            for item in doc.get("runtimes", []):
                if item.get("version"):
                    existing_map[item["version"]] = item
        except Exception as e:
            print(f"[bun] warning: failed reading {existing_path}: {e}", file=sys.stderr)

    latest_ver, _ = latest_bun_release()
    print(f"[bun] latest official oven-sh/bun release: {latest_ver}", file=sys.stderr)

    want_versions = list(BASELINE_VERSIONS)
    if latest_ver and latest_ver not in want_versions:
        want_versions.insert(0, latest_ver)
    for v in (x.strip() for x in args.extra_versions.split(",") if x.strip()):
        if v not in want_versions:
            want_versions.append(v)

    for ver in want_versions:
        if not args.force and ver in existing_map and existing_map[ver].get("structuralHashes"):
            print(f"[bun] reusing cached fingerprint for Bun {ver}", file=sys.stderr)
            continue
        existing_map[ver] = probe_one_bun(args.probe_bin, ver)

    def ver_key(v: str) -> tuple[int, ...]:
        parts = []
        for p in v.split("."):
            try:
                parts.append(int(p.split("-")[0]))
            except ValueError:
                parts.append(0)
        return tuple(parts)

    runtimes = [existing_map[v] for v in sorted(existing_map.keys(), key=ver_key, reverse=True)]
    out_doc = {
        "latestOfficialBun": latest_ver,
        "runtimes": runtimes,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(out_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[bun] wrote {out_path} ({len(runtimes)} runtimes)", file=sys.stderr)


if __name__ == "__main__":
    main()
