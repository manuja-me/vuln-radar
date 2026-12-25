#!/usr/bin/env python3
"""Assemble Tauri v2 updater latest.json from collected release artifacts."""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import urllib.parse
from pathlib import Path


def find_single(artifacts_dir: Path, pattern: str) -> Path | None:
    matches = sorted(p for p in artifacts_dir.glob(pattern) if p.is_file())
    if len(matches) > 1:
        names = ", ".join(p.name for p in matches)
        raise RuntimeError(f"Expected at most one file matching '{pattern}', found: {names}")
    return matches[0] if matches else None


def read_signature(bundle_path: Path) -> str:
    sig_path = bundle_path.with_name(f"{bundle_path.name}.sig")
    if not sig_path.is_file():
        raise RuntimeError(f"Missing updater signature file for {bundle_path.name}: expected {sig_path.name}")
    signature = sig_path.read_text(encoding="utf-8").strip()
    if not signature:
        raise RuntimeError(f"Updater signature file is empty: {sig_path.name}")
    return signature


def build_download_url(repo: str, tag: str, filename: str) -> str:
    encoded_name = urllib.parse.quote(filename, safe="")
    return f"https://github.com/{repo}/releases/download/{tag}/{encoded_name}"


def build_platform_entry(bundle_path: Path, repo: str, tag: str) -> dict[str, str]:
    return {
        "signature": read_signature(bundle_path),
        "url": build_download_url(repo, tag, bundle_path.name),
    }


def generate_manifest(
    artifacts_dir: Path,
    version: str,
    tag: str,
    repo: str,
    notes: str,
    pub_date: str | None = None,
) -> dict:
    if not artifacts_dir.is_dir():
        raise RuntimeError(f"Artifacts directory does not exist: {artifacts_dir}")

    platforms: dict[str, dict[str, str]] = {}

    # macOS universal updater bundle (.app.tar.gz + .app.tar.gz.sig)
    macos_bundle = find_single(artifacts_dir, "*.app.tar.gz")
    if macos_bundle is None:
        raise RuntimeError("Missing macOS updater bundle (*.app.tar.gz)")
    macos_entry = build_platform_entry(macos_bundle, repo, tag)
    platforms["darwin-aarch64"] = macos_entry
    platforms["darwin-x86_64"] = macos_entry

    # Linux x86_64 updater bundle (.AppImage + .AppImage.sig, fallback .AppImage.tar.gz)
    linux_bundle = find_single(artifacts_dir, "*.AppImage") or find_single(artifacts_dir, "*.AppImage.tar.gz")
    if linux_bundle is None:
        raise RuntimeError("Missing Linux updater bundle (*.AppImage or *.AppImage.tar.gz)")
    platforms["linux-x86_64"] = build_platform_entry(linux_bundle, repo, tag)

    # Windows x86_64 updater bundle (prefer NSIS *-setup.exe, fallback *.msi)
    win_nsis = find_single(artifacts_dir, "*-setup.exe")
    win_msi = find_single(artifacts_dir, "*.msi")
    win_primary = win_nsis or win_msi
    if win_primary is None:
        raise RuntimeError("Missing Windows updater bundle (*-setup.exe or *.msi)")
    platforms["windows-x86_64"] = build_platform_entry(win_primary, repo, tag)

    if win_nsis is not None and win_nsis.with_name(f"{win_nsis.name}.sig").is_file():
        platforms["windows-x86_64-nsis"] = build_platform_entry(win_nsis, repo, tag)
    if win_msi is not None and win_msi.with_name(f"{win_msi.name}.sig").is_file():
        platforms["windows-x86_64-msi"] = build_platform_entry(win_msi, repo, tag)

    timestamp = pub_date or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "version": version.lstrip("v"),
        "notes": notes,
        "pub_date": timestamp,
        "platforms": platforms,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Tauri v2 latest.json updater manifest.")
    parser.add_argument("--artifacts-dir", required=True, type=Path, help="Directory containing release artifacts")
    parser.add_argument("--version", required=True, help="Release version (semver, with or without leading 'v')")
    parser.add_argument("--tag", required=True, help="GitHub release tag name (e.g. v1.5.2)")
    parser.add_argument("--repo", required=True, help="GitHub repository in owner/repo format")
    parser.add_argument("--notes", required=True, help="Release notes text")
    parser.add_argument("--output", required=True, type=Path, help="Path to write latest.json")
    parser.add_argument("--pub-date", default=None, help="Optional RFC 3339 UTC timestamp override")
    args = parser.parse_args()

    try:
        manifest = generate_manifest(
            artifacts_dir=args.artifacts_dir,
            version=args.version,
            tag=args.tag,
            repo=args.repo,
            notes=args.notes,
            pub_date=args.pub_date,
        )
    except RuntimeError as exc:
        print(f"Error generating latest.json: {exc}", file=sys.stderr)
        return 1

    args.output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Generated {args.output} for version {manifest['version']} with platforms: {', '.join(manifest['platforms'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
