"""Download and verify pinned oasdiff v1.42.0 CLI binary for Windows or Linux."""

from __future__ import annotations

import hashlib
import json
import platform
import stat
import tarfile
from pathlib import Path

import httpx

OASDIFF_VERSION = "1.42.0"

# Official checksums from https://github.com/oasdiff/oasdiff/releases/download/v1.42.0/checksums.txt
ARCHIVE_MANIFEST: dict[tuple[str, str], dict[str, str]] = {
    ("windows", "amd64"): {
        "filename": "oasdiff_1.42.0_windows_amd64.tar.gz",
        "url": "https://github.com/oasdiff/oasdiff/releases/download/v1.42.0/oasdiff_1.42.0_windows_amd64.tar.gz",
        "archive_sha256": "c21ac4963a53db2429740608df996ee97a29db91664b5b5fedccbe06ba8560ac",
        "binary_sha256": "d05589d78ba81f58fb9a94724a7a4f7db911a39a40edbf1092925a15acc92162",
        "binary_name": "oasdiff.exe",
    },
    ("linux", "amd64"): {
        "filename": "oasdiff_1.42.0_linux_amd64.tar.gz",
        "url": "https://github.com/oasdiff/oasdiff/releases/download/v1.42.0/oasdiff_1.42.0_linux_amd64.tar.gz",
        "archive_sha256": "38e86350eac8a1cb6e0dfe2e87b0fee04ebb44f552e2db693ce7284cbaed9462",
        "binary_sha256": "72c03c2a10423f9f897d4eb68b60e21752da0bf92e3c211f4f54e2834e5cbe0c",
        "binary_name": "oasdiff",
    },
}


def _platform_key() -> tuple[str, str]:
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    arch = "amd64" if machine in {"x86_64", "amd64"} else machine
    return sys_name, arch


def install_pinned_oasdiff(dest_dir: Path = Path("bin")) -> dict[str, str]:
    """Download, verify SHA-256, and extract the pinned oasdiff binary."""
    key = _platform_key()
    if key not in ARCHIVE_MANIFEST:
        raise RuntimeError(f"Unsupported platform for pinned oasdiff install: {key}")

    entry = ARCHIVE_MANIFEST[key]
    dest_dir.mkdir(parents=True, exist_ok=True)
    archive_path = dest_dir / entry["filename"]
    bin_path = dest_dir / entry["binary_name"]

    if not entry["url"].startswith("https://"):
        raise RuntimeError(f"Unsupported URL scheme in download manifest: {entry['url']}")
    resp = httpx.get(
        entry["url"],
        headers={"User-Agent": "TRACEGUARD-Installer/0.2"},
        timeout=60.0,
        follow_redirects=True,
    )
    resp.raise_for_status()
    archive_bytes = resp.content

    actual_archive_sha = hashlib.sha256(archive_bytes).hexdigest().lower()
    if actual_archive_sha != entry["archive_sha256"]:
        raise RuntimeError(
            f"Archive SHA-256 mismatch! expected={entry['archive_sha256']} "
            f"actual={actual_archive_sha}"
        )

    archive_path.write_bytes(archive_bytes)
    with tarfile.open(archive_path, "r:gz") as tf:
        target_member = None
        for member in tf.getmembers():
            if Path(member.name).name == entry["binary_name"]:
                target_member = member
                break
        if target_member is None:
            raise RuntimeError(f"Could not find {entry['binary_name']} inside {entry['filename']}")
        extracted = tf.extractfile(target_member)
        if extracted is None:
            raise RuntimeError(f"Failed to read {entry['binary_name']} from archive")
        bin_bytes = extracted.read()

    bin_sha = hashlib.sha256(bin_bytes).hexdigest().lower()
    if bin_sha != entry["binary_sha256"]:
        raise RuntimeError(
            f"Extracted binary SHA-256 mismatch! expected={entry['binary_sha256']} actual={bin_sha}"
        )
    bin_path.write_bytes(bin_bytes)
    if key[0] != "windows":
        bin_path.chmod(bin_path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    manifest = {
        "version": OASDIFF_VERSION,
        "platform": f"{key[0]}_{key[1]}",
        "archive_filename": entry["filename"],
        "archive_sha256": actual_archive_sha,
        "binary_path": str(bin_path),
        "binary_sha256": bin_sha,
    }
    manifest_json = json.dumps(manifest, indent=2)
    (dest_dir / "oasdiff_manifest.json").write_text(manifest_json, encoding="utf-8")
    return manifest


if __name__ == "__main__":
    result = install_pinned_oasdiff()
    print(json.dumps(result, indent=2))
