"""Path-traversal and archive-bomb safe file handling for consumer repositories."""

from __future__ import annotations

import io
import stat
import zipfile
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from packages.domain.errors import ResourceLimitError, SecurityViolationError
from packages.security.secrets import is_sensitive_filename

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)

_MAX_ZIP_RATIO = 100


def is_safe_workspace_path(root: Path, candidate: Path) -> bool:
    """Verify candidate stays strictly inside root without symlink escapes."""
    try:
        resolved_root = root.resolve(strict=True)
        resolved_candidate = candidate.resolve(strict=False)
        resolved_candidate.relative_to(resolved_root)
    except (OSError, ValueError):
        return False

    # Reject symlinks at any parent segment inside root
    current = candidate
    while True:
        if current.is_symlink():
            return False
        if current.resolve(strict=False) == resolved_root:
            break
        parent = current.parent
        if parent == current:
            return False
        current = parent
    return True


def iter_safe_workspace_files(
    root: Path,
    *,
    max_files: int = 500,
    max_total_bytes: int = 52_428_800,
) -> Iterator[tuple[str, Path]]:
    """Yield safe relative POSIX paths and resolved Paths inside a workspace root."""
    if not root.exists() or not root.is_dir():
        raise SecurityViolationError(f"Consumer workspace does not exist: {root}")
    if root.is_symlink():
        raise SecurityViolationError("Consumer workspace root must not be a symlink")

    resolved_root = root.resolve(strict=True)
    file_count = 0
    total_bytes = 0

    for item in sorted(resolved_root.rglob("*")):
        rel = item.relative_to(resolved_root)
        parts = rel.parts
        if any(part in _IGNORED_DIRS for part in parts):
            continue
        if item.is_symlink():
            raise SecurityViolationError(
                f"Symlink detected inside untrusted consumer repository: {rel.as_posix()}",
                code="SYMLINK_FORBIDDEN",
            )
        if not item.is_file():
            continue

        rel_posix = rel.as_posix()
        if is_sensitive_filename(rel_posix):
            continue

        size = item.stat().st_size
        file_count += 1
        total_bytes += size
        if file_count > max_files:
            raise ResourceLimitError(
                f"Consumer repository file count exceeds limit {max_files}",
                details={"max_files": max_files},
            )
        if total_bytes > max_total_bytes:
            raise ResourceLimitError(
                f"Consumer repository total bytes exceed limit {max_total_bytes}",
                details={"max_total_bytes": max_total_bytes},
            )
        yield rel_posix, item


def safe_extract_zip(
    zip_bytes: bytes,
    dest_dir: Path,
    *,
    max_files: int = 500,
    max_uncompressed_bytes: int = 52_428_800,
) -> list[str]:
    """Safely extract a consumer repository ZIP archive preventing traversal and zip bombs."""
    if len(zip_bytes) > max_uncompressed_bytes:
        raise ResourceLimitError("Uploaded archive exceeds maximum allowed byte size")

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve(strict=True)
    extracted: list[str] = []
    total_uncompressed = 0

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise SecurityViolationError(f"Invalid ZIP archive: {exc}") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise ResourceLimitError(
                f"Archive contains {len(infos)} entries, exceeding max {max_files}"
            )

        for info in infos:
            member = info.filename.replace("\\", "/")
            posix = PurePosixPath(member)
            if posix.is_absolute() or ".." in posix.parts or member.startswith("/"):
                raise SecurityViolationError(
                    f"Path traversal detected in archive member: {info.filename}",
                    code="PATH_TRAVERSAL_FORBIDDEN",
                )
            # Check Unix symlink mode bits in external_attr
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise SecurityViolationError(
                    f"Symlink entry forbidden in archive: {info.filename}",
                    code="SYMLINK_FORBIDDEN",
                )
            if info.is_dir():
                continue

            if any(part in _IGNORED_DIRS for part in posix.parts):
                continue
            if is_sensitive_filename(member):
                continue

            if info.compress_size > 0 and (info.file_size / info.compress_size) > _MAX_ZIP_RATIO:
                raise ResourceLimitError(
                    f"Suspicious compression ratio on archive member: {info.filename}"
                )

            total_uncompressed += info.file_size
            if total_uncompressed > max_uncompressed_bytes:
                raise ResourceLimitError(
                    f"Uncompressed archive bytes exceed limit {max_uncompressed_bytes}"
                )

            target_path = (resolved_dest / posix).resolve(strict=False)
            try:
                target_path.relative_to(resolved_dest)
            except ValueError as exc:
                raise SecurityViolationError(
                    f"Extracted path escapes destination directory: {info.filename}",
                    code="PATH_TRAVERSAL_FORBIDDEN",
                ) from exc

            target_path.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target_path.open("wb") as dst:
                data = src.read(info.file_size + 1)
                if len(data) > info.file_size:
                    raise ResourceLimitError(
                        f"Zip member exceeded declared file_size (zip bomb guard): {info.filename}"
                    )
                dst.write(data)
            extracted.append(member)

    return extracted
