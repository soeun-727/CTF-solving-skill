"""Workspace-confined file inspection and safe archive extraction."""

from __future__ import annotations

import hashlib
import shutil
import stat
import tarfile
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from ..models import ArtifactRef
from .errors import ToolInputError, ToolPolicyError

_CHUNK_SIZE = 1024 * 1024


def confined_path(path: Path, root: Path, *, must_exist: bool = True) -> Path:
    """Resolve a path and prove it remains beneath the selected workspace root."""

    resolved_root = root.expanduser().resolve()
    expanded = path.expanduser()
    candidate = expanded if expanded.is_absolute() else resolved_root / expanded
    lexical = candidate.absolute()
    current = lexical
    while current != resolved_root and current != current.parent:
        if current.exists() and current.is_symlink():
            raise ToolPolicyError("symbolic links are forbidden in workspace paths")
        current = current.parent
    resolved = lexical.resolve(strict=False)
    try:
        resolved.relative_to(resolved_root)
    except ValueError as exc:
        raise ToolPolicyError("path is outside the authorized workspace") from exc
    if must_exist and not resolved.exists():
        raise ToolInputError(f"path does not exist: {path}")
    return resolved


def inspect_file(
    path: Path,
    workspace_root: Path,
    *,
    artifact_type: str = "challenge_file",
    source: str = "user",
    created_by: str = "filesystem.inspect_file",
) -> ArtifactRef:
    """Hash a regular, non-symlink file without executing it."""

    resolved = confined_path(path, workspace_root)
    if not resolved.is_file():
        raise ToolInputError("artifact must be a regular file")

    digest = hashlib.sha256()
    with resolved.open("rb") as stream:
        for chunk in iter(lambda: stream.read(_CHUNK_SIZE), b""):
            digest.update(chunk)
    return ArtifactRef(
        artifact_id=uuid.uuid4().hex,
        artifact_type=artifact_type,
        path=resolved,
        sha256=digest.hexdigest(),
        source=source,
        created_by=created_by,
        size_bytes=resolved.stat().st_size,
    )


def _safe_member_path(name: str, destination: Path) -> Path:
    normalized = name.replace("\\", "/")
    member = PurePosixPath(normalized)
    if member.is_absolute() or not member.parts or any(part in {"", ".", ".."} for part in member.parts):
        raise ToolPolicyError(f"unsafe archive member path: {name!r}")
    if any(":" in part for part in member.parts):
        raise ToolPolicyError(f"drive-qualified or alternate-stream archive path: {name!r}")
    target = destination.joinpath(*member.parts).resolve(strict=False)
    try:
        target.relative_to(destination)
    except ValueError as exc:
        raise ToolPolicyError(f"archive member escapes destination: {name!r}") from exc
    return target


def _validate_archive_limits(count: int, total_size: int, max_files: int, max_bytes: int) -> None:
    if count > max_files:
        raise ToolPolicyError(f"archive exceeds {max_files} entries")
    if total_size > max_bytes:
        raise ToolPolicyError(f"archive expands beyond {max_bytes} bytes")


def extract_archive(
    archive_path: Path,
    destination: Path,
    workspace_root: Path,
    *,
    max_files: int = 1_000,
    max_bytes: int = 256 * 1024 * 1024,
) -> tuple[Path, ...]:
    """Safely extract ZIP or TAR content after a complete metadata preflight."""

    archive = confined_path(archive_path, workspace_root)
    output = confined_path(destination, workspace_root, must_exist=False)
    if archive.is_symlink() or not archive.is_file():
        raise ToolPolicyError("archive must be a regular, non-symlink file")
    if output.exists() and (output.is_symlink() or not output.is_dir()):
        raise ToolPolicyError("extraction destination must be a real directory")
    if output.exists() and any(output.iterdir()):
        raise ToolPolicyError("extraction destination must be empty")

    if zipfile.is_zipfile(archive):
        return _extract_zip(archive, output, max_files=max_files, max_bytes=max_bytes)
    if tarfile.is_tarfile(archive):
        return _extract_tar(archive, output, max_files=max_files, max_bytes=max_bytes)
    raise ToolInputError("supported archive formats are ZIP and TAR")


def _extract_zip(
    archive: Path, destination: Path, *, max_files: int, max_bytes: int
) -> tuple[Path, ...]:
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        _validate_archive_limits(len(members), sum(item.file_size for item in members), max_files, max_bytes)
        planned: list[tuple[zipfile.ZipInfo, Path]] = []
        for item in members:
            mode = item.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ToolPolicyError(f"archive links are forbidden: {item.filename!r}")
            planned.append((item, _safe_member_path(item.filename, destination)))

        destination.mkdir(parents=True, exist_ok=True)
        extracted: list[Path] = []
        for item, target in planned:
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(item) as source, target.open("xb") as sink:
                shutil.copyfileobj(source, sink, length=_CHUNK_SIZE)
            extracted.append(target)
        return tuple(extracted)


def _extract_tar(
    archive: Path, destination: Path, *, max_files: int, max_bytes: int
) -> tuple[Path, ...]:
    with tarfile.open(archive, mode="r:*") as bundle:
        members = bundle.getmembers()
        _validate_archive_limits(len(members), sum(item.size for item in members), max_files, max_bytes)
        planned: list[tuple[tarfile.TarInfo, Path]] = []
        for item in members:
            if not (item.isfile() or item.isdir()):
                raise ToolPolicyError(f"archive links and special files are forbidden: {item.name!r}")
            planned.append((item, _safe_member_path(item.name, destination)))

        destination.mkdir(parents=True, exist_ok=True)
        extracted: list[Path] = []
        for item, target in planned:
            if item.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            source = bundle.extractfile(item)
            if source is None:
                raise ToolInputError(f"could not read archive member: {item.name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with source, target.open("xb") as sink:
                shutil.copyfileobj(source, sink, length=_CHUNK_SIZE)
            extracted.append(target)
        return tuple(extracted)
