import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from ctf_agent.tools import ToolPolicyError, extract_archive, inspect_file


def test_inspect_file_hashes_workspace_artifact(tmp_path: Path):
    artifact_path = tmp_path / "input" / "prob"
    artifact_path.parent.mkdir()
    artifact_path.write_bytes(b"safe fixture")

    artifact = inspect_file(Path("input/prob"), tmp_path)

    assert artifact.path == artifact_path.resolve()
    assert artifact.sha256 == hashlib.sha256(b"safe fixture").hexdigest()
    assert artifact.size_bytes == 12


def test_inspect_file_rejects_outside_workspace(tmp_path: Path):
    outside = tmp_path.parent / "outside.bin"
    outside.write_bytes(b"outside")
    try:
        with pytest.raises(ToolPolicyError):
            inspect_file(outside, tmp_path)
    finally:
        outside.unlink()


def test_extract_zip_safely(tmp_path: Path):
    archive = tmp_path / "fixture.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("nested/readme.txt", "hello")

    extracted = extract_archive(archive, tmp_path / "extracted", tmp_path)

    assert extracted == ((tmp_path / "extracted/nested/readme.txt").resolve(),)
    assert extracted[0].read_text(encoding="utf-8") == "hello"


@pytest.mark.parametrize("member", ["../escape", "/absolute", "C:/windows/path"])
def test_extract_zip_rejects_path_traversal(tmp_path: Path, member: str):
    archive = tmp_path / "malicious.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr(member, "blocked")

    with pytest.raises(ToolPolicyError):
        extract_archive(archive, tmp_path / "extracted", tmp_path)


def test_extract_tar_rejects_symbolic_links(tmp_path: Path):
    archive = tmp_path / "links.tar"
    with tarfile.open(archive, "w") as bundle:
        regular = tarfile.TarInfo("target")
        regular.size = 1
        bundle.addfile(regular, io.BytesIO(b"x"))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "target"
        bundle.addfile(link)

    with pytest.raises(ToolPolicyError):
        extract_archive(archive, tmp_path / "extracted", tmp_path)


def test_extract_archive_enforces_expanded_size_limit(tmp_path: Path):
    archive = tmp_path / "large.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("large", b"x" * 32)

    with pytest.raises(ToolPolicyError):
        extract_archive(archive, tmp_path / "extracted", tmp_path, max_bytes=16)


def test_extract_archive_refuses_nonempty_destination(tmp_path: Path):
    archive = tmp_path / "fixture.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("new", "content")
    destination = tmp_path / "extracted"
    destination.mkdir()
    (destination / "existing").write_text("preserve", encoding="utf-8")

    with pytest.raises(ToolPolicyError):
        extract_archive(archive, destination, tmp_path)
    assert (destination / "existing").read_text(encoding="utf-8") == "preserve"

