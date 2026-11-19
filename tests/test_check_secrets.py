"""Regression coverage for secret scan scope and failure handling."""

import json
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import check_secrets


@pytest.fixture(scope="session", autouse=True)
def clean_repository_test_artifacts(
    tmp_path_factory: pytest.TempPathFactory,
) -> Iterator[None]:
    """Remove pytest-owned artifacts before the subsequent root secret scan."""
    expected = Path(__file__).resolve().parents[1] / "tests" / ".tmp"
    base = tmp_path_factory.getbasetemp()
    if base.is_symlink() or base.is_junction() or base.resolve() != expected:
        raise RuntimeError("Run tests with --basetemp tests/.tmp")
    try:
        yield
    finally:
        # rmtree removes contained links without traversing their targets.
        if base.is_symlink() or base.is_junction() or base.resolve() != expected:
            raise RuntimeError("Unsafe pytest temporary directory")
        shutil.rmtree(base)


def test_git_inventory_keeps_tracked_and_new_files_and_excludes_generated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tracked = tmp_path / "tracked.py"
    new = tmp_path / "new.py"
    ignored = tmp_path / ".venv" / "generated.py"
    ignored.parent.mkdir()
    for path in (tracked, new, ignored):
        path.write_text("placeholder", encoding="utf-8")

    def git_inventory(
        *args: object, **kwargs: object
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess([], 0, b"tracked.py\0new.py\0")

    monkeypatch.setattr(subprocess, "run", git_inventory)
    try:
        assert check_secrets.repository_files(tmp_path) == [
            Path("new.py"),
            Path("tracked.py"),
        ]
    finally:
        for path in (tracked, new, ignored):
            path.unlink(missing_ok=True)


def test_real_git_inventory_includes_new_source_and_excludes_cache(
    tmp_path: Path,
) -> None:
    root = Path.cwd()
    new = tmp_path / "new_source.py"
    cache = tmp_path / "__pycache__" / "generated.py"
    cache.parent.mkdir()
    new.write_text("placeholder", encoding="utf-8")
    cache.write_text("placeholder", encoding="utf-8")
    try:
        # Git lists paths relative to its working directory. Restrict each
        # inventory to the relevant subtree so pytest's sibling *current links
        # cannot contaminate this test; scanner link rejection is unchanged.
        assert Path("check_secrets.py") in check_secrets.repository_files(
            root / "scripts"
        )
        paths = check_secrets.repository_files(tmp_path)
        assert new.relative_to(tmp_path) in paths
        assert cache.relative_to(tmp_path) not in paths
    finally:
        new.unlink(missing_ok=True)
        cache.unlink(missing_ok=True)


def test_tracked_ignored_path_is_not_excluded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / ".venv" / "tracked.py"
    path.parent.mkdir()
    path.write_text("placeholder", encoding="utf-8")
    result = subprocess.CompletedProcess([], 0, b".venv/tracked.py\0")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: result)
    try:
        assert check_secrets.repository_files(tmp_path) == [Path(".venv/tracked.py")]
    finally:
        path.unlink(missing_ok=True)


def test_synthetic_secret_in_new_source_is_detected_without_disclosure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "new.py"
    canary = "AKIA" + "Q7M4P9X2K8A6T3R5"
    try:
        path.write_text('key = "' + canary + '"\n', encoding="utf-8")
        assert check_secrets.scan_files(tmp_path, [Path("new.py")]) > 0
        captured = capsys.readouterr()
        assert canary not in captured.out + captured.err
    finally:
        path.unlink(missing_ok=True)


def test_unsafe_paths_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = subprocess.CompletedProcess([], 0, b"../outside.py\0")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: result)
    with pytest.raises(check_secrets.ScanError, match="Unsafe"):
        check_secrets.repository_files(tmp_path)


def test_linked_parent_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = subprocess.CompletedProcess([], 0, b"linked/file.py\0")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: result)
    original = Path.is_symlink
    with (
        patch.object(
            Path, "is_symlink", lambda self: self.name == "linked" or original(self)
        ),
        pytest.raises(check_secrets.ScanError, match="link"),
    ):
        check_secrets.repository_files(tmp_path)


def test_scanner_failures_are_not_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.CalledProcessError(2, "scanner")

    monkeypatch.setattr(subprocess, "run", fail)
    with pytest.raises(check_secrets.ScanError):
        check_secrets.scan_files(tmp_path, [Path("source.py")])


def test_invalid_scanner_output_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = subprocess.CompletedProcess([], 0, json.dumps({"results": []}))
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: result)
    with pytest.raises(check_secrets.ScanError):
        check_secrets.scan_files(tmp_path, [Path("source.py")])


def test_main_reports_failure_without_diagnostics(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(root: Path) -> list[Path]:
        raise check_secrets.ScanError("sensitive diagnostic")

    monkeypatch.setattr(check_secrets, "repository_files", fail)
    assert check_secrets.main() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Secret scanner failed\n"


def test_git_identity_failure_is_sanitized(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.CalledProcessError(
            128,
            "git",
            output="synthetic-sensitive-output",
            stderr="synthetic-sensitive-diagnostic",
        )

    monkeypatch.setattr(subprocess, "run", fail)
    assert check_secrets.main() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Secret scanner failed\n"
