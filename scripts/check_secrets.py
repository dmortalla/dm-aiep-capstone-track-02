"""Scan tracked and non-ignored untracked repository files for secrets."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any


class ScanError(Exception):
    """A scan could not be completed safely."""


def repository_files(root: Path) -> list[Path]:
    """Return current tracked and non-ignored untracked files, without traversal."""
    try:
        result = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=root,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ScanError("Cannot enumerate repository files") from exc
    files: list[Path] = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        relative = Path(os.fsdecode(raw))
        if relative.is_absolute() or ".." in relative.parts:
            raise ScanError("Unsafe repository path")
        current = root
        for part in relative.parts:
            current = current / part
            if current.is_symlink() or current.is_junction():
                raise ScanError("Repository path contains a link")
        try:
            info = current.stat()
        except FileNotFoundError:
            continue  # A tracked file may have been deleted from the worktree.
        except OSError as exc:
            raise ScanError("Cannot inspect repository file") from exc
        if not stat.S_ISREG(info.st_mode):
            raise ScanError("Repository path is not a regular file")
        files.append(relative)
    return sorted(set(files))


def scan_files(root: Path, files: list[Path]) -> int:
    """Scan explicit repository files and return only the number of findings."""
    count = 0
    for start in range(0, len(files), 50):
        batch = files[start : start + 50]
        try:
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "detect_secrets",
                    "scan",
                    "--no-verify",
                    "--",
                    *map(str, batch),
                ],
                cwd=root,
                capture_output=True,
                text=True,
                check=True,
            )
            payload: dict[str, Any] = json.loads(completed.stdout)
            results = payload["results"]
            if not isinstance(results, dict) or any(
                not isinstance(value, list) for value in results.values()
            ):
                raise ValueError("Invalid scan output")
            count += sum(len(value) for value in results.values())
        except (
            OSError,
            subprocess.CalledProcessError,
            ValueError,
            KeyError,
            TypeError,
        ) as exc:
            raise ScanError("Secret scanner failed") from exc
    return count


def main() -> int:
    """Fail closed on errors or findings without displaying secret data."""
    try:
        root = Path.cwd()
        identity = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=root,
            capture_output=True,
            text=True,
            check=True,
        )
        if os.path.normcase(
            os.path.normpath(identity.stdout.strip())
        ) != os.path.normcase(os.path.normpath(str(root))):
            raise ScanError("Run the scanner from the repository root")
        files = repository_files(root)
        if not files:
            raise ScanError("No repository files found")
        count = scan_files(root, files)
    except OSError, subprocess.CalledProcessError, ScanError:
        print("Secret scanner failed", file=sys.stderr)
        return 1
    print(f"Secret scan findings: {count}")
    return int(count != 0)


if __name__ == "__main__":
    raise SystemExit(main())
