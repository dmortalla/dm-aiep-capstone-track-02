"""Fail CI when detect-secrets reports findings."""

import json
import subprocess
import sys


def main() -> int:
    completed = subprocess.run(
        [sys.executable, "-m", "detect_secrets", "scan", "--all-files"],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode:
        print("Secret scanner failed", file=sys.stderr)
        return completed.returncode
    results = json.loads(completed.stdout)["results"]
    count = sum(len(findings) for findings in results.values())
    print(f"Secret scan findings: {count}")
    return int(count != 0)


if __name__ == "__main__":
    raise SystemExit(main())
