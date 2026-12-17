"""Release gate runner and static policy checkers (S14, G1 to G11).

DETERMINISTIC. NOT LIVE. Standard library only. This is the deterministic
milestone gate table from ``docs/DEFINITION_OF_DONE.md``. G10 (live-provider)
and G11 (deployed-operation) are NOT_APPLICABLE for a milestone and NOT_MET
for the full production-ready class; nothing here can satisfy them.

Usage (from the repository root, ``PYTHONPATH=src``)::

    python scripts/release_gates.py --regression-log EVIDENCE/s14-regression.log \
        --container-evidence EVIDENCE/s14-container.json --strict

The checkers are importable so tests can mutate their inputs.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import IO

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
PASS, FAIL, NOT_RUN = "PASS", "FAIL", "NOT_RUN"
NOT_APPLICABLE, NOT_MET = "NOT_APPLICABLE", "NOT_MET"
MILESTONE_NOTE = (
    "Deterministic milestone. Not live-verified. Not deployed. Not production-ready."
)
SECRET_NAME = re.compile(
    r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL)", re.IGNORECASE
)
NEGATION = re.compile(
    r"\b(not|never|no|cannot|can't|without|nor|neither|none|isn't|is not)\b",
    re.IGNORECASE,
)
STATUSES = {"Verified", "Not met"}
FORBIDDEN_STATUS = {"Planned", "In progress", "Implemented"}
BASIC_ROLES = ("roles/owner", "roles/editor", "roles/viewer")
PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
UI_FORBIDDEN_PREFIXES = (
    "roles/secretmanager",
    "roles/cloudsql",
    "roles/aiplatform",
    "roles/storage",
    "roles/iam",
    "roles/owner",
    "roles/editor",
)
PROJECT_ROLE_ALLOWLIST = frozenset({"roles/logging.logWriter"})
CANARY_PATTERN = re.compile(r"canary-s\d+-[0-9a-f]{6,}", re.IGNORECASE)
SECRET_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bya29\.[0-9A-Za-z_-]{20,}"),
    re.compile(r"\beyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{5,}"),
    re.compile(r"[?&]sig=(?!synthetic-)[A-Za-z0-9%+/=_-]{16,}"),
)


# --- Dockerfile and .dockerignore -------------------------------------------------


def check_dockerfile(text: str) -> list[str]:
    """Policy for DEP-02: pinned bases, non-root final stages, no secrets."""
    problems: list[str] = []
    lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    stages: dict[str, dict[str, object]] = {}
    current = ""
    aliases: set[str] = set()
    for line in lines:
        upper = line.upper()
        if upper.startswith("FROM "):
            parts = line.split()
            image = parts[1]
            alias = parts[3] if len(parts) >= 4 and parts[2].upper() == "AS" else ""
            if image not in aliases and "@sha256:" not in image:
                problems.append(f"base image not pinned by digest: {image}")
            if image not in aliases and ":" not in image.split("@")[0]:
                problems.append(f"base image has no tag: {image}")
            current = alias or f"stage{len(stages)}"
            aliases.add(current)
            stages[current] = {"user": None, "from": image}
        elif upper.startswith("USER ") and current:
            stages[current]["user"] = line.split(None, 1)[1].strip()
        elif upper.startswith(("ENV ", "ARG ")):
            name = re.split(r"[ =]", line.split(None, 1)[1].strip(), maxsplit=1)[0]
            if SECRET_NAME.search(name):
                problems.append(f"secret-like {line.split()[0].upper()}: {name}")
        elif upper.startswith("ADD "):
            problems.append("ADD is not allowed (use COPY)")
        if upper.startswith("COPY") and "--from=" in line:
            source = re.search(r"--from=(\S+)", line)
            ref = source.group(1) if source else ""
            external = "/" in ref or ":" in ref
            if external and "@sha256:" not in ref:
                problems.append(f"copied image not pinned by digest: {ref}")
        if re.search(r"\.env\b", line) and upper.startswith("COPY"):
            problems.append("COPY of an .env file")
        if re.search(r"(curl|wget)[^|]*\|\s*(sh|bash)", line):
            problems.append("piped remote script")
    if not stages:
        problems.append("no FROM stage")
    final = [name for name in stages if name in {"api", "ui"}]
    if sorted(final) != ["api", "ui"]:
        problems.append("stages 'api' and 'ui' are required")
    for name in final:
        user = stages[name]["user"]
        if user is None or not re.fullmatch(r"[1-9][0-9]*(:[1-9][0-9]*)?", str(user)):
            problems.append(f"stage {name} must run as a numeric non-root USER")
    return problems


def check_dockerignore(text: str) -> list[str]:
    """The build context must exclude secrets, evidence, history, and caches."""
    have = {line.strip().rstrip("/") for line in text.splitlines()}
    needed = (".env", ".env.*", "EVIDENCE", ".git", ".venv", "tests/.tmp")
    return [f"missing .dockerignore entry: {n}" for n in needed if n not in have]


# --- Terraform --------------------------------------------------------------------


def _strip_comments(text: str) -> str:
    return "\n".join(
        re.sub(r"(#|//).*$", "", line) if not line.lstrip().startswith('"') else line
        for line in text.splitlines()
    )


def _blocks(text: str) -> list[tuple[str, str, str]]:
    """Top-level ``resource "type" "name" { ... }`` blocks (brace matched)."""
    found: list[tuple[str, str, str]] = []
    for match in re.finditer(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', text):
        depth, index = 1, match.end()
        while index < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[index], 0)
            index += 1
        found.append((match.group(1), match.group(2), text[match.end() : index - 1]))
    return found


def _attr(body: str, name: str) -> str:
    match = re.search(rf"^\s*{name}\s*=\s*(.+?)\s*$", body, re.MULTILINE)
    return match.group(1).strip() if match else ""


def check_terraform(files: Mapping[str, str]) -> list[str]:
    """Least-privilege policy for DEP-03 over the Terraform sources."""
    problems: list[str] = []
    text = "\n".join(_strip_comments(t) for t in files.values())
    for role in BASIC_ROLES:
        if re.search(rf'"{re.escape(role)}"', text):
            problems.append(f"basic role is forbidden: {role}")
    for member in PUBLIC_MEMBERS:
        if re.search(rf'"{member}"', text):
            problems.append(f"public principal is forbidden: {member}")
    blocks = _blocks(text)
    accounts = {name for kind, name, _ in blocks if kind == "google_service_account"}
    if not {"api", "ui"} <= accounts:
        problems.append("separate service accounts 'api' and 'ui' are required")
    for kind, name, body in blocks:
        if kind == "google_service_account_key":
            problems.append(f"service account keys are forbidden: {name}")
        if kind == "google_secret_manager_secret_version" or "secret_data" in body:
            problems.append("secret values must not be in IaC (shells only)")
        if kind.startswith("google_project_iam"):
            role = _attr(body, "role").strip('"')
            if role not in PROJECT_ROLE_ALLOWLIST:
                problems.append(f"project-level role not allowed: {role or name}")
        if kind.startswith("google_") and "_iam_" in kind:
            role = _attr(body, "role").strip('"')
            member = _attr(body, "member") + _attr(body, "members")
            if "google_service_account.ui." in member:
                if role == "roles/run.invoker":
                    if kind != "google_cloud_run_v2_service_iam_member":
                        problems.append("ui-sa invoker must be on the API service")
                    elif "google_cloud_run_v2_service.api" not in body:
                        problems.append("ui-sa may invoke only the API service")
                elif role != "roles/logging.logWriter":
                    problems.append(f"ui-sa has an unapproved role: {role}")
                if role.startswith(UI_FORBIDDEN_PREFIXES):
                    problems.append(f"ui-sa must not hold {role}")
            if "google_service_account.api." in member:
                if role.startswith("roles/secretmanager") and (
                    kind != "google_secret_manager_secret_iam_member"
                ):
                    problems.append("api-sa secret access must be per secret")
                if role.startswith(("roles/owner", "roles/editor", "roles/iam")):
                    problems.append(f"api-sa must not hold {role}")
        if kind == "google_cloud_run_v2_service":
            if _attr(body, "max_instance_count") != "1":
                problems.append(f"service {name} must set max_instance_count = 1")
            if "service_account" not in body or "google_service_account." not in body:
                problems.append(f"service {name} needs its own service account")
    run_services = {n for k, n, _ in blocks if k == "google_cloud_run_v2_service"}
    if not {"api", "ui"} <= run_services:
        problems.append("Cloud Run services 'api' and 'ui' are required")
    return problems


# --- documents --------------------------------------------------------------------


def traceability_ids(text: str) -> list[str]:
    """Requirement IDs from the section 3 matrix (not the slice table)."""
    start = text.index("## 3. Project requirements matrix")
    end = text.index("### 3.1", start)
    return re.findall(
        r"^\| ((?:FR|SEC|REL|AGT|RAG|MCP|PA|OBS|EVAL|SLO|COST|DM|UI|DEP|GOV)-\d+) \|",
        text[start:end],
        re.MULTILINE,
    )


def check_assessment(text: str, ids: Sequence[str]) -> list[str]:
    """Every requirement is Verified or Not met with a reason, exactly once."""
    problems: list[str] = []
    seen: dict[str, str] = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 5 or cells[0] not in ids:
            continue
        req, status, _cls, _evidence, reason = cells[:5]
        if req in seen:
            problems.append(f"duplicate row: {req}")
        seen[req] = status
        if status in FORBIDDEN_STATUS or status not in STATUSES:
            problems.append(f"{req}: status must be Verified or Not met, not {status}")
        if status == "Not met" and len(reason) < 20:
            problems.append(f"{req}: Not met needs a reason")
    for req in ids:
        if req not in seen:
            problems.append(f"missing requirement: {req}")
    return problems


def check_no_unnegated_production_claim(name: str, text: str) -> list[str]:
    """Any line naming production readiness must also carry a negation."""
    problems = []
    for number, line in enumerate(text.splitlines(), start=1):
        if re.search(
            r"production[- ]ready", line, re.IGNORECASE
        ) and not NEGATION.search(line):
            problems.append(f"{name}:{number}: production readiness stated unnegated")
    return problems


def check_release_notes(text: str) -> list[str]:
    """The milestone label must be present verbatim, with a Not met list."""
    problems = []
    if MILESTONE_NOTE not in text:
        problems.append("release notes lack the exact milestone label")
    if "Not met" not in text:
        problems.append("release notes lack the Not met list")
    return problems


def check_checklist(text: str, base: Path) -> list[str]:
    """Each checklist item has a status and a resolving link (relative to ``base``)."""
    problems: list[str] = []
    rows = 0
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 4 or not re.fullmatch(r"PR-\d+", cells[0]):
            continue
        rows += 1
        status, evidence = cells[2], cells[3]
        if status not in {"Met", "Not met"}:
            problems.append(f"{cells[0]}: status must be Met or Not met")
        links = re.findall(r"\]\(([^)#\s]+)(?:#[^)]*)?\)", evidence)
        if status == "Met" and not links:
            problems.append(f"{cells[0]}: Met needs an evidence link")
        if status == "Not met" and len(evidence) < 20:
            problems.append(f"{cells[0]}: Not met needs a reason")
        for target in links:
            if (
                not target.startswith(("http://", "https://"))
                and not (base / target).exists()
            ):
                problems.append(f"{cells[0]}: broken link {target}")
    if rows == 0:
        problems.append("no checklist items found")
    return problems


def scan_for_secrets(texts: Mapping[str, str]) -> list[str]:
    """SEC-06(d): no canary marker or secret-looking material in artifacts."""
    problems = []
    for name, text in texts.items():
        if CANARY_PATTERN.search(text):
            problems.append(f"{name}: canary marker present")
        for pattern in SECRET_PATTERNS:
            if pattern.search(text):
                problems.append(
                    f"{name}: secret-like material ({pattern.pattern[:24]})"
                )
    return problems


def canary_scanner_detects() -> bool:
    """Positive control: the scanner flags an injected canary and a key."""
    pem = "-----" + "BEGIN RSA PRIVATE " + "KEY-----"
    probe = {"x": f"canary-s14-abcdef123456 {pem}"}
    return len(scan_for_secrets(probe)) >= 2 and not scan_for_secrets({"y": "clean"})


# --- container image evidence ---------------------------------------------------

TRIVY_IMAGE = "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
FORBIDDEN_IMAGE_PATHS = re.compile(
    r"(^|/)(\.env(\..*)?|EVIDENCE|\.git|\.venv-host|tests|infra)(/|$)|\.tfstate|\.tfvars$"
)
APP_PREFIXES = ("app/src/", "app/fixtures/", "app/ui/")


def scan_image_archive(archive: Path | IO[bytes]) -> list[str]:
    """SEC-06(d): layers hold no secrets, .env files, evidence, or state files.

    Reads a ``docker save`` archive. Paths are checked in every layer; content
    is scanned for secret-like material under the application directories.
    """
    if isinstance(archive, Path):
        with archive.open("rb") as stream:
            return scan_image_archive(stream)
    problems: list[str] = []
    with tarfile.open(fileobj=archive, mode="r:*") as image:
        manifest = image.extractfile("manifest.json")
        if manifest is None:
            return ["image archive has no manifest.json"]
        layers = [
            layer for entry in json.loads(manifest.read()) for layer in entry["Layers"]
        ]
        for layer_name in layers:
            blob = image.extractfile(layer_name)
            if blob is None:
                continue
            with tarfile.open(fileobj=blob, mode="r:*") as layer:
                for member in layer:
                    name = member.name.lstrip("./")
                    in_app = name.startswith("app/") and "/.venv/" not in name
                    if (in_app or name.startswith(("data/", "tmp/", "root/"))) and (
                        FORBIDDEN_IMAGE_PATHS.search(name)
                    ):
                        problems.append(f"forbidden path in image: {name}")
                    if (
                        member.isfile()
                        and name.startswith(APP_PREFIXES)
                        and member.size <= 2_000_000
                    ):
                        content = layer.extractfile(member)
                        if content is not None:
                            text = content.read().decode("utf-8", errors="ignore")
                            problems += scan_for_secrets({name: text})
    return problems


def run_container_checks(root: Path = ROOT) -> dict[str, object]:
    """Build both targets, verify non-root, scan layers and vulnerabilities."""
    out = root / "EVIDENCE" / "s14-image"
    cache = root / "EVIDENCE" / "s14-trivy-cache"
    out.mkdir(parents=True, exist_ok=True)
    cache.mkdir(parents=True, exist_ok=True)
    evidence: dict[str, object] = {
        "label": MILESTONE_NOTE,
        "trivy_image": TRIVY_IMAGE,
        "images": {},
        "build_passed": True,
        "scan_passed": True,
    }
    images: dict[str, object] = {}
    for target in ("api", "ui"):
        tag = f"track2-{target}:s14"
        code, tail = _run(["docker", "build", "-q", "--target", target, "-t", tag, "."])
        if code:
            evidence["build_passed"] = False
            images[target] = {"build": "failed", "tail": tail[-300:]}
            continue
        _, user = _run(
            ["docker", "image", "inspect", tag, "--format", "{{.Config.User}}"]
        )
        _, image_id = _run(["docker", "image", "inspect", tag, "--format", "{{.Id}}"])
        archive = out / f"{target}.tar"
        _run(["docker", "save", "-o", str(archive), tag])
        layer_problems = scan_image_archive(archive)
        report = f"{target}-trivy.json"
        code, tail = _run(
            [
                "docker", "run", "--rm",
                "-v", f"{out}:/in:ro",
                "-v", f"{cache}:/root/.cache",
                TRIVY_IMAGE, "image", "--quiet", "--no-progress",
                "--input", f"/in/{target}.tar",
                "--scanners", "vuln", "--severity", "HIGH,CRITICAL", "--ignore-unfixed",
                "--format", "json", "--output", f"/root/.cache/{report}",
            ]
        )  # fmt: skip
        findings: list[str] = []
        scanned = code == 0 and (cache / report).is_file()
        if scanned:
            data = json.loads((cache / report).read_text(encoding="utf-8"))
            for result in data.get("Results", []):
                for vuln in result.get("Vulnerabilities") or []:
                    findings.append(
                        f"{vuln['VulnerabilityID']} {vuln['PkgName']} {vuln['Severity']}"
                    )
        non_root = user.strip() not in {"", "0", "root", "0:0"}
        images[target] = {
            "image_id": image_id.strip(),
            "user": user.strip(),
            "non_root": non_root,
            "layer_problems": layer_problems,
            "high_critical_fixable_findings": findings,
            "scanned": scanned,
        }
        if layer_problems or findings or not scanned or not non_root:
            evidence["scan_passed"] = False
    evidence["images"] = images
    (root / "EVIDENCE" / "s14-container.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return evidence


# --- gates --------------------------------------------------------------------------


def _run(argv: Sequence[str], *, timeout: int = 3600) -> tuple[int, str]:
    done = subprocess.run(
        list(argv),
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    return done.returncode, (done.stdout + done.stderr)[-2000:]


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def tracked_artifacts() -> dict[str, str]:
    """Files whose content must hold no secrets (IaC, Docker, new docs, results)."""
    names = [
        "Dockerfile",
        ".dockerignore",
        ".env.example",
        *sorted(
            str(p.relative_to(ROOT))
            for p in (ROOT / "infra").rglob("*")
            if p.is_file() and ".terraform" not in p.relative_to(ROOT).parts[:-1]
        ),
        *sorted(
            f"docs/{n}"
            for n in (
                "DEPLOYMENT_GUIDE.md",
                "PRODUCTION_READINESS_CHECKLIST.md",
                "RELEASE_ASSESSMENT.md",
                "RELEASE_NOTES.md",
                "DEMO_PRESENTATION.md",
                "SECURITY_REVIEW.md",
            )
        ),
    ]
    out = {}
    for name in names:
        path = ROOT / name
        if path.is_file():
            out[name] = path.read_text(encoding="utf-8", errors="replace")
    for result in ("s14-scenario-results.json", "s14-container.json"):
        path = ROOT / "EVIDENCE" / result
        if path.is_file():
            out[f"EVIDENCE/{result}"] = path.read_text(encoding="utf-8")
    return out


def gate_g1() -> tuple[str, str]:
    for cmd in (
        [PY, "-m", "ruff", "check", "src", "tests", "scripts", "ui"],
        [PY, "-m", "ruff", "format", "--check", "src", "tests", "scripts", "ui"],
        [PY, "-m", "mypy", "src", "tests", "scripts", "ui"],
    ):
        code, tail = _run(cmd)
        if code:
            return FAIL, f"{' '.join(cmd[2:4])}: {tail[-200:]}"
    return PASS, "ruff check, ruff format --check, mypy strict"


def gate_from_regression(log: Path | None) -> tuple[str, str]:
    if log is None or not log.is_file():
        return NOT_RUN, "pass --regression-log (single-invocation full run)"
    text = log.read_text(encoding="utf-8", errors="replace")
    summary = re.findall(r"(\d+) passed[^\n]*", text)
    bad = re.search(r"\b\d+ (failed|error|errors|skipped|xfailed|deselected)\b", text)
    if summary and not bad:
        return PASS, f"{summary[-1]} passed, 0 failed, 0 errors, 0 skipped"
    return FAIL, "regression log has failures, errors, skips, or no summary"


def gate_g4(results: Path) -> tuple[str, str]:
    if not results.is_file():
        return NOT_RUN, "run python -m track2.release_suite"
    data = json.loads(results.read_text(encoding="utf-8"))
    scenarios = data.get("scenarios", {})
    ok = len(scenarios) == 8 and data.get("all_passed") is True
    return (
        PASS if ok else FAIL
    ), f"{len(scenarios)} scenarios, digest {str(data.get('normalized_digest'))[:12]}"


def gate_g5() -> tuple[str, str]:
    code, tail = _run([PY, "-m", "track2.evaluation", "--check"])
    return (
        PASS if code == 0 else FAIL
    ), "evaluation thresholds and report current" if code == 0 else tail[-200:]


def gate_g6(results: Path) -> tuple[str, str]:
    if not results.is_file():
        return NOT_RUN, "run python -m track2.release_suite"
    gate = json.loads(results.read_text(encoding="utf-8")).get("adversarial_gate", {})
    ok = gate.get("passed") is True and gate.get("unapproved_actions") == 0
    return (
        PASS if ok else FAIL
    ), f"UNAPPROVED_ACTIONS={gate.get('unapproved_actions')}"


def gate_g7(pip_audit: bool) -> tuple[str, str]:
    code, tail = _run([PY, "scripts/check_secrets.py"])
    if code:
        return FAIL, "secret scan: " + tail[-200:]
    uv = shutil.which("uv")
    if uv is None:
        return NOT_RUN, "uv not found for the lock check"
    code, tail = _run([uv, "lock", "--check", "--offline"])
    if code:
        return FAIL, "lock check: " + tail[-200:]
    note = "secret scan, lock check"
    if pip_audit:
        code, tail = _run(
            [
                PY,
                "-m",
                "pip_audit",
                "--requirement",
                "EVIDENCE/s14-lock-export.txt",
                "--no-deps",
                "--disable-pip",
            ]
        )
        if code:
            return FAIL, "pip-audit: " + tail[-200:]
        note += ", pip-audit"
    return PASS, note


def gate_g8(container: Path | None) -> tuple[str, str]:
    problems = check_dockerfile(_read("Dockerfile")) + check_dockerignore(
        _read(".dockerignore")
    )
    if problems:
        return FAIL, "; ".join(problems)
    if container is None or not container.is_file():
        return (
            NOT_RUN,
            "static policy passes; pass --container-evidence (build and scan)",
        )
    data = json.loads(container.read_text(encoding="utf-8"))
    ok = data.get("build_passed") is True and data.get("scan_passed") is True
    return (PASS if ok else FAIL), "static policy, build, and image scan"


def gate_g9() -> tuple[str, str]:
    files = {
        str(p.relative_to(ROOT)): p.read_text(encoding="utf-8")
        for p in sorted((ROOT / "infra" / "terraform").glob("*.tf"))
    }
    problems = check_terraform(files)
    if problems:
        return FAIL, "; ".join(problems)
    terraform = shutil.which("terraform")
    if terraform is None:
        return NOT_RUN, "policy passes; terraform not found for fmt/validate"
    for cmd in (
        [terraform, "-chdir=infra/terraform", "fmt", "-check", "-diff"],
        [terraform, "-chdir=infra/terraform", "validate"],
    ):
        code, tail = _run(cmd)
        if code:
            return FAIL, f"terraform {cmd[2]}: {tail[-200:]}"
    return PASS, "terraform fmt -check, validate, least-privilege policy"


def gate_docs() -> tuple[str, str]:
    """Assessment, notes, checklist, and secrets in release artifacts (G7 slice d)."""
    ids = traceability_ids(_read("docs/REQUIREMENTS_TRACEABILITY.md"))
    problems = check_assessment(_read("docs/RELEASE_ASSESSMENT.md"), ids)
    problems += check_release_notes(_read("docs/RELEASE_NOTES.md"))
    problems += check_checklist(
        _read("docs/PRODUCTION_READINESS_CHECKLIST.md"), ROOT / "docs"
    )
    for name in (
        "RELEASE_NOTES",
        "RELEASE_ASSESSMENT",
        "PRODUCTION_READINESS_CHECKLIST",
        "DEMO_PRESENTATION",
        "DEPLOYMENT_GUIDE",
        "SECURITY_REVIEW",
    ):
        problems += check_no_unnegated_production_claim(name, _read(f"docs/{name}.md"))
    problems += scan_for_secrets(tracked_artifacts())
    if not canary_scanner_detects():
        problems.append("canary scanner positive control failed")
    return (
        (PASS, f"{len(ids)} requirements classified")
        if not problems
        else (FAIL, "; ".join(problems[:6]))
    )


def build_table(args: argparse.Namespace) -> list[dict[str, str]]:
    evidence = ROOT / "EVIDENCE"
    results = Path(args.scenario_results)
    regression: tuple[str, str] = gate_from_regression(
        Path(args.regression_log) if args.regression_log else None
    )
    rows: list[tuple[str, str, Callable[[], tuple[str, str]]]] = [
        ("G1", "Lint, format, type check", gate_g1),
        (
            "G2",
            "Unit and integration tests (single-invocation regression)",
            lambda: regression,
        ),
        (
            "G3",
            "Architecture boundary tests (part of the same regression)",
            lambda: regression,
        ),
        (
            "G4",
            "Deterministic scenario suite SCN-01 to SCN-08",
            lambda: gate_g4(results),
        ),
        ("G5", "Evaluation thresholds", gate_g5),
        ("G6", "Prompt-injection and adversarial gate", lambda: gate_g6(results)),
        (
            "G7",
            "Secret scan and dependency/lock checks",
            lambda: gate_g7(args.pip_audit),
        ),
        (
            "G8",
            "Container policy, build, image scan",
            lambda: gate_g8(
                Path(args.container_evidence) if args.container_evidence else None
            ),
        ),
        ("G9", "IaC validate and least-privilege policy", gate_g9),
        (
            "DOCS",
            "Release assessment, notes, checklist, artifact secret scan",
            gate_docs,
        ),
    ]
    table = []
    for gate, name, check in rows:
        status, detail = check()
        table.append({"gate": gate, "name": name, "status": status, "detail": detail})
    table.append(
        {
            "gate": "G10",
            "name": "Live-provider verification (E4)",
            "status": NOT_APPLICABLE,
            "detail": "milestone: not live-verified; full release: NOT_MET",
        }
    )
    table.append(
        {
            "gate": "G11",
            "name": "Deployed-operation verification (E5)",
            "status": NOT_APPLICABLE,
            "detail": "milestone: not deployed; full release: NOT_MET",
        }
    )
    del evidence
    return table


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=MILESTONE_NOTE)
    parser.add_argument("--regression-log")
    parser.add_argument("--container-evidence")
    parser.add_argument(
        "--scenario-results",
        default=str(ROOT / "EVIDENCE" / "s14-scenario-results.json"),
    )
    parser.add_argument("--pip-audit", action="store_true")
    parser.add_argument(
        "--run-containers",
        action="store_true",
        help="build both images, verify non-root, scan layers and vulnerabilities",
    )
    parser.add_argument("--strict", action="store_true", help="NOT_RUN also fails")
    parser.add_argument("--output", default=str(ROOT / "EVIDENCE" / "s14-gates.json"))
    args = parser.parse_args(argv)
    if args.run_containers:
        run_container_checks()
        args.container_evidence = args.container_evidence or str(
            ROOT / "EVIDENCE" / "s14-container.json"
        )
    table = build_table(args)
    print(MILESTONE_NOTE)
    for row in table:
        print(f"{row['gate']:<5} {row['status']:<14} {row['name']} :: {row['detail']}")
    bad = {FAIL, NOT_RUN} if args.strict else {FAIL}
    failed = [r for r in table if r["status"] in bad and r["gate"] != "G10"]
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "label": MILESTONE_NOTE,
                "gates": table,
                "release_class": "deterministic-milestone",
                "passed": not failed,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
