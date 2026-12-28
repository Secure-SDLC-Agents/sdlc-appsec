"""Shared code of appsec-check, appsec-record and appsec-import: files, requirements, findings, review record.

Python 3.9+, standard library only. Everything read here is data. Files are read only when they are
regular files below the project and no part of their path is a symbolic link.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, NamedTuple, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
PLUGIN, REVIEWER = "appsec", "appsec-reviewer"  # producer of the file, `source.name` of its findings
FINDINGS = ".sdlc/findings/appsec.json"
RECORD = "docs/sdlc/reports/appsec/review.json"
RECORD_SCHEMA = "appsec-review/v1"
REQUIREMENTS, THREAT_MODEL = "docs/sdlc/01-requirements.md", "docs/sdlc/03-threat-model.md"
SEVERITIES = ("critical", "high", "medium", "low", "info")
STATUSES = ("open", "fixed", "accepted-risk", "false-positive")
UNRATED = "severity-proposed"  # in `references` of a finding that the owner has not rated yet
MAX_BYTES = 2_000_000

SOURCE_SUFFIXES = frozenset((
    ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".html", ".htm", ".ejs", ".hbs",
    ".pug", ".graphql", ".gql", ".prisma", ".sql", ".py", ".go", ".java", ".kt", ".scala", ".rb", ".erb", ".php", ".cs", ".rs", ".swift",
    ".c", ".cc", ".cpp", ".h", ".hpp", ".sh"))
# Folders of installed or generated files. They count only when Git tracks the file.
GENERATED_FOLDERS = frozenset((
    ".git", "node_modules", "dist", "build", "out", ".next", ".nuxt", ".turbo", "coverage", "vendor", "target", ".venv", "venv", "__pycache__"))
TEST_FILE = re.compile(r"(?:^|/)(?:__tests__|__mocks__|tests?|e2e)/|\.(?:test|spec)\.[a-z]+$|(?:^|/)test_[^/]+\.py$|_test\.(?:go|py)$")


class FileProblem(Exception):
    """A file cannot be used; the message never quotes its content."""


class NotLinked(Exception):
    """The project has no .sdlc/profile.yaml."""


# --- files ------------------------------------------------------------------------------------


def read_bytes(project: Path, relative: str) -> Optional[bytes]:
    """The content of a file below the project, or None when there is no such file."""
    pure = PurePosixPath(relative)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts:
        raise FileProblem(f"{relative!r:.120} is not a path inside the project")
    path = project
    for part in pure.parts:
        path = path / part
        if path.is_symlink():
            raise FileProblem(f"{relative}: the path contains a symbolic link")
    try:
        if not path.exists():
            return None
        if not path.is_file():
            raise FileProblem(f"{relative} is not a regular file")
        with path.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except (OSError, ValueError) as error:
        raise FileProblem(f"{relative} cannot be read ({getattr(error, 'strerror', None) or 'invalid path'})") from None
    if len(data) > MAX_BYTES:
        raise FileProblem(f"{relative} is larger than {MAX_BYTES} bytes")
    return data


def read_text(project: Path, relative: str) -> Optional[str]:
    data = read_bytes(project, relative)
    try:
        return None if data is None else data.decode("utf-8")
    except UnicodeDecodeError:
        raise FileProblem(f"{relative} is not UTF-8 text") from None


def write_json(project: Path, relative: str, document: Dict[str, Any]) -> None:
    """Replace a file in one step, so a crash never leaves half a file."""
    read_bytes(project, relative)  # refuses a link anywhere on the path
    target = project / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, prefix=".appsec.", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(document, indent=2, ensure_ascii=False) + "\n")
        os.chmod(temporary, 0o644)
        os.replace(temporary, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        raise


def content_hash(data: bytes) -> str:
    """Line endings do not count, because Git may change them at checkout."""
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()[:16]


class Listing(NamedTuple):
    method: str             # "git", or "folders" when Git cannot answer
    source: Dict[str, str]  # path: content hash
    unreadable: Dict[str, str]  # path: reason
    tests: int              # test files, which are not reviewed


def _git_files(project: Path) -> Optional[List[str]]:
    """Tracked files, and new ones that .gitignore does not exclude."""
    command = ["git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "-C", str(project), "ls-files", "-z",
               "--cached", "--others", "--exclude-standard"]
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    try:
        answer = subprocess.run(command, capture_output=True, timeout=30, env=environment, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if answer.returncode != 0:
        return None
    return [os.fsdecode(name) for name in answer.stdout.split(b"\0") if name]


def _walk(project: Path) -> List[str]:
    found = []
    for folder, folders, names in os.walk(project):
        folders[:] = [name for name in folders if name not in GENERATED_FOLDERS]
        found += [(Path(folder) / name).relative_to(project).as_posix() for name in names]
    return found


def list_files(project: Path) -> Listing:
    listed = _git_files(project)
    method = "folders" if listed is None else "git"
    source: Dict[str, str] = {}
    unreadable: Dict[str, str] = {}
    tests = 0
    for path in sorted(set(_walk(project) if listed is None else listed)):
        if PurePosixPath(path).suffix.lower() not in SOURCE_SUFFIXES:
            continue
        if TEST_FILE.search(path):
            tests += 1
            continue
        printable = path.encode("utf-8", "backslashreplace").decode("utf-8")
        if printable != path:
            unreadable[printable] = "the file name is not UTF-8 text; rename the file"
            continue
        try:
            data = read_bytes(project, path)
        except FileProblem as problem:
            unreadable[path] = str(problem)
            continue
        if data is not None:  # deleted, but still in Git's index
            source[path] = content_hash(data)
    return Listing(method, source, unreadable, tests)


# --- profile and requirements -------------------------------------------------------------------


def read_level(project: Path) -> str:
    """The assurance level. `sdlc-validate` checks the whole file."""
    text = read_text(project, ".sdlc/profile.yaml")
    if text is None:
        raise NotLinked(".sdlc/profile.yaml not found; run /sdlc:init")
    level = re.search(r"^assurance_level:\s*[\"']?(baseline|standard|high)\b", text, re.M)
    if not level:
        raise FileProblem(".sdlc/profile.yaml has no valid assurance_level; run sdlc-validate")
    return level.group(1)


def _rows(text: str, first_cell: str) -> List[Tuple[str, str]]:
    """(id, whole row) of each table row whose first cell is an id. Comments and code blocks do not count."""
    text = re.sub(r"<!--.*?(?:-->|\Z)", "", text, flags=re.S)
    text = re.sub(r"^ {0,3}(`{3,}|~{3,}).*?(?:^ {0,3}\1[`~]*[ \t]*$|\Z)", "", text, flags=re.S | re.M)
    return [(match.group(1), " ".join(match.group(0).split()))
            for match in re.finditer(rf"^[ \t]*\|[ \t`*]*({first_cell})[ \t`*]*\|.*$", text, re.M)]


def required_ids(project: Path) -> Optional[Dict[str, str]]:
    """Requirements that the code must meet, with a hash of their row; None without the document.

    These are all security requirements, and each quality requirement that mitigates a threat.
    """
    text = read_text(project, REQUIREMENTS)
    if text is None:
        return None
    rows = _rows(text, r"(?:SEC|NFR)-[0-9]{3}")
    threats = _rows(read_text(project, THREAT_MODEL) or "", r"ARCH-F-[0-9a-f]{12}")
    mitigating: Set[str] = set()
    for _, row in threats:
        mitigating.update(re.findall(r"\bNFR-[0-9]{3}\b", row))
    return {name: hashlib.sha256(row.encode("utf-8")).hexdigest()[:16]
            for name, row in rows if name.startswith("SEC-") or name in mitigating}


# --- findings ---------------------------------------------------------------------------------


def flagged_code(text: str, line: int) -> Tuple[str, int]:
    """The normalized code of a line, and the how-manieth equal line in the file it is."""
    lines = [" ".join(item.split()) for item in text.split("\n")]
    if not 1 <= line <= len(lines):
        raise FileProblem(f"has only {len(lines)} lines")
    code = lines[line - 1]
    return code, lines[:line].count(code)


def finding_id(cwe: str, path: str, code: str, number: int) -> str:
    """Agent design standard section 7. The title is left out: a model words it differently in each run."""
    text = "|".join((REVIEWER, cwe, path, "", str(number), code[:200]))
    return "APPSEC-F-" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def still_there(project: Path, finding: Dict[str, Any]) -> bool:
    """Whether the flagged code of a recorded finding is still in its file."""
    path = str(finding["location"].get("path", ""))
    try:
        text = read_text(project, path)
    except FileProblem:
        return True
    if text is None:
        return False
    counts: Dict[str, int] = {}
    for line in text.split("\n"):
        code = " ".join(line.split())
        counts[code] = counts.get(code, 0) + 1
        if finding_id(finding["source"].get("rule_id", ""), path, code, counts[code]) == finding["id"]:
            return True
    return False


def plugin_version() -> str:
    return json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))["version"]


def read_findings(project: Path) -> List[Dict[str, Any]]:
    text = read_text(project, FINDINGS)
    if text is None:
        return []
    try:
        data = json.loads(text)
        findings = data["findings"]
        if data["schema"] != "sdlc-findings/v1" or not all(
                isinstance(item["id"], str) and item["severity"] in SEVERITIES and item["status"] in STATUSES
                and isinstance(item["source"]["name"], str) and isinstance(item["location"], dict)
                and isinstance(item.get("references", []), list) for item in findings):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise FileProblem(f"{FINDINGS} is not a valid findings file; run sdlc-validate, then fix or move it") from None
    return findings


def write_findings(project: Path, findings: List[Dict[str, Any]]) -> None:
    write_json(project, FINDINGS, {
        "schema": "sdlc-findings/v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "producer": {"name": PLUGIN, "version": plugin_version()},
        "findings": findings,
    })


def open_findings(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    still_open = [item["severity"] for item in findings if item["status"] in ("open", "accepted-risk")]
    return {severity: still_open.count(severity) for severity in SEVERITIES}


def ignored_by_git(project: Path) -> bool:
    lines = [line.strip().rstrip("/") for line in (read_text(project, ".gitignore") or "").splitlines()]
    return any(line.lstrip("/") in (".sdlc/findings", ".sdlc/findings/*") for line in lines)


# --- review record ----------------------------------------------------------------------------


HASH = re.compile(r"^[0-9a-f]{16}$")


def read_record(project: Path) -> Dict[str, Any]:
    """The committed review record. An entry that is not well formed does not count as reviewed."""
    empty: Dict[str, Any] = {"files": {}, "requirements": {}, "open_findings": 0}
    text = read_text(project, RECORD)
    if text is None:
        return empty
    try:
        data = json.loads(text)
        if data["schema"] != RECORD_SCHEMA:
            raise ValueError
        files = {path: value for path, value in data["files"].items() if isinstance(value, str) and HASH.match(value)}
        requirements = {name: dict(value) for name, value in data["requirements"].items()}
        return {"files": files, "requirements": requirements, "open_findings": data["open_findings"]}
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise FileProblem(f"{RECORD} is not a valid review record; restore it from Git, or delete it and review again") from None


def write_record(project: Path, record: Dict[str, Any], today: str) -> None:
    write_json(project, RECORD, {
        "schema": RECORD_SCHEMA,
        "about": "Written by appsec-record. A file counts as reviewed while its content has this hash. Open findings are only counted.",
        "updated": today,
        "files": dict(sorted(record["files"].items())),
        "requirements": dict(sorted(record["requirements"].items())),
        "open_findings": record["open_findings"],
    })
