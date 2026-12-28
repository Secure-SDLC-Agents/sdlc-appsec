#!/usr/bin/env python3
"""Store what a review found and what the owner decided.

Usage: appsec-record [--project DIR] --request JSON [--today YYYY-MM-DD]

The request is an object with one or more of these keys:
  files         {"src/api.ts": "<hash from appsec-check>"}: files that were read completely. A file
                that changed since then is refused.
  findings      [{"cwe": "CWE-639", "path", "line", "title", "scenario", "impact", "fix", "severity",
                "confidence", "rated_by_owner": true}]. The same weakness on the same code is updated.
  requirements  [{"id": "SEC-005", "place": "src/db.ts:12"}] when the code meets it, or
                [{"id": "SEC-007", "outside_code": "<who or what meets it>", "confirmed_by_owner": true}]
  decisions     [{"id": "APPSEC-F-...", "status": "open"}],
                [{"id", "status": "false-positive", "reason", "confirmed_by_owner": true}] or
                [{"id", "status": "fixed", "fixed_at": "src/server.ts:28", "test": "test/refunds.test.ts:12"}]

Rules:
  * The request is stored completely or not at all.
  * "false-positive" needs the owner's confirmation and a reason. An accepted risk is an exception in
    .sdlc/exceptions.yaml and not a status here.
  * "fixed" needs one of these: the flagged code is gone; `fixed_at` in a file that changed since its
    review, with a `test` (a fix is often a new line, or a guard in another file); or the owner's
    confirmation with a reason.
  * A finding of a file that was reviewed again, or that was deleted, becomes "fixed" when its code is
    gone. When the code is still there and nobody reported it again, it stays open and is listed in
    `not_reported_again`.
  * The committed record names no open finding, only their number.

Exit code: 0 stored, 1 the request has an error and nothing was stored, 2 the project cannot be used.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import appsec_files as files

KEYS = {"files", "findings", "requirements", "decisions"}
FINDING_KEYS = {"cwe", "path", "line", "title", "scenario", "impact", "fix", "severity", "confidence", "rated_by_owner"}
NOT_TEXT = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\ud800-\udfff]")
SECRET = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36}|\bgithub_pat_\w{22,}|\bxox[abprs]-[\w-]{10,}"
    r"|\bsk-[A-Za-z0-9_-]{20,}|\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.|://[^/\s:@]+:[^/\s:@]{3,}@")


class RequestProblem(Exception):
    """The request cannot be stored; the message says how to correct it."""


def need(condition: Any, message: str) -> None:
    if not condition:
        raise RequestProblem(message)


def text_of(item: Dict[str, Any], name: str, limit: int, where: str, required: bool = True) -> str:
    value = item.get(name, "" if not required else None)
    need(isinstance(value, str) and (value.strip() or not required) and len(value) <= limit, f"{where}: {name} must be text of 1 to {limit} characters")
    need(not NOT_TEXT.search(value), f"{where}: {name} contains characters that are not text")
    need(not SECRET.search(value), f"{where}: {name} looks like it contains a secret; describe it without its value")
    return " ".join(value.split())


def objects(request: Dict[str, Any], name: str) -> List[Dict[str, Any]]:
    value = request.get(name, [])
    need(isinstance(value, list) and all(isinstance(item, dict) for item in value), f"{name} must be a list of objects")
    return value


class Recorder:
    def __init__(self, project: Path, today: str) -> None:
        self.project, self.today = project, today
        files.read_level(project)
        self.record = files.read_record(project)
        self.findings = {item["id"]: item for item in files.read_findings(project)}
        self.reported: List[str] = []

    def reviewed(self, request: Dict[str, Any]) -> List[str]:
        given = request.get("files", {})
        need(isinstance(given, dict), 'files must be an object {"path": "hash"}')
        if not given:
            return []
        current = files.list_files(self.project).source
        for path, value in given.items():
            need(path in current, f"files: {path[:120]} is not a source file that appsec-check lists")
            need(value == current[path], f"files: {path[:120]} changed since it was listed, or the hash is wrong; read it again")
        self.record["files"] = {path: value for path, value in self.record["files"].items() if path in current}
        self.record["files"].update(given)
        return sorted(given)

    def _at(self, place: Any, name: str, where: str) -> Tuple[str, int]:
        """The path and line of "src/db.ts:12", when that line exists."""
        match = re.fullmatch(r"(.+):([0-9]{1,7})", place) if isinstance(place, str) else None
        need(match, f"{where}: {name} must look like src/db.ts:12")
        path, line = match.group(1), int(match.group(2))  # type: ignore[union-attr]
        self._place(path, line, where)
        return path, line

    def _place(self, path: Any, line: Any, where: str) -> str:
        need(isinstance(path, str) and path and not NOT_TEXT.search(path), f"{where}: path must be a file of the project")
        need(isinstance(line, int) and not isinstance(line, bool), f"{where}: line must be a number")
        try:
            text = files.read_text(self.project, path)
            need(text is not None, f"{where}: {path[:120]} does not exist")
            files.flagged_code(text or "", line)
        except files.FileProblem as problem:
            raise RequestProblem(f"{where}: {path[:120]}: {problem}") from None
        return text or ""

    def add(self, number: int, item: Dict[str, Any]) -> None:
        where = f"finding {number}"
        need(set(item) <= FINDING_KEYS, f"{where}: unknown key {', '.join(sorted(map(str, set(item) - FINDING_KEYS)))[:80]}")
        cwe, severity, confidence = item.get("cwe"), item.get("severity"), item.get("confidence")
        need(isinstance(cwe, str) and re.fullmatch(r"CWE-[1-9][0-9]{0,4}", cwe), f"{where}: cwe must look like CWE-639")
        need(isinstance(severity, str) and severity in files.SEVERITIES, f"{where}: severity must be one of {', '.join(files.SEVERITIES)}")
        need(isinstance(confidence, str) and confidence in ("high", "medium", "low"), f"{where}: confidence must be high, medium or low")
        need(item.get("rated_by_owner") in (None, True, False), f"{where}: rated_by_owner must be true or false")
        path, line = item.get("path"), item.get("line")
        code, count = files.flagged_code(self._place(path, line, where), line)
        need(code, f"{where}: line {line} is empty; name the line with the weakness")
        name = files.finding_id(cwe, path, code, count)
        need(name not in self.reported, f"{where}: {cwe} at this line is already in the request; combine the two")
        old = self.findings.get(name)
        if old and old["status"] == "false-positive":
            self.reported.append(name)  # the owner's decision stays while the code is the same
            return
        rated = item.get("rated_by_owner") is True
        self.findings[name] = {
            "id": name, "control": "APPSEC-050", "severity": severity, "confidence": confidence,
            "title": text_of(item, "title", 200, where), "location": {"path": path, "line": line},
            "evidence": text_of(item, "scenario", 2000, where), "impact": text_of(item, "impact", 1000, where),
            "remediation": text_of(item, "fix", 2000, where), "references": [cwe] + ([] if rated else [files.UNRATED]),
            "source": {"type": "agent", "name": files.REVIEWER, "rule_id": cwe, "version": files.plugin_version()},
            "status": "open", "first_seen": (old or {}).get("first_seen", self.today),
        }
        self.reported.append(name)

    def decide(self, number: int, item: Dict[str, Any]) -> None:
        where, name, status = f"decision {number}", item.get("id"), item.get("status")
        need(isinstance(name, str) and name in self.findings, f"{where}: id is not a recorded finding of the review; a scanner's finding needs an exception")
        need(status in ("open", "fixed", "false-positive"), f"{where}: status must be open, fixed or false-positive; an accepted risk needs an exception")
        finding = dict(self.findings[name])
        if status == "false-positive":
            need(item.get("confirmed_by_owner") is True, f"{where}: only the owner can confirm a false positive")
            reason = text_of(item, "reason", 500, where)
            finding["evidence"] = f"{finding['evidence'].split(' False positive, ')[0]} False positive, confirmed by the owner on {self.today}: {reason}"
        elif status == "fixed" and item.get("confirmed_by_owner") is True:
            finding["evidence"] = f"{finding['evidence']} Fixed, confirmed by the owner on {self.today}: {text_of(item, 'reason', 500, where)}"
        elif status == "fixed" and files.still_there(self.project, finding):
            need("fixed_at" in item and "test" in item, f"{where}: the flagged code is still at {finding['location'].get('path')}; "
                 "name fixed_at and test (path:line), or ask the owner to confirm it")
            path, _ = self._at(item["fixed_at"], "fixed_at", where)
            data = files.read_bytes(self.project, path) or b""
            need(self.record["files"].get(path) != files.content_hash(data), f"{where}: {path} did not change since its review, so the fix is not there")
            test, line = self._at(item["test"], "test", where)
            need(files.TEST_FILE.search(test), f"{where}: {test} is not a test file")
            finding["evidence"] = f"{finding['evidence']} Fixed at {item['fixed_at']}, test at {test}:{line}."
        finding["status"] = status
        self.findings[name] = finding

    def verified(self, number: int, item: Dict[str, Any], needed: Dict[str, str]) -> None:
        where, name = f"requirement {number}", item.get("id")
        need(isinstance(name, str) and name in needed, f"{where}: id is not a requirement that the code must meet in {files.REQUIREMENTS}")
        if "outside_code" in item:
            need(item.get("confirmed_by_owner") is True, f"{where}: only the owner can say that {name} is met outside this repository")
            entry = {"status": "outside-code", "note": text_of(item, "outside_code", 300, where), "confirmed_by_owner": True}
        else:
            path, _ = self._at(item.get("place"), "place", where)
            entry = {"status": "met", "place": item["place"], "file": files.content_hash(files.read_bytes(self.project, path) or b"")}
        self.record["requirements"][name] = dict(entry, row=needed[name], verified=self.today)

    def store(self, request: Dict[str, Any]) -> Dict[str, Any]:
        reviewed = self.reviewed(request)
        for number, item in enumerate(objects(request, "findings"), 1):
            self.add(number, item)
        for number, item in enumerate(objects(request, "decisions"), 1):
            self.decide(number, item)
        requirements = objects(request, "requirements")
        if requirements:
            needed = files.required_ids(self.project)
            need(needed, f"{files.REQUIREMENTS} is missing or has no security requirement; run /architect:requirements")
            for number, item in enumerate(requirements, 1):
                self.verified(number, item, needed or {})
        repeated, closed = [], []
        for name, item in self.findings.items():
            if item["status"] != "open" or item["source"]["name"] != files.REVIEWER or name in self.reported:
                continue
            if item["location"].get("path") not in reviewed and (self.project / str(item["location"].get("path"))).exists():
                continue
            if files.still_there(self.project, item):
                repeated.append(name)
            else:
                self.findings[name] = dict(item, status="fixed")
                closed.append(name)
        findings = list(self.findings.values())
        count = files.open_findings(findings)
        self.record["open_findings"] = sum(count.values())
        files.write_findings(self.project, findings)
        files.write_record(self.project, self.record, self.today)
        return {
            "tool": "appsec-record", "version": files.plugin_version(), "written": [files.FINDINGS, files.RECORD],
            "reviewed_files": len(reviewed), "recorded_findings": self.reported, "closed_because_the_code_is_gone": closed,
            "not_reported_again": repeated, "open_findings": count,
        }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="appsec-record", description="Store the results of a review and the owner's decisions.")
    parser.add_argument("--project", type=Path, default=Path.cwd())
    parser.add_argument("--request", required=True, help="JSON object, see the top of this script")
    parser.add_argument("--today", type=date.fromisoformat, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        recorder = Recorder(args.project.resolve(), (args.today or date.today()).isoformat())
        try:
            request = json.loads(args.request)
        except (ValueError, RecursionError) as problem:
            raise RequestProblem(f"the request is not valid JSON: {problem}") from None
        need(isinstance(request, dict) and request and set(request) <= KEYS, f"the request must be an object with one or more of {', '.join(sorted(KEYS))}")
        result = recorder.store(request)
    except RequestProblem as problem:
        print(json.dumps({"tool": "appsec-record", "error": str(problem), "written": False}, indent=2, ensure_ascii=False))
        return 1
    except (files.NotLinked, files.FileProblem) as problem:
        print(json.dumps({"tool": "appsec-record", "error": str(problem), "written": False}, indent=2, ensure_ascii=False))
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
