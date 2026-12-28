#!/usr/bin/env python3
"""Decide APPSEC-050 and APPSEC-060 from the review record and the current files.

Usage: appsec-check [--project DIR] [--path FILE_OR_FOLDER]

  * APPSEC-050: every source file has the content that was reviewed, and the owner rated each finding.
  * APPSEC-060: every security requirement is met at a named place that did not change since, or the
    owner said that it is met outside this repository.

`to_review` maps each file without a current review to its hash; appsec-record needs both. --path
limits that list, and never the two controls. A pass means "reviewed", not "secure".

Exit code: 0 both pass or do not apply, 1 a control fails, 2 the project is not linked or a file cannot be read.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional

import appsec_files as files

MAX_LISTED = 300


def requirement_problem(project: Path, entry: Optional[Dict[str, Any]], row: str) -> Optional[str]:
    """Why a requirement does not count as met; None when it does."""
    if entry is None:
        return "not verified yet"
    if entry.get("row") != row:
        return "the requirement changed after it was verified"
    if entry.get("status") == "outside-code":
        return None if entry.get("confirmed_by_owner") is True and entry.get("note") else "the owner did not confirm it"
    path = str(entry.get("place", "")).rpartition(":")[0]
    try:
        data = files.read_bytes(project, path)
    except files.FileProblem:
        data = None
    if entry.get("status") != "met" or data is None:
        return "the file that met it is gone"
    return None if files.content_hash(data) == entry.get("file") else f"{path} changed after it was verified"


def run(project: Path, only: Optional[str] = None) -> Dict[str, Any]:
    level = files.read_level(project)
    listing = files.list_files(project)
    record = files.read_record(project)
    findings = files.read_findings(project)
    pending = {path: value for path, value in listing.source.items() if record["files"].get(path) != value}
    unrated = [item["id"] for item in findings
               if item["source"]["name"] == files.REVIEWER and item["status"] == "open" and files.UNRATED in item.get("references", [])]
    needed = files.required_ids(project)
    problems = {name: problem for name, row in sorted((needed or {}).items())
                if (problem := requirement_problem(project, record["requirements"].get(name), row))}

    reviewed = not pending and not listing.unreadable and not unrated
    controls: List[Dict[str, str]] = [
        {"id": "APPSEC-050", "status": "pass" if reviewed else "fail",
         "evidence": f"{len(listing.source) - len(pending)} of {len(listing.source) + len(listing.unreadable)} source files have a current review; "
                     f"{len(unrated)} findings without the owner's rating"},
        {"id": "APPSEC-060", "status": "pass" if needed and not problems else "fail",
         "evidence": f"{files.REQUIREMENTS} is missing" if needed is None else "the document has no security requirement" if not needed
                     else f"{len(needed) - len(problems)} of {len(needed)} requirements are met at a named place"},
    ]
    if level == "baseline":
        for control in controls:
            control["status"] = "not-applicable"

    prefix = PurePosixPath(only or ".").as_posix()  # drops "./" and a slash at the end
    listed = {path: value for path, value in pending.items() if prefix == "." or path == prefix or path.startswith(prefix + "/")}
    result: Dict[str, Any] = {
        "tool": "appsec-check", "version": files.plugin_version(), "assurance_level": level,
        "verdict": "fail" if any(control["status"] == "fail" for control in controls) else "pass",
        "controls": controls,
        "files": {"listed_by": listing.method, "source": len(listing.source), "tests_not_reviewed": listing.tests, "to_review": len(pending)},
        "to_review": dict(list(listed.items())[:MAX_LISTED]),
        "not_reviewable": listing.unreadable,
        "requirements": {"needed": len(needed or {}), "open": problems},
        "findings": {"open": files.open_findings(findings), "unrated": unrated},
    }
    if len(listed) > MAX_LISTED:
        result["to_review_left_out"] = len(listed) - MAX_LISTED
    if not files.ignored_by_git(project):
        result["warnings"] = [".gitignore does not list .sdlc/findings/; open findings are vulnerability details, so add that line"]
    return result


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="appsec-check", description="Decide APPSEC-050 and APPSEC-060.")
    parser.add_argument("--project", type=Path, default=Path.cwd())
    parser.add_argument("--path", help="list only the files to review below this path")
    args = parser.parse_args(argv)
    try:
        result = run(args.project.resolve(), args.path)
    except (files.NotLinked, files.FileProblem) as problem:
        print(json.dumps({"tool": "appsec-check", "error": str(problem)}, indent=2, ensure_ascii=False))
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if result["verdict"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
