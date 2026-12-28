#!/usr/bin/env python3
"""Turn a scanner's SARIF report into findings that the gate reads.

Usage: appsec-import [--project DIR] --tool NAME REPORT.sarif [REPORT.sarif ...]

Writes .sdlc/findings/appsec-<NAME>.json and replaces the findings of the tool's last import. The
report is data: nothing in it is run or followed. scripts/sarif_to_findings.py does the conversion
and explains the severity and the ids.

Exit code: 0 written, 2 the project is not linked or a report cannot be used.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import re
import sys
from pathlib import Path
from typing import List, Optional

import appsec_files as files
import sarif_to_findings


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="appsec-import", description="Turn SARIF reports into findings.")
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("--project", type=Path, default=Path.cwd())
    parser.add_argument("--tool", required=True, help="name of the scanner, for example claude-security")
    args = parser.parse_args(argv)
    try:
        if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", args.tool):
            raise files.FileProblem("--tool must be a short name in lower case, for example claude-security")
        project = args.project.resolve()
        files.read_level(project)
        output = f".sdlc/findings/appsec-{args.tool}.json"
        files.read_bytes(project, output)  # refuses a link anywhere on the path
        converted: List[dict] = []
        for report in args.reports:
            errors, text = io.StringIO(), io.StringIO()
            with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(text):
                code = sarif_to_findings.main([str(report), "--domain", "APPSEC", "--producer", args.tool, "--base-dir", str(project)])
            if code != 0:
                raise files.FileProblem(errors.getvalue().replace("error: ", "", 1).strip()[:300])
            converted += json.loads(text.getvalue())["findings"]
        findings = sarif_to_findings.merge(converted)
        document = sarif_to_findings.document(findings, args.tool)
        files.write_json(project, output, document)
    except (files.NotLinked, files.FileProblem) as problem:
        print(json.dumps({"tool": "appsec-import", "error": str(problem), "written": False}, indent=2, ensure_ascii=False))
        return 2
    result = {"tool": "appsec-import", "written": output, "open_findings": files.open_findings(findings)}
    if not files.ignored_by_git(project):
        result["warnings"] = [".gitignore does not list .sdlc/findings/; open findings are vulnerability details, so add that line"]
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
