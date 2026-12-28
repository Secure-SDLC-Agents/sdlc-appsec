"""A small linked app in a temporary folder, for the tests of the helpers."""
import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import appsec_check  # noqa: E402
import appsec_files as files  # noqa: E402
import appsec_record  # noqa: E402

TODAY = "2026-12-29"
TASKS = """import { db } from "./db";

export async function readTask(req, res) {
  const task = await db.query("SELECT * FROM tasks WHERE id = $1", [req.params.id]);
  res.json(task);
}

export async function deleteTask(req, res) {
  await db.query("DELETE FROM tasks WHERE id = $1", [req.params.id]);
  res.json({});
}
"""
APP = {
    ".gitignore": ".sdlc/findings/\n",
    ".sdlc/profile.yaml": "schema: sdlc-profile/v1\nassurance_level: standard\n",
    "src/tasks.ts": TASKS,
    "src/db.ts": "export const db = connect(process.env.DATABASE_URL);\n",
    "src/tasks.test.ts": "test('reads a task', () => {});\n",
    "README.md": "# Tasks\n",
    "docs/sdlc/01-requirements.md": """# Requirements

| ID | Requirement | ASVS | Acceptance criteria |
|---|---|---|---|
| SEC-001 | Queries take input only as parameters | V1.2.4 | A test |
| SEC-005 | Every task query filters by the signed-in person | V8.2.2 | A test |

| ID | Quality | Requirement | Target | Measured by |
|---|---|---|---|---|
| NFR-001 | Speed | Fast | 200 ms | Load test |
| NFR-002 | Reliability | Requests are limited | 5 per second | Load test |
""",
    "docs/sdlc/03-threat-model.md": """# Threat model

| Threat | STRIDE | Element | Title | Severity | Mitigated by |
|---|---|---|---|---|---|
| ARCH-F-0123456789ab | D | API | Many requests | medium | NFR-002 |
""",
}


def finding(**changes):
    item = {"cwe": "CWE-639", "path": "src/tasks.ts", "line": 4, "title": "A person can read the tasks of others",
            "scenario": "GET /tasks/:id reaches readTask, which never compares the owner.", "impact": "All tasks can be read.",
            "fix": "Filter by the signed-in person.", "severity": "high", "confidence": "high", "rated_by_owner": True}
    item.update(changes)
    return {key: value for key, value in item.items() if value is not None}


class AppTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.app = Path(folder.name).resolve()
        for name, text in APP.items():
            self.write(name, text)

    def write(self, name, text):
        path = self.app / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def edit(self, name, old, new):
        text = (self.app / name).read_text(encoding="utf-8")
        self.assertEqual(text.count(old), 1, old)
        self.write(name, text.replace(old, new))

    def git(self, *arguments):
        subprocess.run(["git", "-C", str(self.app), *arguments], check=True, capture_output=True)

    @staticmethod
    def call(main, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(list(arguments))
        return code, json.loads(output.getvalue())

    def check(self, *arguments):
        return self.call(appsec_check.main, "--project", str(self.app), *arguments)

    def record(self, **request):
        code, result = self.call(appsec_record.main, "--project", str(self.app), "--today", TODAY, "--request", json.dumps(request))
        self.assertEqual(code, 0, result)
        return result

    def refused(self, message, **request):
        before = {path: path.read_bytes() for path in self.app.rglob("*") if path.is_file()}
        code, result = self.call(appsec_record.main, "--project", str(self.app), "--request", json.dumps(request))
        self.assertEqual((code, result["written"]), (1, False), result)
        self.assertIn(message, result["error"])
        self.assertEqual({path: path.read_bytes() for path in self.app.rglob("*") if path.is_file()}, before)

    def stored(self):
        return json.loads((self.app / files.FINDINGS).read_text(encoding="utf-8"))["findings"]

    def review_all(self, **request):
        return self.record(files=files.list_files(self.app).source, **request)

    def statuses(self):
        return {control["id"]: control["status"] for control in self.check()[1]["controls"]}
