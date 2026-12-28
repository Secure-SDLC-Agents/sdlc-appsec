import json
import os
import shutil
import unittest
from pathlib import Path

from support import AppTest, files

import appsec_import

FIXTURE = Path(__file__).parent / "fixtures" / "sample.sarif"
OUTPUT = ".sdlc/findings/appsec-demo-tool.json"


class ImportTests(AppTest):
    def run_import(self, *arguments):
        return self.call(appsec_import.main, "--project", str(self.app), *arguments)

    def test_a_report_becomes_findings(self):
        code, result = self.run_import("--tool", "demo-tool", str(FIXTURE))
        self.assertEqual((code, result["written"]), (0, OUTPUT))
        data = json.loads((self.app / OUTPUT).read_text(encoding="utf-8"))
        self.assertEqual((data["schema"], data["producer"]["name"]), ("sdlc-findings/v1", "demo-tool"))
        self.assertEqual(sum(result["open_findings"].values()), len(data["findings"]))
        self.assertGreater(len(data["findings"]), 0)

    def test_the_review_and_the_import_have_their_own_files(self):
        self.run_import("--tool", "demo-tool", str(FIXTURE))
        self.assertFalse((self.app / files.FINDINGS).exists())

    def test_what_cannot_be_used_is_refused(self):
        self.write("broken.sarif", "{")
        for arguments in (("--tool", "../x", str(FIXTURE)), ("--tool", "Demo", str(FIXTURE)), ("--tool", "demo", str(self.app / "none.sarif")),
                          ("--tool", "demo", str(self.app / "broken.sarif")), ("--tool", "demo", str(FIXTURE), str(self.app / "broken.sarif"))):
            with self.subTest(arguments):
                code, result = self.run_import(*arguments)
                self.assertEqual((code, result["written"]), (2, False))
                self.assertFalse((self.app / ".sdlc/findings").exists())

    def test_a_link_is_never_written_through(self):
        target = self.app / "elsewhere"
        target.mkdir()
        os.symlink(target, self.app / ".sdlc/findings")
        self.assertEqual(self.run_import("--tool", "demo-tool", str(FIXTURE))[0], 2)
        self.assertEqual(list(target.iterdir()), [])

    def test_an_app_without_a_profile_is_not_linked(self):
        shutil.rmtree(self.app / ".sdlc")
        self.assertEqual(self.run_import("--tool", "demo-tool", str(FIXTURE))[0], 2)


if __name__ == "__main__":
    unittest.main()
