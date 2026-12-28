import json
import os
import unittest
from unittest import mock

from support import AppTest, files, finding


class ListingTests(AppTest):
    def test_source_files_are_listed_and_tests_are_only_counted(self):
        listing = files.list_files(self.app)
        self.assertEqual((sorted(listing.source), listing.tests, listing.unreadable), (["src/db.ts", "src/tasks.ts"], 1, {}))

    def test_git_and_folders_give_the_same_answer(self):
        self.write("node_modules/x/index.js", "x\n")
        self.assertEqual(files.list_files(self.app).method, "folders")
        plain = files.list_files(self.app).source
        self.git("init", "-q")
        self.write(".gitignore", ".sdlc/findings/\nnode_modules/\n")
        self.assertEqual(files.list_files(self.app).method, "git")
        self.assertEqual(files.list_files(self.app).source, plain)

    def test_with_git_a_tracked_file_in_a_build_folder_counts(self):
        self.git("init", "-q")
        self.write("vendor/patched.js", "x\n")
        self.git("add", "-A")
        self.assertIn("vendor/patched.js", files.list_files(self.app).source)

    def test_a_deleted_file_that_git_still_knows_is_left_out(self):
        self.git("init", "-q")
        self.git("add", "-A")
        (self.app / "src/db.ts").unlink()
        self.assertEqual(list(files.list_files(self.app).source), ["src/tasks.ts"])

    def test_a_link_or_a_huge_file_cannot_be_reviewed(self):
        os.symlink("/etc/hosts", self.app / "src/link.ts")
        self.write("src/huge.js", "x" * (files.MAX_BYTES + 1))
        code, result = self.check()
        self.assertEqual((code, sorted(result["not_reviewable"])), (1, ["src/huge.js", "src/link.ts"]))
        self.review_all()
        self.assertEqual(self.statuses()["APPSEC-050"], "fail")

    def test_a_name_that_is_not_text_cannot_be_reviewed(self):
        with mock.patch.object(files, "_git_files", return_value=["src/db.ts", "src/x\udcff.ts"]):
            code, result = self.check()
        self.assertEqual((code, list(result["not_reviewable"])), (1, ["src/x\\udcff.ts"]))

    def test_line_endings_do_not_count(self):
        before = files.list_files(self.app).source
        (self.app / "src/db.ts").write_bytes((self.app / "src/db.ts").read_bytes().replace(b"\n", b"\r\n"))
        self.assertEqual(files.list_files(self.app).source, before)

    def test_test_files(self):
        for path, expected in (("src/a.test.ts", True), ("src/__tests__/a.ts", True), ("tests/a.py", True), ("pkg/a_test.go", True),
                               ("src/contest/a.ts", False), ("src/latest.ts", False), ("src/testing-page.tsx", False)):
            with self.subTest(path):
                self.assertEqual(bool(files.TEST_FILE.search(path)), expected)


class CheckTests(AppTest):
    def verify(self):
        self.record(requirements=[
            {"id": "SEC-001", "place": "src/tasks.ts:4"}, {"id": "SEC-005", "place": "src/tasks.ts:4"},
            {"id": "NFR-002", "outside_code": "The reverse proxy limits requests", "confirmed_by_owner": True}])

    def test_nothing_is_reviewed_at_first(self):
        code, result = self.check()
        self.assertEqual((code, result["verdict"], sorted(result["to_review"])), (1, "fail", ["src/db.ts", "src/tasks.ts"]))
        self.assertEqual(sorted(result["requirements"]["open"]), ["NFR-002", "SEC-001", "SEC-005"])
        self.assertNotIn("warnings", result)

    def test_a_complete_review_passes(self):
        self.review_all()
        self.assertEqual(self.statuses(), {"APPSEC-050": "pass", "APPSEC-060": "fail"})
        self.verify()
        self.assertEqual(self.check()[0], 0)

    def test_a_changed_file_needs_a_new_review(self):
        self.review_all()
        self.verify()
        self.edit("src/tasks.ts", "res.json({});", "res.status(204).end();")
        _, result = self.check()
        self.assertEqual(list(result["to_review"]), ["src/tasks.ts"])
        self.assertEqual(sorted(result["requirements"]["open"]), ["SEC-001", "SEC-005"])

    def test_a_new_file_needs_a_review_and_a_changed_test_does_not(self):
        self.review_all()
        self.write("src/tasks.test.ts", "changed\n")
        self.assertEqual(self.statuses()["APPSEC-050"], "pass")
        self.write("src/new.ts", "x\n")
        self.assertEqual(list(self.check()[1]["to_review"]), ["src/new.ts"])

    def test_a_changed_requirement_is_verified_again(self):
        self.review_all()
        self.verify()
        self.edit("docs/sdlc/01-requirements.md", "filters by the signed-in person", "filters by person and team")
        self.assertEqual(self.check()[1]["requirements"]["open"], {"SEC-005": "the requirement changed after it was verified"})

    def test_a_finding_without_the_owners_rating_fails(self):
        self.review_all(findings=[finding(rated_by_owner=None)])
        self.assertEqual(self.statuses()["APPSEC-050"], "fail")
        self.review_all(findings=[finding()])
        self.assertEqual(self.statuses()["APPSEC-050"], "pass")

    def test_without_requirements_the_second_control_fails(self):
        (self.app / files.REQUIREMENTS).unlink()
        self.review_all()
        _, result = self.check()
        self.assertEqual(result["controls"][1]["status"], "fail")
        self.assertIn("missing", result["controls"][1]["evidence"])

    def test_requirements_in_comments_and_code_do_not_count(self):
        path = self.app / files.REQUIREMENTS
        path.write_text(path.read_text(encoding="utf-8") + "\n<!--\n| SEC-008 | x | V1 | y |\n-->\n```\n| SEC-009 | x | V1 | y |\n```\n| SEC-010 | x | V1 | y |\n", encoding="utf-8")
        self.assertEqual(sorted(files.required_ids(self.app)), ["NFR-002", "SEC-001", "SEC-005", "SEC-010"])

    def test_baseline_apps_do_not_need_the_controls(self):
        self.edit(".sdlc/profile.yaml", "standard", "baseline")
        code, result = self.check()
        self.assertEqual((code, {control["status"] for control in result["controls"]}), (0, {"not-applicable"}))

    def test_a_path_limits_the_list_and_not_the_verdict(self):
        self.write("src/admin/users.ts", "x\n")
        self.write("src/administration.ts", "x\n")
        for path in ("src/admin", "./src/admin/", "src/admin/users.ts"):
            code, result = self.check("--path", path)
            self.assertEqual((code, list(result["to_review"]), result["files"]["to_review"]), (1, ["src/admin/users.ts"], 4))

    def test_a_forged_or_broken_record_is_no_review(self):
        self.write(files.RECORD, json.dumps({"schema": files.RECORD_SCHEMA, "files": {"src/db.ts": True, "src/tasks.ts": "reviewed"}, "requirements": {}, "open_findings": 0}))
        self.assertEqual(len(self.check()[1]["to_review"]), 2)
        self.write(files.RECORD, "[]")
        self.assertEqual(self.check()[0], 2)

    def test_an_app_without_a_profile_is_not_linked(self):
        (self.app / ".sdlc/profile.yaml").unlink()
        code, result = self.check()
        self.assertEqual(code, 2)
        self.assertIn("/sdlc:init", result["error"])

    def test_a_missing_ignore_line_is_a_warning(self):
        self.write(".gitignore", "node_modules/\n")
        self.assertIn(".sdlc/findings/", self.check()[1]["warnings"][0])


if __name__ == "__main__":
    unittest.main()
