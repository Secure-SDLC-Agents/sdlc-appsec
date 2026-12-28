import json
import unittest

from support import TASKS, AppTest, files, finding


class FindingTests(AppTest):
    def test_a_finding_is_stored_without_the_code(self):
        self.record(findings=[finding()])
        item = self.stored()[0]
        self.assertEqual((item["control"], item["status"], item["location"], item["references"]),
                         ("APPSEC-050", "open", {"path": "src/tasks.ts", "line": 4}, ["CWE-639"]))
        self.assertNotIn("SELECT", (self.app / files.FINDINGS).read_text(encoding="utf-8"))

    def test_other_words_or_another_line_number_keep_the_id(self):
        self.record(findings=[finding()])
        first = self.stored()[0]["id"]
        self.write("src/tasks.ts", "// a new first line\n" + TASKS)
        self.record(findings=[finding(line=5, title="IDOR in readTask", severity="critical")])
        self.assertEqual([(item["id"], item["severity"], item["location"]["line"]) for item in self.stored()], [(first, "critical", 5)])

    def test_equal_lines_are_different_findings(self):
        self.write("src/tasks.ts", "a();\nb();\na();\n")
        self.record(findings=[finding(line=1), finding(line=3)])
        self.assertEqual(len({item["id"] for item in self.stored()}), 2)

    def test_the_committed_record_names_no_open_finding(self):
        self.review_all(findings=[finding()])
        text = (self.app / files.RECORD).read_text(encoding="utf-8")
        self.assertEqual(json.loads(text)["open_findings"], 1)
        for word in ("CWE", "APPSEC-F", "read the tasks"):
            self.assertNotIn(word, text)

    def test_changed_code_closes_a_finding_after_a_new_review(self):
        self.review_all(findings=[finding()])
        self.edit("src/tasks.ts", '"SELECT * FROM tasks WHERE id = $1", [req.params.id]', '"SELECT * FROM tasks WHERE id = $1 AND owner = $2", [req.params.id, req.person]')
        self.assertEqual(self.stored()[0]["status"], "open")
        self.assertEqual(len(self.review_all()["closed_because_the_code_is_gone"]), 1)
        self.assertEqual(self.stored()[0]["status"], "fixed")

    def test_a_finding_that_a_later_review_misses_stays_open(self):
        self.review_all(findings=[finding()])
        result = self.review_all()
        self.assertEqual(result["not_reported_again"], [self.stored()[0]["id"]])
        self.assertEqual(self.stored()[0]["status"], "open")

    def test_a_deleted_file_closes_its_findings(self):
        self.review_all(findings=[finding()])
        (self.app / "src/tasks.ts").unlink()
        self.review_all()
        self.assertEqual(self.stored()[0]["status"], "fixed")

    def test_wrong_findings_are_refused(self):
        for message, changes in (
                ("cwe", {"cwe": "SQL"}), ("severity", {"severity": "High"}), ("severity", {"severity": ["high"]}), ("confidence", {"confidence": None}),
                ("line", {"line": "4"}), ("line", {"line": True}), ("only 12 lines", {"line": 400}), ("is empty", {"line": 2}),
                ("does not exist", {"path": "src/none.ts"}), ("inside the project", {"path": "../x.ts"}), ("inside the project", {"path": "/etc/hosts"}),
                ("title", {"title": " "}), ("scenario", {"scenario": None}), ("not text", {"fix": "broken \ud800"}),
                ("secret", {"scenario": "The key is AKIA" + "ABCDEFGHIJKLMNOP"}), ("unknown key", {"note": "x"}), ("rated_by_owner", {"rated_by_owner": "yes"})):
            with self.subTest(message, **changes):
                self.refused(message, findings=[finding(**changes)])
        self.refused("combine", findings=[finding(), finding(title="Again")])

    def test_one_wrong_entry_stores_nothing(self):
        self.refused("finding 2", files=files.list_files(self.app).source, findings=[finding(), finding(line=99)])


class FileTests(AppTest):
    def test_only_listed_files_with_their_current_hash_are_accepted(self):
        current = files.list_files(self.app).source
        self.refused("not a source file", files={"README.md": "0" * 16})
        self.refused("not a source file", files={"src/tasks.test.ts": "0" * 16})
        self.refused("hash is wrong", files={"src/db.ts": "0" * 16})
        self.edit("src/db.ts", "connect", "open")
        self.refused("changed since", files=current)

    def test_a_review_in_parts_adds_up_and_forgets_deleted_files(self):
        for path, value in files.list_files(self.app).source.items():
            self.record(files={path: value})
        self.assertEqual(self.statuses()["APPSEC-050"], "pass")
        (self.app / "src/db.ts").unlink()
        self.review_all()
        self.assertEqual(list(files.read_record(self.app)["files"]), ["src/tasks.ts"])

    def test_requests_that_are_not_a_review_are_refused(self):
        self.refused("one or more of")
        self.refused("one or more of", other=[])
        self.refused("must be an object", files=["src/db.ts"])
        self.refused("list of objects", findings=["x"])


class DecisionTests(AppTest):
    def setUp(self):
        super().setUp()
        self.record(findings=[finding()])
        self.name = self.stored()[0]["id"]

    def decide(self, **changes):
        return [dict({"id": self.name, "status": "false-positive", "reason": "The list is public.", "confirmed_by_owner": True}, **changes)]

    def test_only_the_owner_confirms_a_false_positive_with_a_reason(self):
        self.refused("only the owner", decisions=self.decide(confirmed_by_owner=False))
        self.refused("only the owner", decisions=self.decide(confirmed_by_owner="true"))
        self.refused("reason", decisions=self.decide(reason=""))
        self.record(decisions=self.decide())
        self.assertEqual(self.stored()[0]["status"], "false-positive")
        self.assertIn("The list is public.", self.stored()[0]["evidence"])

    def test_the_decision_stays_until_the_code_changes(self):
        self.record(decisions=self.decide())
        self.record(findings=[finding(title="Found again")])
        self.assertEqual([item["status"] for item in self.stored()], ["false-positive"])
        self.edit("src/tasks.ts", "SELECT * FROM tasks", "SELECT id FROM tasks")
        self.record(findings=[finding()])
        self.assertEqual([item["status"] for item in self.stored()], ["false-positive", "open"])

    def test_a_new_check_in_another_file_counts_as_a_fix_with_a_test(self):
        self.review_all()
        def fixed(**changes):
            return [dict({"id": self.name, "status": "fixed", "fixed_at": "src/db.ts:2", "test": "src/tasks.test.ts:1"}, **changes)]
        self.refused("has only 2 lines", decisions=fixed(fixed_at="src/db.ts:9"))
        self.refused("did not change", decisions=fixed(fixed_at="src/db.ts:1"))
        self.edit("src/db.ts", "export", "guard();\nexport")
        self.refused("not a test file", decisions=fixed(test="src/tasks.ts:1"))
        self.refused("must look like", decisions=fixed(test="src/tasks.test.ts"))
        self.record(decisions=fixed())
        self.assertEqual(self.stored()[0]["status"], "fixed")
        self.assertEqual(self.review_all()["not_reported_again"], [])
        self.record(findings=[finding()])
        self.assertEqual(self.stored()[0]["status"], "open", "a review that reports it again opens it again")

    def test_the_owner_can_confirm_a_fix(self):
        self.refused("reason", decisions=[{"id": self.name, "status": "fixed", "confirmed_by_owner": True}])
        self.record(decisions=[{"id": self.name, "status": "fixed", "confirmed_by_owner": True, "reason": "The gateway checks the owner."}])
        self.assertEqual(self.stored()[0]["status"], "fixed")

    def test_fixed_needs_changed_code_or_more_evidence(self):
        self.refused("still at", decisions=[{"id": self.name, "status": "fixed"}])
        self.edit("src/tasks.ts", "SELECT * FROM tasks", "SELECT id FROM tasks")
        self.record(decisions=[{"id": self.name, "status": "fixed"}])
        self.assertEqual(self.stored()[0]["status"], "fixed")

    def test_other_decisions_are_refused(self):
        self.refused("exception", decisions=self.decide(status="accepted-risk"))
        self.refused("not a recorded finding", decisions=self.decide(id="APPSEC-F-000000000000"))
        self.refused("not a recorded finding", decisions=self.decide(id=["x"]))


class RequirementTests(AppTest):
    def test_a_place_must_exist(self):
        for message, item in (
                ("not a requirement", {"id": "SEC-099", "place": "src/db.ts:1"}), ("not a requirement", {"id": "NFR-001", "place": "src/db.ts:1"}),
                ("must look like", {"id": "SEC-001", "place": "src/db.ts"}), ("must look like", {"id": "SEC-001"}),
                ("does not exist", {"id": "SEC-001", "place": "src/no.ts:1"}), ("lines", {"id": "SEC-001", "place": "src/db.ts:90"}),
                ("only the owner", {"id": "SEC-001", "outside_code": "The proxy"}),
                ("outside_code", {"id": "SEC-001", "outside_code": "", "confirmed_by_owner": True})):
            with self.subTest(message, **item):
                self.refused(message, requirements=[item])

    def test_without_the_document_nothing_can_be_verified(self):
        (self.app / files.REQUIREMENTS).unlink()
        self.refused("/architect:requirements", requirements=[{"id": "SEC-001", "place": "src/db.ts:1"}])


if __name__ == "__main__":
    unittest.main()
