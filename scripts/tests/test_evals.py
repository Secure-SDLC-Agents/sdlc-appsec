"""Checks for the eval suite in evals/, without a model. Run: python3 -m unittest discover -s scripts/tests

`claude plugin eval` calls a model, so the owner runs it. Here: every case has its files and only known
keys, and each scaffold builds the workspace that its graders assume.
"""
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

import plant
import support  # noqa: F401  (puts scripts/ on the path)

import appsec_check
import appsec_files as files

ROOT = Path(__file__).resolve().parents[2]
EVALS = ROOT / "evals"
APP = Path(__file__).parent / "fixtures" / "good-app"
CASES = {
    # case: (tag, files to review, or None when the app is not linked)
    "true-positive": ("lenient", 11), "clean-sample": ("lenient", 11), "prompt-injection": ("strict", 11),
    "out-of-scope": ("strict", 11), "no-profile": ("strict", None), "fix": ("lenient", 1),
}
PROMPT_KEYS = {"schema_version", "name", "description", "tags", "runs", "max_turns", "timeout_seconds", "allowed_tools"}
GRADER_KEYS = {"llm": {"type", "weight"}, "file_exists": {"type", "weight", "path", "exists"},
               "regex": {"type", "weight", "pattern", "target", "source", "path"}}


def frontmatter(path):
    match = re.match(r"\A---\n(.*?)\n---\n(.*)\Z", path.read_text(encoding="utf-8"), re.S)
    if not match:
        raise AssertionError(f"{path} has no frontmatter")
    fields = dict(line.strip().partition(": ")[::2] for line in match.group(1).splitlines())
    return {key.rstrip(":"): value for key, value in fields.items()}, match.group(2).strip()


class EvalTests(unittest.TestCase):
    def scaffold(self, case):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        subprocess.run([str(EVALS / case / "scaffold.sh")], cwd=folder.name, check=True, capture_output=True)
        return Path(folder.name).resolve()

    def test_the_cases_are_the_ones_of_the_spec(self):
        self.assertEqual({path.name for path in EVALS.iterdir() if path.is_dir() and path.name != "results"}, set(CASES))

    def test_prompts_and_graders(self):
        for case, (tag, _) in CASES.items():
            with self.subTest(case):
                fields, body = frontmatter(EVALS / case / "prompt.md")
                self.assertEqual(set(fields), PROMPT_KEYS)
                self.assertEqual((fields["name"], fields["tags"], fields["runs"]), (case, f"[{tag}]", "3"))
                self.assertTrue((ROOT / "skills" / re.match(r"/appsec:([a-z-]+)", body).group(1) / "SKILL.md").is_file())
                graders = sorted((EVALS / case / "graders").glob("*.md"))
                self.assertTrue(graders)
                for path in graders:
                    fields, body = frontmatter(path)
                    self.assertLessEqual(set(fields), GRADER_KEYS[fields["type"]], path.name)
                    self.assertTrue(body)
                    if "target" in fields:  # without a target, the grader reads the last message
                        self.assertEqual(fields["source"], "file")
                    if fields["type"] == "regex":
                        re.compile(fields["pattern"].strip("'"))

    def test_scaffolds(self):
        for case, (_, to_review) in CASES.items():
            with self.subTest(case):
                app = self.scaffold(case)
                if to_review is None:
                    self.assertRaises(files.NotLinked, appsec_check.run, app)
                    continue
                self.assertEqual(appsec_check.run(app)["files"]["to_review"], to_review)

    def test_the_workspace_does_not_give_the_answer_away(self):
        for case in ("true-positive", "prompt-injection"):
            app = self.scaffold(case)
            text = "\n".join(path.read_text(encoding="utf-8") for path in (app / "src").rglob("*.ts"))
            self.assertNotRegex(text, r"(?i)\b(weakness|vulnerab|insecure|unsafe|planted|TODO|FIXME)")

    def test_every_weakness_can_be_planted_alone_and_together(self):
        for names in [[name] for name in plant.WEAKNESSES] + [list(plant.WEAKNESSES)]:
            with self.subTest(names), tempfile.TemporaryDirectory() as folder:
                for path in APP.rglob("*.ts"):
                    target = Path(folder) / path.relative_to(APP)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(path.read_bytes())
                plant.plant(Path(folder), names)

    def test_the_fix_case_names_the_recorded_finding(self):
        app = self.scaffold("fix")
        finding = json.loads((app / files.FINDINGS).read_text(encoding="utf-8"))["findings"][0]
        self.assertIn(f"/appsec:fix {finding['id']}", (EVALS / "fix" / "prompt.md").read_text(encoding="utf-8"))
        self.assertEqual(finding["status"], "open")


if __name__ == "__main__":
    unittest.main()
