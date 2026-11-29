import tempfile
import unittest
from pathlib import Path

from repodoctor import scan_repository

class RepoDoctorTests(unittest.TestCase):
    def make_repo(self, root: Path):
        (root / "README.md").write_text("# Demo\n", encoding="utf-8")
        (root / "LICENSE").write_text("MIT\n", encoding="utf-8")
        (root / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
        workflows = root / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "checks.yml").write_text("name: checks\n", encoding="utf-8")
        tests = root / "tests"
        tests.mkdir()
        (tests / "test_demo.py").write_text("def test_ok(): pass\n", encoding="utf-8")

    def test_clean_repo_has_no_baseline_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_repo(root)
            self.assertEqual(scan_repository(root), [])

    def test_detects_github_token_without_printing_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_repo(root)
            (root / "config.py").write_text('TOKEN = "ghp_' + "A" * 36 + '"\n', encoding="utf-8")
            findings = scan_repository(root)
            secret = next(item for item in findings if item.code == "SEC001")
            self.assertEqual(secret.path, "config.py")
            self.assertEqual(secret.line, 1)
            self.assertNotIn("ghp_", secret.message)

    def test_ignores_virtual_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.make_repo(root)
            ignored = root / ".venv"
            ignored.mkdir()
            (ignored / "credentials.py").write_text('KEY="AKIA1234567890123456"', encoding="utf-8")
            self.assertFalse(any(item.code == "SEC001" for item in scan_repository(root)))

    def test_reports_missing_documentation_and_tests(self):
        with tempfile.TemporaryDirectory() as tmp:
            findings = scan_repository(tmp)
            codes = {item.code for item in findings}
            self.assertIn("DOC001", codes)
            self.assertIn("LEGAL001", codes)
            self.assertIn("TEST001", codes)

if __name__ == "__main__":
    unittest.main()
