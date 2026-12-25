import subprocess
import tempfile
import unittest
from pathlib import Path

from leakguard import cli, scanner

# Built at run time so this file never contains something that looks like a real key.
AWS = "AKIA" + "Q3EGR7NZ2KXW5JTB"
GOOGLE = "AIza" + "b7Q" * 11 + "xZ"


def git(root, *args):
    subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t", *args],
                   check=True, capture_output=True)


class ScanTests(unittest.TestCase):
    def rules(self, text):
        return [f.rule for f in scanner.scan_text(text, "a.py")]

    def test_provider_keys(self):
        self.assertEqual(self.rules(f"key = '{AWS}'"), ["aws-access-key"])
        self.assertEqual(self.rules(f"k: {GOOGLE}"), ["google-api-key"])

    def test_one_finding_per_secret(self):
        self.assertEqual(self.rules(f'api_key = "{GOOGLE}"'), ["google-api-key"])

    def test_secret_is_masked(self):
        self.assertNotIn(AWS, str(scanner.scan_text(AWS, "a")[0].to_dict()))

    def test_placeholders_and_allow_comment(self):
        self.assertEqual(self.rules('password = "your_password_here"'), [])
        self.assertEqual(self.rules(f"{AWS}  # leakguard:allow"), [])

    def test_low_entropy_is_ignored(self):
        self.assertEqual(self.rules('password = "aaaaaaaaaaaaaaaa"'), [])

    def test_ignore_file(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "a.txt").write_text(AWS)
            Path(root, ".leakguardignore").write_text("a.txt\n")
            self.assertEqual(scanner.scan_path(root), [])


class GitTests(unittest.TestCase):
    def test_history_finds_deleted_secret_and_staged_blocks_new_one(self):
        with tempfile.TemporaryDirectory() as root:
            git(root, "init", "-q")
            Path(root, "c.env").write_text(f"X={AWS}\n")
            git(root, "add", ".")
            git(root, "commit", "-qm", "add")
            Path(root, "c.env").write_text("X=\n")
            git(root, "commit", "-qam", "remove")
            self.assertEqual(scanner.scan_path(root), [])
            history = scanner.scan_history(root)
            self.assertEqual([(f.rule, f.path, f.line) for f in history], [("aws-access-key", "c.env", 1)])
            Path(root, "n.py").write_text(f"a = 1\nb = '{GOOGLE}'\n")
            git(root, "add", ".")
            self.assertEqual([(f.path, f.line) for f in scanner.scan_staged(root)], [("n.py", 2)])

    def test_baseline_silences_known_findings(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "a.txt").write_text(AWS)
            base = str(Path(root, "base.json"))
            self.assertEqual(cli.main(["scan", root]), 1)
            cli.main(["scan", root, "--write-baseline", base])
            self.assertEqual(cli.main(["scan", root, "--baseline", base]), 0)


if __name__ == "__main__":
    unittest.main()
