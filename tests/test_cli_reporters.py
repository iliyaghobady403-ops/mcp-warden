import io
import json
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from helpers import EXAMPLES  # noqa: E402
from mcpwarden.cli import main  # noqa: E402
from mcpwarden.reporters import render_markdown, render_sarif, render_text  # noqa: E402
from mcpwarden.rules import RULES  # noqa: E402
from mcpwarden.scanner import scan  # noqa: E402

VULN = str(EXAMPLES / "vulnerable")
SAFE = str(EXAMPLES / "safe")


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class CliTests(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(run(VULN, "--no-color")[0], 1)
        self.assertEqual(run(SAFE, "--no-color", "--fail-on", "info")[0], 0)
        self.assertEqual(run(VULN, "--fail-on", "none")[0], 0)
        self.assertEqual(run("/definitely/not/here")[0], 2)

    def test_exclude(self):
        code, out, _ = run(str(EXAMPLES), "--exclude", "*vulnerable*", "--no-color")
        self.assertEqual(code, 0)
        self.assertIn("No issues found", out)

    def test_min_severity_filters(self):
        _, out, _ = run(VULN, "-f", "json", "--min-severity", "critical")
        data = json.loads(out)
        self.assertTrue(data["findings"])
        self.assertTrue(all(f["severity"] == "critical" for f in data["findings"]))

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "report.sarif"
            code, _, err = run(VULN, "-f", "sarif", "-o", str(target), "--fail-on", "none")
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(target.read_text())["version"], "2.1.0")
            self.assertIn("written to", err)

    def test_list_rules(self):
        code, out, _ = run("--list-rules")
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().splitlines()), len(RULES))


class ReporterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = scan([VULN])

    def test_sarif_structure(self):
        doc = json.loads(render_sarif(self.result))
        run_ = doc["runs"][0]
        rule_ids = [r["id"] for r in run_["tool"]["driver"]["rules"]]
        self.assertEqual(len(rule_ids), len(RULES))
        self.assertEqual(len(run_["results"]), len(self.result.findings))
        for res in run_["results"]:
            self.assertEqual(rule_ids[res["ruleIndex"]], res["ruleId"])
            self.assertIn(res["level"], {"error", "warning", "note"})
            self.assertGreaterEqual(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)
        for r in run_["tool"]["driver"]["rules"]:
            float(r["properties"]["security-severity"])

    def test_text_without_color_has_no_ansi(self):
        text = render_text(self.result, color=False)
        self.assertIsNone(re.search("\x1b\\[", text))
        self.assertIn("How to fix", text)

    def test_text_with_color(self):
        self.assertIn("\x1b[", render_text(self.result, color=True))

    def test_markdown_table(self):
        md = render_markdown(self.result)
        self.assertIn("| Severity | Rule | Location | Server | Finding |", md)
        self.assertIn("## Remediation", md)

    def test_secrets_never_printed_in_full(self):
        raw = Path(VULN, "claude_desktop_config.json").read_text()
        key = json.loads(raw)["mcpServers"]["openai-tools"]["env"]["OPENAI_API_KEY"]
        for render in (render_text, render_markdown, render_sarif):
            self.assertNotIn(key, render(self.result))


if __name__ == "__main__":
    unittest.main()
