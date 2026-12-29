#!/usr/bin/env python3
import json
import tempfile
import unittest
from pathlib import Path

import command_examples


class CommandExamples(unittest.TestCase):
    def test_a_false_statement_and_a_wrong_exit_code_are_errors(self):
        case = json.loads((command_examples.CASES / "cases.json").read_text(encoding="utf-8"))["cases"][0]
        case["checks"] = [["report.json", "lacks", "fastpad"]]
        case["steps"][0]["exit"] = 1
        with tempfile.TemporaryDirectory() as temporary:
            failed = command_examples.build(case, Path(temporary) / "case")
        self.assertEqual([line.split(" exits ")[-1][:6] for line in failed], ["with 0", "diff: "])


if __name__ == "__main__":
    unittest.main()
