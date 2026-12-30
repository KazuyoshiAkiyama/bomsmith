#!/usr/bin/env python3
import re
import subprocess
import tomllib
import unittest

from binary import BOMSMITH, ROOT

PAGE = (ROOT / "docs/usage.md").read_text(encoding="utf-8")
OPTION = r"--[a-z-]+"


def bomsmith(*args):
    return subprocess.run([BOMSMITH, *args], capture_output=True, text=True, timeout=60)


def command_lines(text):
    lines = [" ".join(line.split()) for line in re.sub(r"\n  +(?=\[)", " ", text).splitlines()]
    return [line for line in lines if re.match(r"bomsmith [a-z-]+ .*[A-Z]{3}", line)]


class Usage(unittest.TestCase):
    def setUp(self):
        self.help = bomsmith("--help")
        self.program = command_lines(self.help.stdout)

    def test_help_lists_the_options_on_standard_output(self):
        self.assertEqual((self.help.returncode, self.help.stderr), (0, ""))
        for option in ("--help", "--version"):
            self.assertIn(f"bomsmith {option}", self.help.stdout)

    def test_version_prints_the_version_of_the_workspace(self):
        version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
        result = bomsmith("--version")
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, f"bomsmith {version}\n", ""))

    def test_invalid_arguments_print_the_usage_on_standard_error(self):
        for args in ((), ("--unknown",), ("--help", "extra"), ("--version", "extra")):
            with self.subTest(args=args):
                result = bomsmith(*args)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (2, "", self.help.stdout))

    def test_a_command_with_one_form_has_the_line_of_the_program(self):
        blocks = re.findall(r"```sh\n(.*?)```", PAGE, re.S)
        page = {line for block in blocks for line in command_lines(block) if "CONTEXT" in line or "SIGNATURE" in line}
        names = {"diff", "drift", "merge", "slice", "notice", "sign", "verify", "restore"}
        program = {line for line in self.program if line.split()[1] in names}
        self.assertEqual({line.split()[1] for line in program}, names)
        self.assertEqual({line for line in page if line.split()[1] in names}, program)

    def test_the_page_describes_each_option(self):
        commands = {line.split()[1] for line in command_lines(PAGE)}
        self.assertGreater(len(commands), 8)
        options = {option for line in self.program if line.split()[1] in commands for option in re.findall(OPTION, line)}
        text = re.sub(r"```.*?```", "", PAGE, flags=re.S)
        self.assertEqual(options - set(re.findall(OPTION, text)), set())

    def test_the_page_describes_each_csaf_option(self):
        [line] = [line for line in self.help.stdout.splitlines() if line.strip().startswith("CSAF OPTIONS:")]
        table = set(re.findall(rf"^\| `({OPTION})", PAGE, re.M))
        self.assertEqual(set(re.findall(OPTION, line)) - table, set())


if __name__ == "__main__":
    unittest.main()
