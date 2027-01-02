#!/usr/bin/env python3
import re
import subprocess
import tomllib
import unittest

from binary import BOMSMITH, ROOT

PAGE = (ROOT / "docs/usage.md").read_text(encoding="utf-8")
OPTION = r"--[a-z-]+"


def run(*arguments):
    result = subprocess.run([BOMSMITH, *arguments], capture_output=True, text=True, timeout=60)
    return result.returncode, result.stdout, result.stderr


def command_lines(text):
    lines = [" ".join(line.split()) for line in re.sub(r"\n  +(?=\[)", " ", text).splitlines()]
    return [line for line in lines if re.match(r"bomsmith [a-z-]+ .*[A-Z]{3}", line)]


class Usage(unittest.TestCase):
    def setUp(self):
        self.usage = run("--help")[1]
        self.program = command_lines(self.usage)

    def test_help_and_version_go_to_standard_output(self):
        self.assertEqual(run("--help"), (0, self.usage, ""))
        self.assertIn("\n  bomsmith --help\n  bomsmith --version\n  bomsmith convert ", self.usage)
        version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
        self.assertEqual(run("--version"), (0, f"bomsmith {version}\n", ""))

    def test_missing_or_wrong_arguments_give_the_usage_on_standard_error(self):
        for arguments in ((), ("--unknown",), ("help",), ("--help", "x"), ("--version", "x"), ("convert", "--help")):
            with self.subTest(arguments=arguments):
                self.assertEqual(run(*arguments), (2, "", self.usage))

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
        [line] = [line for line in self.usage.splitlines() if line.strip().startswith("CSAF OPTIONS:")]
        table = set(re.findall(rf"^\| `({OPTION})", PAGE, re.M))
        self.assertEqual(set(re.findall(OPTION, line)) - table, set())


if __name__ == "__main__":
    unittest.main()
