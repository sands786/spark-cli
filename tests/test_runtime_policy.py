from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from spark_cli.runtime_policy import (
    SHELL_CHAIN_TOKENS,
    npm_runtime_command_argv,
    resolve_runtime_executable,
    run_runtime_command,
    runtime_command_argv,
    split_single_argv_command,
)


class SplitSingleArgvCommandTests(unittest.TestCase):
    def test_simple_command_splits_correctly(self) -> None:
        result = split_single_argv_command("python -m pytest", "Test command")
        self.assertEqual(result, ["python", "-m", "pytest"])

    def test_empty_command_raises(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            split_single_argv_command("", "Test command")
        self.assertIn("cannot be empty", str(ctx.exception))

    def test_shell_chain_tokens_rejected(self) -> None:
        for token in SHELL_CHAIN_TOKENS:
            with self.subTest(token=token):
                with self.assertRaises(SystemExit) as ctx:
                    split_single_argv_command(f"echo hello {token} rm -rf /", "Test command")
                self.assertIn("single argv command", str(ctx.exception))

    def test_quoted_arguments_preserved(self) -> None:
        result = split_single_argv_command('node "my script.js" --flag', "Test command")
        self.assertEqual(result, ["node", "my script.js", "--flag"])


class ResolveRuntimeExecutableTests(unittest.TestCase):
    def test_resolves_existing_executable(self) -> None:
        result = resolve_runtime_executable("python3")
        self.assertTrue(result)

    def test_missing_executable_raises(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            resolve_runtime_executable("nonexistent_binary_xyz_12345")
        self.assertIn("Missing required runtime tool", str(ctx.exception))

    @patch("spark_cli.runtime_policy.os.name", "nt")
    @patch("spark_cli.runtime_policy.shutil.which")
    def test_windows_suffix_fallback(self, mock_which: unittest.mock.MagicMock) -> None:
        mock_which.side_effect = lambda name: (
            r"C:\npm\npm.cmd" if name == "npm.cmd" else None
        )
        result = resolve_runtime_executable("npm")
        self.assertEqual(result, r"C:\npm\npm.cmd")

    @patch("spark_cli.runtime_policy.os.name", "nt")
    @patch("spark_cli.runtime_policy.shutil.which", return_value=None)
    def test_windows_all_suffixes_fail_raises(self, mock_which: unittest.mock.MagicMock) -> None:
        with self.assertRaises(SystemExit) as ctx:
            resolve_runtime_executable("npm")
        self.assertIn("Missing required runtime tool", str(ctx.exception))


class RuntimeCommandArgvTests(unittest.TestCase):
    def test_python_resolves_to_sys_executable(self) -> None:
        result = runtime_command_argv("python -m pytest")
        self.assertEqual(result[0], str(Path(sys.executable)))
        self.assertEqual(result[1:], ["-m", "pytest"])

    def test_python3_resolves_to_sys_executable(self) -> None:
        result = runtime_command_argv("python3 script.py")
        self.assertEqual(result[0], str(Path(sys.executable)))
        self.assertEqual(result[1:], ["script.py"])

    @patch("spark_cli.runtime_policy.resolve_runtime_executable", return_value="/usr/bin/node")
    def test_node_resolves_via_executable(self, mock_resolve: unittest.mock.MagicMock) -> None:
        result = runtime_command_argv("node server.js")
        self.assertEqual(result, ["/usr/bin/node", "server.js"])
        mock_resolve.assert_called_once_with("node")

    @patch("spark_cli.runtime_policy.resolve_runtime_executable", return_value="/usr/bin/uv")
    def test_uv_run_resolves(self, mock_resolve: unittest.mock.MagicMock) -> None:
        result = runtime_command_argv("uv run pytest")
        self.assertEqual(result, ["/usr/bin/uv", "run", "pytest"])
        mock_resolve.assert_called_once_with("uv")

    def test_unsupported_executable_raises(self) -> None:
        with self.assertRaises(SystemExit) as ctx:
            runtime_command_argv("ruby script.rb")
        self.assertIn("Unsupported runtime command executable", str(ctx.exception))


class NpmRuntimeCommandArgvTests(unittest.TestCase):
    @patch("spark_cli.runtime_policy.resolve_runtime_executable", return_value="/usr/bin/npm")
    def test_unix_npm_uses_direct_path(self, mock_resolve: unittest.mock.MagicMock) -> None:
        result = npm_runtime_command_argv(["install"])
        self.assertEqual(result, ["/usr/bin/npm", "install"])

    @patch("spark_cli.runtime_policy.os.name", "nt")
    @patch("spark_cli.runtime_policy.os.path.exists", return_value=True)
    @patch("spark_cli.runtime_policy.shutil.which", return_value=r"C:\node\node.exe")
    @patch("spark_cli.runtime_policy.resolve_runtime_executable", return_value=r"C:\node\npm.cmd")
    def test_windows_npm_cmd_uses_node_cli_js(
        self,
        mock_resolve: unittest.mock.MagicMock,
        mock_which: unittest.mock.MagicMock,
        mock_exists: unittest.mock.MagicMock,
    ) -> None:
        result = npm_runtime_command_argv(["install"])
        self.assertEqual(result[0], r"C:\node\node.exe")
        self.assertIn("npm-cli.js", result[1])
        self.assertEqual(result[2], "install")


class RunRuntimeCommandTests(unittest.TestCase):
    def test_successful_command(self) -> None:
        result = run_runtime_command(
            "python -c \"print('hello')\"",
            cwd=Path("."),
            timeout=10,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("hello", result.stdout)

    def test_timeout_returns_code_124(self) -> None:
        result = run_runtime_command(
            "python -c \"import time; time.sleep(60)\"",
            cwd=Path("."),
            timeout=1,
        )
        self.assertEqual(result.returncode, 124)
        self.assertIn("timed out", result.stderr)

    @patch("spark_cli.runtime_policy.subprocess.run", side_effect=OSError("No such file"))
    def test_os_error_returns_code_127(self, mock_run: unittest.mock.MagicMock) -> None:
        result = run_runtime_command(
            "python -c pass",
            cwd=Path("."),
        )
        self.assertEqual(result.returncode, 127)
        self.assertIn("Could not start runtime command", result.stderr)
        self.assertIn("OSError", result.stderr)


if __name__ == "__main__":
    unittest.main()
