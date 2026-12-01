from __future__ import annotations

import unittest

from spark_cli.sandbox.output import (
    BoundedOutput,
    _mask_secret,
    bound_sandbox_output,
    redact_sandbox_text,
    strip_terminal_controls,
)


class StripTerminalControlsTests(unittest.TestCase):
    def test_removes_ansi_escape_sequences(self) -> None:
        text = "\x1b[31mred text\x1b[0m"
        self.assertEqual(strip_terminal_controls(text), "red text")

    def test_removes_control_characters(self) -> None:
        text = "hello\x07world\x00test"
        self.assertEqual(strip_terminal_controls(text), "helloworldtest")

    def test_preserves_normal_text(self) -> None:
        text = "normal text with newlines\nand tabs\t"
        self.assertEqual(strip_terminal_controls(text), text)

    def test_removes_osc_sequences(self) -> None:
        text = "\x1b]0;Window Title\x07some text"
        self.assertEqual(strip_terminal_controls(text), "some text")


class MaskSecretTests(unittest.TestCase):
    def test_short_secret_fully_redacted(self) -> None:
        result = _mask_secret("abc123")
        self.assertEqual(result, "[REDACTED]")

    def test_long_secret_shows_prefix_suffix(self) -> None:
        result = _mask_secret("abcdefghijklmnop")
        self.assertEqual(result, "abcd...[REDACTED]...mnop")

    def test_private_key_redacted(self) -> None:
        key = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
        result = _mask_secret(key)
        self.assertIn("BEGIN RSA PRIVATE KEY", result)
        self.assertIn("[REDACTED]", result)
        self.assertIn("END RSA PRIVATE KEY", result)

    def test_private_key_single_line_redacted(self) -> None:
        key = "-----BEGIN PRIVATE KEY-----"
        result = _mask_secret(key)
        self.assertEqual(result, "[REDACTED]")

    def test_boundary_length_10(self) -> None:
        result = _mask_secret("1234567890")
        self.assertEqual(result, "[REDACTED]")

    def test_boundary_length_11(self) -> None:
        result = _mask_secret("12345678901")
        self.assertEqual(result, "1234...[REDACTED]...8901")


class RedactSandboxTextTests(unittest.TestCase):
    def test_redacts_env_variable_secret(self) -> None:
        text = "API_KEY=sk-verylongsecretkey12345"
        result = redact_sandbox_text(text)
        self.assertNotIn("sk-verylongsecretkey12345", result)
        self.assertIn("[REDACTED]", result)

    def test_redacts_bearer_token(self) -> None:
        text = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        result = redact_sandbox_text(text)
        self.assertIn("[REDACTED]", result)

    def test_redacts_openai_key(self) -> None:
        text = "key is sk-abcdefghij123456789"
        result = redact_sandbox_text(text)
        self.assertIn("[REDACTED]", result)

    def test_redacts_github_pat(self) -> None:
        text = "token=ghp_abc123456789012345678901"
        result = redact_sandbox_text(text)
        self.assertIn("[REDACTED]", result)

    def test_redacts_aws_key(self) -> None:
        text = "AWS key: AKIAIOSFODNN7EXAMPLE"
        result = redact_sandbox_text(text)
        self.assertIn("[REDACTED]", result)

    def test_redacts_private_key_block(self) -> None:
        text = "cert:\n-----BEGIN RSA PRIVATE KEY-----\nMIIE...\nsecretdata\n-----END RSA PRIVATE KEY-----\ndone"
        result = redact_sandbox_text(text)
        self.assertIn("[REDACTED]", result)

    def test_preserves_safe_text(self) -> None:
        text = "This is a normal log message with no secrets."
        result = redact_sandbox_text(text)
        self.assertEqual(result, text)

    def test_redacts_telegram_bot_token(self) -> None:
        text = "bot123456789:ABCdefGhIjKlmNoPqRsTuVw_12345"
        result = redact_sandbox_text(text)
        self.assertIn("[REDACTED]", result)

    def test_redacts_url_credentials(self) -> None:
        text = "connecting to postgres://admin:supersecret@db.host.com:5432/mydb"
        result = redact_sandbox_text(text)
        self.assertIn("[REDACTED]", result)
        self.assertNotIn("supersecret", result)


class BoundSandboxOutputTests(unittest.TestCase):
    def test_short_output_not_truncated(self) -> None:
        result = bound_sandbox_output("hello world")
        self.assertFalse(result.truncated)
        self.assertEqual(result.text, "hello world")
        self.assertEqual(result.original_lines, 1)

    def test_max_lines_truncated(self) -> None:
        lines = "\n".join(f"line {i}" for i in range(300))
        result = bound_sandbox_output(lines, max_lines=200)
        self.assertTrue(result.truncated)
        self.assertIn("[output truncated]", result.text)
        self.assertEqual(result.original_lines, 300)

    def test_max_bytes_truncated(self) -> None:
        text = "A" * 50_000
        result = bound_sandbox_output(text, max_bytes=1000, max_lines=99999)
        self.assertTrue(result.truncated)
        self.assertIn("[output truncated]", result.text)

    def test_to_dict(self) -> None:
        result = bound_sandbox_output("hello")
        as_dict = result.to_dict()
        self.assertEqual(as_dict["text"], "hello")
        self.assertFalse(as_dict["truncated"])
        self.assertIn("original_bytes", as_dict)
        self.assertIn("original_lines", as_dict)

    def test_secrets_redacted_in_bounded_output(self) -> None:
        text = "API_KEY=sk-verylongsecretkey12345"
        result = bound_sandbox_output(text)
        self.assertIn("[REDACTED]", result.text)

    def test_control_chars_stripped(self) -> None:
        text = "\x1b[31mhello\x1b[0m"
        result = bound_sandbox_output(text)
        self.assertEqual(result.text, "hello")


if __name__ == "__main__":
    unittest.main()
