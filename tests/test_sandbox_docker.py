from __future__ import annotations

import subprocess
import unittest
from unittest.mock import patch, MagicMock

from spark_cli.sandbox.docker import (
    _check,
    collect_docker_doctor_payload,
    docker_capabilities,
    docker_os_family,
    docker_repair_hint,
)


class DockerOsFamilyTests(unittest.TestCase):
    def test_darwin(self) -> None:
        self.assertEqual(docker_os_family("darwin"), "macos")

    def test_win32(self) -> None:
        self.assertEqual(docker_os_family("win32"), "windows")

    def test_linux(self) -> None:
        self.assertEqual(docker_os_family("linux"), "linux")

    def test_unknown_platform(self) -> None:
        self.assertEqual(docker_os_family("freebsd"), "unknown")

    def test_defaults_to_sys_platform(self) -> None:
        result = docker_os_family()
        self.assertIn(result, {"macos", "windows", "linux", "unknown"})


class DockerRepairHintTests(unittest.TestCase):
    def test_macos_hint(self) -> None:
        hint = docker_repair_hint("macos")
        self.assertIn("Docker Desktop for Mac", hint)

    def test_windows_hint(self) -> None:
        hint = docker_repair_hint("windows")
        self.assertIn("Docker Desktop for Windows", hint)

    def test_linux_hint(self) -> None:
        hint = docker_repair_hint("linux")
        self.assertIn("Docker Engine", hint)

    def test_unknown_hint(self) -> None:
        hint = docker_repair_hint("unknown")
        self.assertIn("Install Docker", hint)


class DockerCapabilitiesTests(unittest.TestCase):
    def test_returns_correct_backend(self) -> None:
        caps = docker_capabilities()
        self.assertEqual(caps.backend, "docker")
        self.assertEqual(caps.filesystem, "workspace")
        self.assertEqual(caps.network, "off")
        self.assertEqual(caps.secrets, "none")
        self.assertEqual(caps.persistence, "ephemeral")


class CheckHelperTests(unittest.TestCase):
    def test_ok_check_no_repair(self) -> None:
        result = _check("test_check", True, "All good.", repair="fix this")
        self.assertTrue(result["ok"])
        self.assertEqual(result["repair"], "")
        self.assertEqual(result["level"], "info")

    def test_failed_check_has_repair(self) -> None:
        result = _check("test_check", False, "Failed.", repair="fix this")
        self.assertFalse(result["ok"])
        self.assertEqual(result["repair"], "fix this")
        self.assertEqual(result["level"], "error")

    def test_custom_level(self) -> None:
        result = _check("test_check", True, "Some detail.", level="warning")
        self.assertEqual(result["level"], "warning")


class CollectDockerDoctorPayloadTests(unittest.TestCase):
    @patch("spark_cli.sandbox.docker.shutil.which", return_value=None)
    def test_docker_not_installed(self, mock_which: MagicMock) -> None:
        payload = collect_docker_doctor_payload()
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["backend"], "docker")
        checks_by_name = {c["name"]: c for c in payload["checks"]}
        self.assertFalse(checks_by_name["docker_cli"]["ok"])

    @patch("spark_cli.sandbox.docker.subprocess.run")
    @patch("spark_cli.sandbox.docker.shutil.which", return_value="/usr/bin/docker")
    def test_docker_daemon_responding(self, mock_which: MagicMock, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=0, stdout="24.0.1", stderr="")
        payload = collect_docker_doctor_payload()
        self.assertTrue(payload["ok"])
        checks_by_name = {c["name"]: c for c in payload["checks"]}
        self.assertTrue(checks_by_name["docker_cli"]["ok"])
        self.assertTrue(checks_by_name["docker_daemon"]["ok"])
        self.assertIn("24.0.1", checks_by_name["docker_daemon"]["detail"])

    @patch("spark_cli.sandbox.docker.subprocess.run")
    @patch("spark_cli.sandbox.docker.shutil.which", return_value="/usr/bin/docker")
    def test_docker_daemon_not_responding(self, mock_which: MagicMock, mock_run: MagicMock) -> None:
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="error")
        payload = collect_docker_doctor_payload()
        self.assertFalse(payload["ok"])
        checks_by_name = {c["name"]: c for c in payload["checks"]}
        self.assertTrue(checks_by_name["docker_cli"]["ok"])
        self.assertFalse(checks_by_name["docker_daemon"]["ok"])
        self.assertIn("not responding", checks_by_name["docker_daemon"]["detail"])

    @patch("spark_cli.sandbox.docker.subprocess.run", side_effect=subprocess.TimeoutExpired("docker", 8))
    @patch("spark_cli.sandbox.docker.shutil.which", return_value="/usr/bin/docker")
    def test_docker_daemon_timeout(self, mock_which: MagicMock, mock_run: MagicMock) -> None:
        payload = collect_docker_doctor_payload()
        self.assertFalse(payload["ok"])
        checks_by_name = {c["name"]: c for c in payload["checks"]}
        self.assertFalse(checks_by_name["docker_daemon"]["ok"])
        self.assertIn("TimeoutExpired", checks_by_name["docker_daemon"]["detail"])

    @patch("spark_cli.sandbox.docker.subprocess.run", side_effect=OSError("Connection refused"))
    @patch("spark_cli.sandbox.docker.shutil.which", return_value="/usr/bin/docker")
    def test_docker_daemon_os_error(self, mock_which: MagicMock, mock_run: MagicMock) -> None:
        payload = collect_docker_doctor_payload()
        self.assertFalse(payload["ok"])
        checks_by_name = {c["name"]: c for c in payload["checks"]}
        self.assertFalse(checks_by_name["docker_daemon"]["ok"])
        self.assertIn("OSError", checks_by_name["docker_daemon"]["detail"])


if __name__ == "__main__":
    unittest.main()
