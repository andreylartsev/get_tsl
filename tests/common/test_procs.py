import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common import procs
from common.errors import ConfigError


class CheckToolTest(unittest.TestCase):
    def test_existing_tool(self):
        procs.check_tool(sys.executable, "python")

    def test_missing_tool(self):
        with self.assertRaises(ConfigError):
            procs.check_tool("definitely-not-a-real-tool-xyz", "tool")

    def test_missing_absolute_tool(self):
        with self.assertRaises(ConfigError):
            procs.check_tool("/nonexistent/tool", "tool")


class RunCmdTest(unittest.TestCase):
    def test_run_cmd(self):
        result = procs.run_cmd([sys.executable, "-c", "print('hi')"])
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"hi", result.stdout)


class OpensslTest(unittest.TestCase):
    def test_success(self):
        result = procs.openssl(
            "-c", "print('ok')", openssl_bin=sys.executable
        )
        self.assertEqual(result.returncode, 0)

    def test_failure(self):
        with self.assertRaises(ConfigError):
            procs.openssl(
                "-c", "import sys; sys.exit(2)", openssl_bin=sys.executable
            )


if __name__ == "__main__":
    unittest.main()
