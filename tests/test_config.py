import logging
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import config
from errors import ConfigError


class EnvTest(unittest.TestCase):
    def test_load_dotenv(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / ".env"
            path.write_text(
                "# comment\nA=1\nB = \"two\"\nC='three three'\nEMPTY=\nBADLINE\n",
                encoding="utf-8",
            )
            env = config.load_dotenv(path)
        self.assertEqual(env["A"], "1")
        self.assertEqual(env["B"], "two")
        self.assertEqual(env["C"], "three three")
        self.assertEqual(env["EMPTY"], "")
        self.assertNotIn("BADLINE", env)

    def test_load_dotenv_missing_file(self):
        self.assertEqual(config.load_dotenv(Path("/nonexistent/.env")), {})

    def test_env_get(self):
        self.assertEqual(config.env_get({"X": "1"}, "X", "d"), "1")
        self.assertEqual(config.env_get({}, "X", "d"), "d")

    def test_env_int(self):
        self.assertEqual(config.env_int({"X": "5"}, "X", 2), 5)
        self.assertEqual(config.env_int({}, "X", 2), 2)
        with self.assertRaises(ConfigError):
            config.env_int({"X": "bad"}, "X", 2)

    def test_as_bool(self):
        for value in ("1", "true", "yes", "on", "да"):
            self.assertTrue(config.as_bool(value))
        for value in ("0", "false", "no", "off", "нет"):
            self.assertFalse(config.as_bool(value))
        self.assertTrue(config.as_bool(None, True))
        self.assertFalse(config.as_bool("непонятно", False))


class CliTest(unittest.TestCase):
    def test_defaults(self):
        args = config.parse_args([], {})
        self.assertEqual(args.crl_keep, config.DEFAULT_CRL_KEEP)
        self.assertEqual(args.url, config.DEFAULT_URL)
        self.assertTrue(args.verify_signature)

    def test_cli_overrides_env(self):
        args = config.parse_args(["--crl-keep", "5"], {"CRL_KEEP": "3"})
        self.assertEqual(args.crl_keep, 5)

    def test_invalid_env_crl_keep(self):
        with self.assertRaises(ConfigError):
            config.parse_args([], {"CRL_KEEP": "bad"})

    def test_no_verify_signature(self):
        args = config.parse_args(["--no-verify-signature"], {})
        self.assertFalse(args.verify_signature)

    def test_insecure_from_env(self):
        args = config.parse_args([], {"INSECURE_TLS": "1"})
        self.assertTrue(args.insecure)


class LoggingTest(unittest.TestCase):
    def test_setup_logging_configures_root(self):
        root = logging.getLogger()
        old_handlers = list(root.handlers)
        old_level = root.level
        try:
            config.setup_logging()
            self.assertEqual(root.level, logging.INFO)
            self.assertTrue(root.handlers)
        finally:
            root.handlers[:] = old_handlers
            root.setLevel(old_level)


if __name__ == "__main__":
    unittest.main()
