import logging
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_parse_syslog_address(self):
        self.assertEqual(config._parse_syslog_address(""), "/dev/log")
        self.assertEqual(config._parse_syslog_address("/dev/log"), "/dev/log")
        self.assertEqual(
            config._parse_syslog_address("localhost:514"), ("localhost", 514)
        )
        for bad in ("bad", "host:bad", "host:0", "host:70000", ":514"):
            with self.assertRaises(ConfigError):
                config._parse_syslog_address(bad)

    def test_parse_syslog_facility(self):
        self.assertEqual(config._parse_syslog_facility("LOG_DAEMON"), 3)
        self.assertEqual(config._parse_syslog_facility("local0"), 16)
        with self.assertRaises(ConfigError):
            config._parse_syslog_facility("LOG_NOPE")

    def test_unix_socket_available(self):
        self.assertFalse(config._unix_socket_available("/nonexistent/syslog.sock"))
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "syslog.sock"
            server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            handler = None
            try:
                server.bind(str(sock_path))
                self.assertTrue(config._unix_socket_available(str(sock_path)))
                handler = config._build_syslog_handler(
                    str(sock_path), 3, "update_ca_from_tsl"
                )
                self.assertIsNotNone(handler)
                self.assertEqual(handler.ident, "update_ca_from_tsl: ")
            finally:
                if handler is not None:
                    if handler.socket is not None:
                        handler.socket.close()
                    handler.close()
                server.close()

    def test_setup_logging_adds_syslog_handler(self):
        root = logging.getLogger()
        old_handlers = list(root.handlers)
        old_level = root.level
        syslog_handler = logging.NullHandler()
        try:
            with patch(
                "config._build_syslog_handler", return_value=syslog_handler
            ) as build:
                config.setup_logging(
                    "update_ca_from_tsl",
                    syslog_address="/dev/log",
                    syslog_facility="LOG_LOCAL0",
                )
            build.assert_called_once_with("/dev/log", 16, "update_ca_from_tsl")
            self.assertIn(syslog_handler, root.handlers)
        finally:
            root.handlers[:] = old_handlers
            root.setLevel(old_level)

    def test_setup_logging_without_syslog_keeps_stderr(self):
        root = logging.getLogger()
        old_handlers = list(root.handlers)
        old_level = root.level
        try:
            with patch("config._build_syslog_handler", return_value=None):
                config.setup_logging("get_tsl")
            self.assertEqual(len(root.handlers), 1)
        finally:
            root.handlers[:] = old_handlers
            root.setLevel(old_level)


if __name__ == "__main__":
    unittest.main()
