import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import config


class CliTest(unittest.TestCase):
    def test_defaults(self):
        args = config.parse_args([], {})
        self.assertEqual(args.crl_keep, config.DEFAULT_CRL_KEEP)
        self.assertEqual(args.url, config.DEFAULT_URL)
        self.assertTrue(args.verify_signature)

    def test_cli_overrides_env(self):
        args = config.parse_args(["--crl-keep", "5"], {"CRL_KEEP": "3"})
        self.assertEqual(args.crl_keep, 5)

    def test_max_crl_bytes_default_and_override(self):
        args = config.parse_args([], {})
        self.assertEqual(args.max_crl_bytes, config.DEFAULT_MAX_CRL_BYTES)
        args = config.parse_args(["--max-crl-bytes", "123"], {"MAX_CRL_BYTES": "456"})
        self.assertEqual(args.max_crl_bytes, 123)
        args = config.parse_args([], {"MAX_CRL_BYTES": "456"})
        self.assertEqual(args.max_crl_bytes, 456)

    def test_invalid_env_crl_keep(self):
        with self.assertRaises(ConfigError):
            config.parse_args([], {"CRL_KEEP": "bad"})

    def test_no_verify_signature(self):
        args = config.parse_args(["--no-verify-signature"], {})
        self.assertFalse(args.verify_signature)

    def test_insecure_from_env(self):
        args = config.parse_args([], {"INSECURE_TLS": "1"})
        self.assertTrue(args.insecure)


if __name__ == "__main__":
    unittest.main()
