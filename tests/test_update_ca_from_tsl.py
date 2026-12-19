import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import update_ca_from_tsl


class UpdateCaArgsTest(unittest.TestCase):
    def test_defaults(self):
        args = update_ca_from_tsl.parse_args([], {})
        self.assertEqual(args.directory, "./out")
        self.assertEqual(args.cert_store, "uCA")
        self.assertEqual(args.crl_store, "uCA")
        self.assertFalse(args.dry_run)

    def test_cli_dir_and_stores(self):
        args = update_ca_from_tsl.parse_args(
            [
                "--dir",
                "/mnt/tsl/out",
                "--cert-store",
                "mCA",
                "--crl-store",
                "mCA",
                "--dry-run",
            ],
            {},
        )
        self.assertEqual(args.directory, "/mnt/tsl/out")
        self.assertEqual(args.cert_store, "mCA")
        self.assertEqual(args.crl_store, "mCA")
        self.assertTrue(args.dry_run)

    def test_env_defaults(self):
        args = update_ca_from_tsl.parse_args(
            [],
            {
                "TSL_SHARE_DIR": "/mnt/share/out",
                "CERTMGR_BIN": "/opt/certmgr",
                "IMPORT_CERT_STORE": "uCA",
                "IMPORT_CRL_STORE": "uCA",
                "IMPORT_TIMEOUT": "30",
            },
        )
        self.assertEqual(args.directory, "/mnt/share/out")
        self.assertEqual(args.certmgr, "/opt/certmgr")
        self.assertEqual(args.timeout, 30)

    def test_missing_directory_returns_config_error(self):
        self.assertEqual(update_ca_from_tsl.main(["--dir", "/nonexistent/path/xyz"]), 1)


if __name__ == "__main__":
    unittest.main()
