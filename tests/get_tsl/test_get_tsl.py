import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError
from get_tsl import cli, storage
from get_tsl.config import EXIT_ERROR, EXIT_OK, EXIT_PARTIAL


def make_args(**overrides):
    base = {
        "timeout": 10,
        "crl_keep": 2,
        "max_crl_bytes": 50 * 1024 * 1024,
        "out_dir": "./out",
        "cache_dir": "./cache",
        "dry_run": True,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


class ValidateArgsTest(unittest.TestCase):
    def test_ok(self):
        self.assertTrue(cli._validate_args(make_args()))

    def test_bad_timeout(self):
        self.assertFalse(cli._validate_args(make_args(timeout=0)))

    def test_bad_keep(self):
        self.assertFalse(cli._validate_args(make_args(crl_keep=0)))

    def test_bad_max_crl_bytes(self):
        self.assertFalse(cli._validate_args(make_args(max_crl_bytes=0)))


class AcquireLockTest(unittest.TestCase):
    def test_dry_run_returns_lock(self):
        with tempfile.TemporaryDirectory() as td:
            lock = cli._acquire_lock(
                make_args(dry_run=True), Path(td) / "out", Path(td) / "cache"
            )
        self.assertIsNotNone(lock)

    def test_acquire_and_release(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            cache = Path(td) / "cache"
            lock = cli._acquire_lock(make_args(dry_run=False), out, cache)
            self.assertIsNotNone(lock)
            self.assertTrue((cache / "lock").exists())
            lock.release()


class RunWithSignalsTest(unittest.TestCase):
    def run_with(self, side_effect, catch=None):
        with tempfile.TemporaryDirectory() as td:
            lock = storage.FileLock(Path(td) / "lock")
            args = make_args(dry_run=True)
            patcher = patch("get_tsl.cli.run")
            mock_run = patcher.start()
            try:
                if catch is not None:
                    mock_run.side_effect = catch
                else:
                    mock_run.return_value = side_effect
                return cli._run_with_signals(args, Path(td), Path(td), lock)
            finally:
                patcher.stop()

    def test_config_error(self):
        self.assertEqual(self.run_with(None, catch=ConfigError("x")), EXIT_ERROR)

    def test_success(self):
        self.assertEqual(self.run_with(EXIT_OK), EXIT_OK)

    def test_system_exit_code(self):
        self.assertEqual(
            self.run_with(None, catch=SystemExit(EXIT_PARTIAL)), EXIT_PARTIAL
        )

    def test_unexpected_error(self):
        self.assertEqual(self.run_with(None, catch=RuntimeError("boom")), EXIT_ERROR)


class MainTest(unittest.TestCase):
    def test_bad_keep(self):
        self.assertEqual(cli.main(["--crl-keep", "0", "--dry-run"]), EXIT_ERROR)

    def test_bad_max_crl_bytes(self):
        self.assertEqual(cli.main(["--max-crl-bytes", "0", "--dry-run"]), EXIT_ERROR)


if __name__ == "__main__":
    unittest.main()
