import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from common.errors import ConfigError


class ConfigErrorTest(unittest.TestCase):
    def test_is_exception(self):
        self.assertTrue(issubclass(ConfigError, Exception))

    def test_raise_and_catch(self):
        with self.assertRaises(ConfigError):
            raise ConfigError("ошибка")


if __name__ == "__main__":
    unittest.main()
