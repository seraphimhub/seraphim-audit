import unittest

from seraphim_audit.safety import TargetError, normalize_target


class SafetyTests(unittest.TestCase):
    def test_normalize_adds_https(self) -> None:
        self.assertEqual(normalize_target("example.com"), "https://example.com/")

    def test_rejects_non_http_scheme(self) -> None:
        with self.assertRaises(TargetError):
            normalize_target("file:///etc/passwd")


if __name__ == "__main__":
    unittest.main()

