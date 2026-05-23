import io
import unittest
from contextlib import redirect_stderr

from seraphim_audit.cli import main


class CliTests(unittest.TestCase):
    def test_requires_authorization_flag(self) -> None:
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            code = main(["https://example.com"])
        self.assertEqual(code, 2)
        self.assertIn("--authorized", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()

