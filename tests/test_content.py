import unittest

from seraphim_audit.checks.content import check_content
from seraphim_audit.checks.http import HttpSnapshot


class ContentTests(unittest.TestCase):
    def test_detects_password_form_over_http_and_redacts_secret(self) -> None:
        body = b"""
        <!doctype html>
        <html><head><title>Login</title></head>
        <body>
          <!-- debug token should not ship -->
          <form method="post" action="http://example.test/login">
            <input type="password" name="password">
          </form>
          <script>const api_key = "super-secret-demo-token";</script>
        </body></html>
        """
        snapshot = HttpSnapshot(
            requested_url="http://example.test/",
            final_url="http://example.test/",
            status=200,
            headers={"content-type": "text/html; charset=utf-8"},
            raw_headers=[],
            body=body,
            elapsed_seconds=0.1,
        )
        title, links, findings = check_content(snapshot)
        ids = {finding.id for finding in findings}
        self.assertEqual(title, "Login")
        self.assertEqual(links, set())
        self.assertIn("forms.password_over_http", ids)
        self.assertIn("content.secret_pattern", ids)
        secret_finding = next(item for item in findings if item.id == "content.secret_pattern")
        self.assertIn("[redacted]", secret_finding.evidence)


if __name__ == "__main__":
    unittest.main()

