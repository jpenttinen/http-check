import argparse
import contextlib
import importlib.util
import io
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


PYTHON_DIR = Path(__file__).resolve().parents[1]
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

MODULE_PATH = PYTHON_DIR / "http-check.py"
SPEC = importlib.util.spec_from_file_location("http_header_checker", MODULE_PATH)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


VALID_SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
}


class HeaderValidationTests(unittest.TestCase):
    def test_every_security_validator_returns_a_status_and_message(self):
        for name, value in VALID_SECURITY_HEADERS.items():
            with self.subTest(header=name):
                result = checker.SECURITY_HEADERS[name]["validate"](value)
                self.assertIsInstance(result, tuple)
                self.assertEqual(2, len(result))
                self.assertIn(result[0], {"PASS", "WARN", "FAIL"})
                self.assertIsInstance(result[1], str)

    def test_valid_security_headers_all_pass(self):
        findings = checker.analyze_headers({
            "response_headers": {
                **VALID_SECURITY_HEADERS,
                "Cache-Control": "no-store",
            }
        })
        security_findings = {
            finding["header"]: finding
            for finding in findings
            if finding["header"] in VALID_SECURITY_HEADERS
        }

        self.assertEqual(set(VALID_SECURITY_HEADERS), set(security_findings))
        self.assertTrue(all(
            finding["status"] == "PASS"
            for finding in security_findings.values()
        ))

    def test_empty_csp_fails(self):
        status, message = checker._validate_csp("")
        self.assertEqual("FAIL", status)
        self.assertIn("Empty policy", message)

    def test_non_enforcing_csp_fails(self):
        status, message = checker._validate_csp("report-uri /csp")
        self.assertEqual("FAIL", status)
        self.assertIn("no recognized enforcing directives", message)

    def test_weak_csp_warns(self):
        status, message = checker._validate_csp(
            "default-src 'self'; script-src 'unsafe-inline'"
        )
        self.assertEqual("WARN", status)
        self.assertIn("unsafe-inline", message)

    def test_hsts_without_max_age_is_high_severity_failure(self):
        findings = checker.analyze_headers({
            "response_headers": {
                "Strict-Transport-Security": "includeSubDomains",
            }
        })
        hsts = next(
            finding for finding in findings
            if finding["header"] == "Strict-Transport-Security"
        )
        self.assertEqual("FAIL", hsts["status"])
        self.assertEqual("HIGH", hsts["severity"])

    def test_hsts_delivered_over_http_fails_the_scan(self):
        result = {
            "scheme": "HTTP",
            "response_headers": {
                **VALID_SECURITY_HEADERS,
                "Cache-Control": "no-store",
            },
        }
        findings = checker.analyze_headers(result)
        hsts = next(
            finding for finding in findings
            if finding["header"] == "Strict-Transport-Security"
        )

        self.assertEqual("FAIL", hsts["status"])
        self.assertEqual("HIGH", hsts["severity"])
        self.assertIn("insecure HTTP", hsts["message"])
        self.assertEqual(1, checker.exit_code_for({"error": None}, findings))

    def test_cache_control_requires_an_exact_unqualified_directive(self):
        invalid_values = (
            "public, x-no-store=1",
            "public, no-cacheable",
            "no-store=1",
            'no-cache="Set-Cookie"',
        )
        for value in invalid_values:
            with self.subTest(value=value):
                findings = checker.analyze_headers({
                    "response_headers": {"Cache-Control": value},
                })
                cache_control = next(
                    finding for finding in findings
                    if finding["header"] == "Cache-Control"
                )
                self.assertEqual("WARN", cache_control["status"])

    def test_cache_control_directives_are_case_insensitive(self):
        findings = checker.analyze_headers({
            "response_headers": {"Cache-Control": "public, NO-STORE"},
        })
        cache_control = next(
            finding for finding in findings
            if finding["header"] == "Cache-Control"
        )
        self.assertEqual("PASS", cache_control["status"])

    def test_permissions_policy_rejects_bare_wildcard(self):
        status, message = checker._validate_permissions_policy(
            "camera=*, microphone=(), geolocation=()"
        )
        self.assertEqual("FAIL", status)
        self.assertIn("allows all origins", message)

    def test_permissions_policy_rejects_inner_list_wildcard(self):
        status, message = checker._validate_permissions_policy(
            "camera=(*), microphone=(), geolocation=()"
        )
        self.assertEqual("FAIL", status)
        self.assertIn("allows all origins", message)

    def test_disabled_xss_protection_is_informational(self):
        findings = checker.analyze_headers({
            "response_headers": {"X-XSS-Protection": "0"}
        })
        xss = next(
            finding for finding in findings
            if finding["header"] == "X-XSS-Protection"
        )
        self.assertEqual("INFO", xss["status"])
        self.assertEqual("NONE", xss["severity"])

    def test_enabled_xss_protection_is_deprecated(self):
        findings = checker.analyze_headers({
            "response_headers": {"X-XSS-Protection": "1; mode=block"}
        })
        xss = next(
            finding for finding in findings
            if finding["header"] == "X-XSS-Protection"
        )
        self.assertEqual("DEPRECATED", xss["status"])


class InputAndErrorHandlingTests(unittest.TestCase):
    def test_uppercase_http_scheme_is_not_prefixed(self):
        self.assertEqual(
            "HTTPS://example.com",
            checker.normalize_url("HTTPS://example.com"),
        )

    def test_url_without_scheme_defaults_to_https(self):
        self.assertEqual(
            "https://example.com",
            checker.normalize_url("example.com"),
        )

    def test_non_http_scheme_is_rejected(self):
        for url in ("ftp://example.com", "file:///etc/passwd", "gopher://example.com"):
            with self.subTest(url=url):
                with self.assertRaises(ValueError) as context:
                    checker.normalize_url(url)
                self.assertIn("unsupported URL scheme", str(context.exception))

    def test_positive_timeout_is_accepted(self):
        self.assertEqual(5, checker._positive_int("5"))

    def test_nonpositive_timeout_is_rejected_by_argument_parser(self):
        for value in ("0", "-1"):
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    checker._positive_int(value)

    def test_programmatic_nonpositive_timeout_returns_controlled_error(self):
        result = checker.fetch_headers(
            "http://127.0.0.1",
            timeout=0,
            follow_redirects=True,
            user_agent="test",
            method="HEAD",
            verify_ssl=True,
        )
        self.assertEqual("Timeout must be greater than zero", result["error"])

    def test_fetch_uses_final_scheme_after_redirect(self):
        certificate = {
            "subject": ((('commonName', 'example.com'),),),
            "issuer": ((('commonName', 'Example CA'),),),
        }

        class FakeSocket:
            def getpeercert(self):
                return certificate

        response = SimpleNamespace(
            status_code=200,
            headers={
                "Strict-Transport-Security": (
                    "max-age=31536000; includeSubDomains; preload"
                ),
            },
            url="https://example.com/",
            history=[SimpleNamespace(url="http://example.com/", status_code=301)],
            raw=SimpleNamespace(
                connection=SimpleNamespace(sock=FakeSocket()),
            ),
            close=lambda: None,
        )

        with patch.object(checker.requests, "request", return_value=response):
            result = checker.fetch_headers(
                "http://example.com/",
                timeout=5,
                follow_redirects=True,
                user_agent="test",
                method="HEAD",
                verify_ssl=True,
            )

        self.assertEqual("HTTP", result["original_scheme"])
        self.assertEqual("HTTPS", result["scheme"])
        self.assertEqual("example.com", result["ssl_info"]["subject_cn"])
        hsts = next(
            finding for finding in checker.analyze_headers(result)
            if finding["header"] == "Strict-Transport-Security"
        )
        self.assertEqual("PASS", hsts["status"])

    def test_validation_error_produces_failure_exit_code(self):
        self.assertEqual(
            1,
            checker.exit_code_for(
                {"error": None},
                [{"status": "ERROR"}],
            ),
        )

    def test_request_error_produces_request_error_exit_code(self):
        self.assertEqual(
            2,
            checker.exit_code_for(
                {"error": "connection failed"},
                [],
            ),
        )


class CertificateAndReportTests(unittest.TestCase):
    def test_common_name_is_extracted_from_nested_certificate_rdns(self):
        certificate = {
            "subject": ((('commonName', 'example.com'),),),
            "issuer": ((('commonName', 'Example CA'),),),
        }
        self.assertEqual(
            "example.com",
            checker._certificate_common_name(certificate, "subject"),
        )
        self.assertEqual(
            "Example CA",
            checker._certificate_common_name(certificate, "issuer"),
        )

    def test_info_finding_does_not_reduce_report_score(self):
        result = {
            "url": "https://example.com",
            "error": None,
            "final_url": "https://example.com",
            "status_code": 200,
            "scheme": "HTTPS",
            "response_time_ms": 1.0,
            "redirect_chain": [],
            "ssl_info": None,
        }
        findings = [
            {
                "header": "Test-Pass",
                "status": "PASS",
                "message": "valid",
                "severity": "NONE",
            },
            {
                "header": "Test-Info",
                "status": "INFO",
                "message": "informational",
                "severity": "NONE",
            },
        ]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            checker.print_report(result, findings, verbose=False)

        self.assertIn("100/100", output.getvalue())
        self.assertIn("(1/1 passed)", output.getvalue())


if __name__ == "__main__":
    unittest.main()
