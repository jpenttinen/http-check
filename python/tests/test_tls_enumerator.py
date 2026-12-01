import contextlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PYTHON_DIR = Path(__file__).resolve().parents[1]
if str(PYTHON_DIR) not in sys.path:
    sys.path.insert(0, str(PYTHON_DIR))

import tls_enumerator


MODULE_PATH = PYTHON_DIR / "http-check.py"
SPEC = importlib.util.spec_from_file_location("http_header_checker_tls", MODULE_PATH)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class TargetAndCatalogTests(unittest.TestCase):
    def test_normalize_target(self):
        tests = (
            ("example.com", "example.com:443", "example.com"),
            ("https://www.example.com/path", "www.example.com:443", "www.example.com"),
            ("127.0.0.1:8443", "127.0.0.1:8443", ""),
            ("[::1]:9443", "[::1]:9443", ""),
        )
        for raw, expected_address, expected_server_name in tests:
            with self.subTest(raw=raw):
                address, server_name = tls_enumerator.normalize_target(raw)
                self.assertEqual(expected_address, address)
                self.assertEqual(expected_server_name, server_name)

    def test_parse_versions(self):
        self.assertEqual(
            [tls_enumerator.TLS12, tls_enumerator.TLS13],
            tls_enumerator.parse_versions("tls1.2,tls1.3"),
        )
        with self.assertRaisesRegex(ValueError, "unknown TLS version"):
            tls_enumerator.parse_versions("tls9.9")

    def test_local_capabilities_include_hybrid_group(self):
        local = tls_enumerator.local_capabilities(include_insecure=False)
        hybrid = next(
            group for group in local["key_exchange_groups"]
            if group["name"] == "X25519MLKEM768"
        )
        self.assertTrue(hybrid["hybrid_post_quantum"])
        self.assertIn("Python", local["runtime"])


class RawTLS13Tests(unittest.TestCase):
    def test_client_hello_offers_only_requested_cipher(self):
        hello = tls_enumerator._build_tls13_client_hello(
            "example.com",
            0x1302,
        )
        self.assertEqual(22, hello[0])
        self.assertIn(b"\x13\x02", hello)
        self.assertNotIn(b"\x13\x01\x13\x02\x13\x03", hello)

    def test_parse_server_hello(self):
        supported_version = b"\x00\x2b\x00\x02\x03\x04"
        key_share = b"\x00\x33\x00\x04\x00\x1d\x00\x00"
        extensions = supported_version + key_share
        server_hello = (
            b"\x03\x03"
            + bytes(range(32))
            + b"\x00"
            + b"\x13\x01"
            + b"\x00"
            + len(extensions).to_bytes(2, "big")
            + extensions
        )
        result = tls_enumerator._parse_server_hello(server_hello)
        self.assertEqual(tls_enumerator.TLS13, result["version"])
        self.assertEqual(0x1301, result["cipher_suite"])
        self.assertEqual(0x001D, result["group"])


class ScanAndFormattingTests(unittest.TestCase):
    def test_scan_aggregates_supported_legacy_cipher(self):
        cipher = {
            "id": 0xC02F,
            "hex": "0xc02f",
            "name": "ECDHE-RSA-AES128-GCM-SHA256",
            "insecure": False,
            "supported_versions": ["TLS 1.2"],
        }
        supported = {
            "id": cipher["id"],
            "hex": cipher["hex"],
            "name": cipher["name"],
            "insecure": False,
            "supported": True,
            "probe": "full-handshake",
        }
        options = tls_enumerator.TLSOptions(
            address="127.0.0.1:443",
            versions=[tls_enumerator.TLS12],
        )
        with patch.object(tls_enumerator, "_legacy_cipher_catalog", return_value=[cipher]), patch.object(
            tls_enumerator,
            "_probe_legacy_cipher",
            return_value=supported,
        ):
            report = tls_enumerator.scan(options)

        self.assertTrue(report["scans"][0]["supported"])
        self.assertIn(cipher["name"], tls_enumerator.format_report(report))

    def test_json_output_is_machine_readable(self):
        local = tls_enumerator.local_capabilities(include_insecure=False)
        self.assertEqual(local, json.loads(tls_enumerator.to_json(local)))

    def test_python_cli_tls_local_does_not_require_url(self):
        output = io.StringIO()
        with patch.object(sys, "argv", ["Untitled-1.py", "--tls-local", "--json"]), contextlib.redirect_stdout(output):
            checker.main()
        parsed = json.loads(output.getvalue())
        self.assertTrue(any(
            group["name"] == "X25519MLKEM768"
            for group in parsed["key_exchange_groups"]
        ))

    def test_python_cli_tls_enum_uses_final_url(self):
        fetch_result = {
            "url": "https://initial.example",
            "original_scheme": "HTTPS",
            "scheme": "HTTPS",
            "status_code": 200,
            "response_headers": {},
            "final_url": "https://final.example/path",
            "redirect_chain": [],
            "error": None,
            "ssl_info": None,
            "response_time_ms": 1.0,
        }
        report = {
            "target": {},
            "local": {},
            "scans": [],
            "notes": [],
        }
        output = io.StringIO()
        with patch.object(sys, "argv", [
            "Untitled-1.py",
            "https://initial.example",
            "--tls-enum",
            "--json",
            "--tls-versions",
            "tls1.3",
        ]), patch.object(checker, "fetch_headers", return_value=fetch_result), patch.object(
            checker.tls_enumerator,
            "scan",
            return_value=report,
        ) as scan_mock, contextlib.redirect_stdout(output):
            with self.assertRaises(SystemExit) as exit_context:
                checker.main()

        self.assertEqual(1, exit_context.exception.code)
        parsed = json.loads(output.getvalue())
        self.assertEqual("https://initial.example", parsed["url"])
        self.assertIn("summary", parsed)
        self.assertIn("findings", parsed)
        self.assertEqual(report, parsed["tls"])
        options = scan_mock.call_args.args[0]
        self.assertEqual("final.example:443", options.address)
        self.assertEqual("final.example", options.server_name)
        self.assertEqual([tls_enumerator.TLS13], list(options.versions))
        self.assertFalse(options.include_all_groups)

    def test_scan_filters_unsupported_groups_unless_include_all(self):
        def fake_probe(_options, group):
            supported = group["name"] == "X25519"
            result = {
                "id": group["id"],
                "hex": f"0x{group['id']:04x}",
                "name": group["name"],
                "kind": group["kind"],
                "hybrid_post_quantum": group["hybrid_post_quantum"],
                "post_quantum": group["post_quantum"],
                "supported": supported,
            }
            if supported:
                result["cipher"] = "TLS_AES_128_GCM_SHA256"
            else:
                result["error"] = "handshake failure"
            return result

        with patch.object(tls_enumerator, "_probe_tls13_group", side_effect=fake_probe):
            default_report = tls_enumerator.scan(tls_enumerator.TLSOptions(
                address="127.0.0.1:443",
                versions=(tls_enumerator.TLS13,),
                probe_tls13_ciphers=False,
                probe_groups=True,
                include_all_groups=False,
            ))
            all_report = tls_enumerator.scan(tls_enumerator.TLSOptions(
                address="127.0.0.1:443",
                versions=(tls_enumerator.TLS13,),
                probe_tls13_ciphers=False,
                probe_groups=True,
                include_all_groups=True,
            ))

        default_groups = default_report["scans"][0]["key_exchange_groups"]
        all_groups = all_report["scans"][0]["key_exchange_groups"]
        self.assertEqual(["X25519"], [g["name"] for g in default_groups])
        self.assertEqual(len(tls_enumerator.KNOWN_GROUPS), len(all_groups))
        self.assertNotIn("CurveP256", tls_enumerator.format_report(default_report))
        self.assertIn("CurveP256", tls_enumerator.format_report(all_report))


if __name__ == "__main__":
    unittest.main()
