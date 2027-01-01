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
        groups = [g for g in tls_enumerator.KNOWN_GROUPS if g["id"] == 0x001D]
        hello = tls_enumerator._build_tls13_client_hello(
            "example.com",
            [0x1302],
            groups,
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
        self.assertNotIn("SecP256r1", tls_enumerator.format_report(default_report))
        self.assertIn("SecP256r1", tls_enumerator.format_report(all_report))


class X25519Tests(unittest.TestCase):
    """Verify the pure-Python X25519 implementation against RFC 7748 vectors."""

    def test_rfc7748_vector_1(self):
        scalar = bytes.fromhex(
            "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"
        )
        u = bytes.fromhex(
            "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"
        )
        expected = bytes.fromhex(
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        )
        self.assertEqual(expected, tls_enumerator._x25519(scalar, u))

    def test_rfc7748_vector_2(self):
        scalar = bytes.fromhex(
            "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"
        )
        u = bytes.fromhex(
            "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"
        )
        expected = bytes.fromhex(
            "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
        )
        self.assertEqual(expected, tls_enumerator._x25519(scalar, u))

    def test_generate_x25519_key_share_length(self):
        share = tls_enumerator._generate_x25519_key_share()
        self.assertEqual(32, len(share))

    def test_x25519_key_share_is_deterministic_for_same_input(self):
        scalar = bytes(range(32))
        u = bytes([9] + [0] * 31)
        result1 = tls_enumerator._x25519(scalar, u)
        result2 = tls_enumerator._x25519(scalar, u)
        self.assertEqual(result1, result2)


class PQCGroupTests(unittest.TestCase):
    """Verify PQC group catalog and key share generation."""

    def test_all_pqc_groups_present(self):
        names = {g["name"] for g in tls_enumerator.KNOWN_GROUPS}
        expected = {
            "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
            "MLKEM512", "MLKEM768", "MLKEM1024",
            "X25519Kyber768Draft00", "SecP256r1Kyber768Draft00",
            "X25519Kyber512Draft00",
        }
        self.assertTrue(expected.issubset(names))

    def test_pqc_group_count(self):
        pq_groups = [
            g for g in tls_enumerator.KNOWN_GROUPS
            if g["hybrid_post_quantum"] or g["post_quantum"]
        ]
        self.assertEqual(9, len(pq_groups))

    def test_key_share_sizes(self):
        expected_sizes = {
            "X25519": 32,
            "SecP256r1": 65,
            "SecP384r1": 97,
            "SecP521r1": 133,
            "MLKEM512": 800,
            "MLKEM768": 1184,
            "MLKEM1024": 1568,
            "X25519MLKEM768": 1216,
            "SecP256r1MLKEM768": 1249,
            "SecP384r1MLKEM1024": 1665,
            "X25519Kyber768Draft00": 1216,
            "SecP256r1Kyber768Draft00": 1249,
            "X25519Kyber512Draft00": 832,
        }
        for group in tls_enumerator.KNOWN_GROUPS:
            with self.subTest(group=group["name"]):
                self.assertEqual(
                    expected_sizes[group["name"]],
                    group["key_share_size"],
                )

    def test_generate_key_share_correct_lengths(self):
        for group in tls_enumerator.KNOWN_GROUPS:
            with self.subTest(group=group["name"]):
                share = tls_enumerator._generate_key_share(group)
                self.assertEqual(group["key_share_size"], len(share))

    def test_x25519_key_share_is_valid_format(self):
        group = next(g for g in tls_enumerator.KNOWN_GROUPS if g["id"] == 0x001D)
        share = tls_enumerator._generate_key_share(group)
        self.assertEqual(32, len(share))
        # X25519 public keys are little-endian u-coordinates
        # Just verify it's not all zeros (which would be invalid)
        self.assertNotEqual(b"\x00" * 32, share)

    def test_classical_key_share_has_uncompressed_point_marker(self):
        for group_id in (0x0017, 0x0018, 0x0019):
            group = next(g for g in tls_enumerator.KNOWN_GROUPS if g["id"] == group_id)
            share = tls_enumerator._generate_key_share(group)
            self.assertEqual(0x04, share[0])


class PQCSignatureSchemeTests(unittest.TestCase):
    """Verify PQC signature scheme catalog."""

    def test_mldsa_schemes_present(self):
        names = {s["name"] for s in tls_enumerator.SIGNATURE_SCHEMES}
        self.assertIn("MLDSA44", names)
        self.assertIn("MLDSA65", names)
        self.assertIn("MLDSA87", names)

    def test_slhdsa_schemes_present(self):
        names = {s["name"] for s in tls_enumerator.SIGNATURE_SCHEMES}
        expected = {
            "SLHDSA_SHA2_128s", "SLHDSA_SHA2_128f",
            "SLHDSA_SHA2_192s", "SLHDSA_SHA2_192f",
            "SLHDSA_SHA2_256s", "SLHDSA_SHA2_256f",
            "SLHDSA_SHAKE_128s", "SLHDSA_SHAKE_128f",
            "SLHDSA_SHAKE_192s", "SLHDSA_SHAKE_192f",
            "SLHDSA_SHAKE_256s", "SLHDSA_SHAKE_256f",
        }
        self.assertTrue(expected.issubset(names))

    def test_pqc_scheme_count(self):
        pq_schemes = [s for s in tls_enumerator.SIGNATURE_SCHEMES if s["post_quantum"]]
        self.assertEqual(15, len(pq_schemes))  # 3 ML-DSA + 12 SLH-DSA

    def test_local_capabilities_include_signature_schemes(self):
        local = tls_enumerator.local_capabilities()
        self.assertIn("signature_schemes", local)
        pq = [s for s in local["signature_schemes"] if s["post_quantum"]]
        self.assertEqual(15, len(pq))


class RawClientHelloPQCTests(unittest.TestCase):
    """Verify raw ClientHello construction with PQC groups."""

    def test_client_hello_includes_pqc_groups(self):
        pq_group = next(
            g for g in tls_enumerator.KNOWN_GROUPS if g["name"] == "X25519MLKEM768"
        )
        hello = tls_enumerator._build_tls13_client_hello(
            "example.com",
            [0x1301],
            [pq_group],
        )
        # Group ID 0x11EC should appear in supported_groups extension
        self.assertIn(b"\x11\xec", hello)

    def test_client_hello_includes_pqc_signature_schemes(self):
        group = next(g for g in tls_enumerator.KNOWN_GROUPS if g["id"] == 0x001D)
        hello = tls_enumerator._build_tls13_client_hello(
            "example.com",
            [0x1301],
            [group],
        )
        # ML-DSA scheme IDs (0x0904, 0x0905, 0x0906) should be present
        self.assertIn(b"\x09\x04", hello)
        self.assertIn(b"\x09\x05", hello)
        self.assertIn(b"\x09\x06", hello)

    def test_client_hello_key_share_size_matches_group(self):
        mlkem_group = next(
            g for g in tls_enumerator.KNOWN_GROUPS if g["name"] == "MLKEM768"
        )
        hello = tls_enumerator._build_tls13_client_hello(
            "example.com",
            [0x1301],
            [mlkem_group],
        )
        # MLKEM768 group ID is 0x0201, key share size is 1184 (0x04A0)
        self.assertIn(b"\x02\x01", hello)
        self.assertIn(b"\x04\xa0", hello)  # 1184 = 0x04A0


class ServerHelloBoundsTests(unittest.TestCase):
    """Verify bounds checking in _parse_server_hello."""

    def test_truncated_data_raises_eof(self):
        with self.assertRaises(EOFError):
            tls_enumerator._parse_server_hello(b"\x03\x03" + b"\x00" * 10)

    def test_empty_data_raises_eof(self):
        with self.assertRaises(EOFError):
            tls_enumerator._parse_server_hello(b"")

    def test_minimal_valid_server_hello(self):
        # Minimal ServerHello: version(2) + random(32) + session_id_len(1=0)
        # + cipher(2) + compression(1) + extensions_len(2=0)
        data = (
            b"\x03\x03"           # legacy version
            + bytes(range(32))     # random
            + b"\x00"             # session_id length = 0
            + b"\x13\x01"         # cipher suite
            + b"\x00"             # compression
            + b"\x00\x00"         # extensions length = 0
        )
        result = tls_enumerator._parse_server_hello(data)
        self.assertEqual(0x0303, result["version"])
        self.assertEqual(0x1301, result["cipher_suite"])
        self.assertFalse(result["hello_retry_request"])

    def test_extension_header_truncated(self):
        # Valid header but extensions claim more data than available
        extensions = b"\x00\x2b\x00\x02\x03"  # truncated: claims 2 bytes, only 1 available
        data = (
            b"\x03\x03"
            + bytes(range(32))
            + b"\x00"
            + b"\x13\x01"
            + b"\x00"
            + len(extensions).to_bytes(2, "big")
            + extensions
        )
        with self.assertRaises(EOFError):
            tls_enumerator._parse_server_hello(data)


if __name__ == "__main__":
    unittest.main()
