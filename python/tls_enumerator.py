"""TLS protocol, cipher-suite, and key-exchange group enumeration.

Supports classical and post-quantum key-exchange groups. Groups natively
supported by the local SSL library are probed with complete handshakes.
All other groups (including X25519 on LibreSSL and all PQC groups) are
probed with raw TLS 1.3 ClientHello messages.
"""

import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import urllib.parse
import warnings
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple


TLS10 = 0x0301
TLS11 = 0x0302
TLS12 = 0x0303
TLS13 = 0x0304

VERSION_NAMES = {
    TLS10: "TLS 1.0",
    TLS11: "TLS 1.1",
    TLS12: "TLS 1.2",
    TLS13: "TLS 1.3",
}

SSL_VERSION_NAMES = {
    TLS10: "TLSv1",
    TLS11: "TLSv1.1",
    TLS12: "TLSv1.2",
    TLS13: "TLSv1.3",
}

TLS13_CIPHERS = (
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
)

# ─── Key exchange groups ───────────────────────────────────────────────────
# Each entry: id, name, kind, key_share_size, openssl_name (or None),
# hybrid_post_quantum, post_quantum, provider
#
# Key share sizes per RFC 8446 / draft-ietf-tls-mlkem / draft-ietf-tls-hybrid-design:
#   X25519:              32  bytes (Curve25519 u-coordinate)
#   SecP256r1:           65  bytes (0x04 || X || Y, 32-byte coordinates)
#   SecP384r1:           97  bytes (0x04 || X || Y, 48-byte coordinates)
#   SecP521r1:          133  bytes (0x04 || X || Y, 66-byte coordinates)
#   MLKEM512:           800  bytes (ML-KEM-512 public key)
#   MLKEM768:          1184  bytes (ML-KEM-768 public key)
#   MLKEM1024:         1568  bytes (ML-KEM-1024 public key)
#   X25519MLKEM768:    1216  bytes (32 + 1184)
#   SecP256r1MLKEM768: 1249  bytes (65 + 1184)
#   SecP384r1MLKEM1024: 1665  bytes (97 + 1568)
#   X25519Kyber768Draft00:    1216  bytes (32 + 1184)
#   SecP256r1Kyber768Draft00: 1249  bytes (65 + 1184)
#   X25519Kyber512Draft00:     832  bytes (32 + 800)

KNOWN_GROUPS: Tuple[Dict, ...] = (
    # Standardized hybrid post-quantum groups (FIPS 203 ML-KEM)
    {"id": 0x11EC, "name": "X25519MLKEM768", "kind": "hybrid post-quantum",
     "key_share_size": 1216, "openssl_name": "X25519MLKEM768",
     "hybrid_post_quantum": True, "post_quantum": False, "provider": "openssl/raw"},
    {"id": 0x11EB, "name": "SecP256r1MLKEM768", "kind": "hybrid post-quantum",
     "key_share_size": 1249, "openssl_name": "SecP256r1MLKEM768",
     "hybrid_post_quantum": True, "post_quantum": False, "provider": "openssl/raw"},
    {"id": 0x11ED, "name": "SecP384r1MLKEM1024", "kind": "hybrid post-quantum",
     "key_share_size": 1665, "openssl_name": "SecP384r1MLKEM1024",
     "hybrid_post_quantum": True, "post_quantum": False, "provider": "openssl/raw"},
    # Pure ML-KEM groups (draft-ietf-tls-mlkem)
    {"id": 0x0200, "name": "MLKEM512", "kind": "post-quantum",
     "key_share_size": 800, "openssl_name": "MLKEM512",
     "hybrid_post_quantum": False, "post_quantum": True, "provider": "openssl/raw"},
    {"id": 0x0201, "name": "MLKEM768", "kind": "post-quantum",
     "key_share_size": 1184, "openssl_name": "MLKEM768",
     "hybrid_post_quantum": False, "post_quantum": True, "provider": "openssl/raw"},
    {"id": 0x0202, "name": "MLKEM1024", "kind": "post-quantum",
     "key_share_size": 1568, "openssl_name": "MLKEM1024",
     "hybrid_post_quantum": False, "post_quantum": True, "provider": "openssl/raw"},
    # Legacy pre-standard draft hybrid Kyber groups
    {"id": 0x6399, "name": "X25519Kyber768Draft00", "kind": "hybrid post-quantum (draft)",
     "key_share_size": 1216, "openssl_name": None,
     "hybrid_post_quantum": True, "post_quantum": False, "provider": "raw"},
    {"id": 0x639A, "name": "SecP256r1Kyber768Draft00", "kind": "hybrid post-quantum (draft)",
     "key_share_size": 1249, "openssl_name": None,
     "hybrid_post_quantum": True, "post_quantum": False, "provider": "raw"},
    {"id": 0xFE30, "name": "X25519Kyber512Draft00", "kind": "hybrid post-quantum (draft)",
     "key_share_size": 832, "openssl_name": None,
     "hybrid_post_quantum": True, "post_quantum": False, "provider": "raw"},
    # Classical groups
    {"id": 0x001D, "name": "X25519", "kind": "elliptic curve",
     "key_share_size": 32, "openssl_name": "X25519",
     "hybrid_post_quantum": False, "post_quantum": False, "provider": "openssl/raw"},
    {"id": 0x0017, "name": "SecP256r1", "kind": "elliptic curve",
     "key_share_size": 65, "openssl_name": "prime256v1",
     "hybrid_post_quantum": False, "post_quantum": False, "provider": "openssl/raw"},
    {"id": 0x0018, "name": "SecP384r1", "kind": "elliptic curve",
     "key_share_size": 97, "openssl_name": "secp384r1",
     "hybrid_post_quantum": False, "post_quantum": False, "provider": "openssl/raw"},
    {"id": 0x0019, "name": "SecP521r1", "kind": "elliptic curve",
     "key_share_size": 133, "openssl_name": "secp521r1",
     "hybrid_post_quantum": False, "post_quantum": False, "provider": "openssl/raw"},
)

# ─── Signature schemes ─────────────────────────────────────────────────────
# Classical schemes plus post-quantum ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).

SIGNATURE_SCHEMES: Tuple[Dict, ...] = (
    # Post-quantum: ML-DSA (FIPS 204)
    {"id": 0x0904, "name": "MLDSA44", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0905, "name": "MLDSA65", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0906, "name": "MLDSA87", "kind": "post-quantum", "post_quantum": True},
    # Post-quantum: SLH-DSA (FIPS 205) — SHA2 variants
    {"id": 0x0911, "name": "SLHDSA_SHA2_128s", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0912, "name": "SLHDSA_SHA2_128f", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0913, "name": "SLHDSA_SHA2_192s", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0914, "name": "SLHDSA_SHA2_192f", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0915, "name": "SLHDSA_SHA2_256s", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0916, "name": "SLHDSA_SHA2_256f", "kind": "post-quantum", "post_quantum": True},
    # Post-quantum: SLH-DSA (FIPS 205) — SHAKE variants
    {"id": 0x0917, "name": "SLHDSA_SHAKE_128s", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0918, "name": "SLHDSA_SHAKE_128f", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x0919, "name": "SLHDSA_SHAKE_192s", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x091A, "name": "SLHDSA_SHAKE_192f", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x091B, "name": "SLHDSA_SHAKE_256s", "kind": "post-quantum", "post_quantum": True},
    {"id": 0x091C, "name": "SLHDSA_SHAKE_256f", "kind": "post-quantum", "post_quantum": True},
    # Classical schemes
    {"id": 0x0804, "name": "rsa_pss_rsae_sha256", "kind": "RSA-PSS", "post_quantum": False},
    {"id": 0x0805, "name": "rsa_pss_rsae_sha384", "kind": "RSA-PSS", "post_quantum": False},
    {"id": 0x0806, "name": "rsa_pss_rsae_sha512", "kind": "RSA-PSS", "post_quantum": False},
    {"id": 0x0807, "name": "ed25519", "kind": "EdDSA", "post_quantum": False},
    {"id": 0x0403, "name": "ecdsa_secp256r1_sha256", "kind": "ECDSA", "post_quantum": False},
    {"id": 0x0503, "name": "ecdsa_secp384r1_sha384", "kind": "ECDSA", "post_quantum": False},
    {"id": 0x0603, "name": "ecdsa_secp521r1_sha512", "kind": "ECDSA", "post_quantum": False},
    {"id": 0x0401, "name": "rsa_pkcs1_sha256", "kind": "RSA-PKCS1", "post_quantum": False},
    {"id": 0x0501, "name": "rsa_pkcs1_sha384", "kind": "RSA-PKCS1", "post_quantum": False},
    {"id": 0x0601, "name": "rsa_pkcs1_sha512", "kind": "RSA-PKCS1", "post_quantum": False},
    {"id": 0x0201, "name": "rsa_pkcs1_sha1", "kind": "RSA-PKCS1", "post_quantum": False},
    {"id": 0x0203, "name": "ecdsa_sha1", "kind": "ECDSA", "post_quantum": False},
)

HELLO_RETRY_REQUEST_RANDOM = bytes.fromhex(
    "cf21ad74e59a6111be1d8c021e65b891"
    "c2a211167abb8c5e079e09e2c8a8339c"
)

ALERT_NAMES = {
    0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac",
    21: "decryption_failed", 22: "record_overflow", 40: "handshake_failure",
    42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
    45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter",
    48: "unknown_ca", 49: "access_denied", 50: "decode_error", 51: "decrypt_error",
    70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
    86: "inappropriate_fallback", 90: "user_canceled", 109: "missing_extension",
    110: "unsupported_extension", 112: "unrecognized_name", 116: "certificate_required",
}


@dataclass
class TLSOptions:
    address: str
    server_name: str = ""
    timeout: float = 5.0
    verify_certificate: bool = False
    versions: Sequence[int] = (TLS10, TLS11, TLS12, TLS13)
    include_insecure: bool = True
    probe_tls13_ciphers: bool = True
    probe_groups: bool = True
    include_all_groups: bool = False


def _hex16(value: int) -> str:
    return f"0x{value:04x}"


def supported_versions() -> List[int]:
    return [TLS10, TLS11, TLS12, TLS13]


def parse_versions(raw: str) -> List[int]:
    if not raw or raw.strip().lower() == "all":
        return supported_versions()
    aliases = {
        "1": TLS10, "tls1": TLS10, "tls10": TLS10, "tls1.0": TLS10,
        "tlsv1": TLS10, "tlsv10": TLS10, "tlsv1.0": TLS10,
        "11": TLS11, "1.1": TLS11, "tls11": TLS11, "tls1.1": TLS11,
        "tlsv11": TLS11, "tlsv1.1": TLS11,
        "12": TLS12, "1.2": TLS12, "tls12": TLS12, "tls1.2": TLS12,
        "tlsv12": TLS12, "tlsv1.2": TLS12,
        "13": TLS13, "1.3": TLS13, "tls13": TLS13, "tls1.3": TLS13,
        "tlsv13": TLS13, "tlsv1.3": TLS13,
    }
    versions = []
    for part in raw.split(","):
        normalized = part.strip().lower().replace("_", "").replace("-", "").replace(" ", "")
        if normalized not in aliases:
            raise ValueError(f"unknown TLS version '{normalized}'")
        version = aliases[normalized]
        if version not in versions:
            versions.append(version)
    return versions


def normalize_target(raw: str, default_port: int = 443) -> Tuple[str, str]:
    raw = raw.strip()
    if not raw:
        raise ValueError("target is required")

    if "://" in raw:
        parsed = urllib.parse.urlsplit(raw)
        host = parsed.hostname or ""
        try:
            port = parsed.port or default_port
        except ValueError as error:
            raise ValueError(str(error)) from error
    elif raw.startswith("["):
        closing = raw.find("]")
        if closing < 0:
            raise ValueError("invalid bracketed IPv6 target")
        host = raw[1:closing]
        remainder = raw[closing + 1:]
        try:
            port = int(remainder[1:]) if remainder.startswith(":") else default_port
        except ValueError:
            raise ValueError(f"invalid port in target '{raw}'")
    elif raw.count(":") == 1:
        host, port_text = raw.rsplit(":", 1)
        try:
            port = int(port_text) if port_text else default_port
        except ValueError:
            raise ValueError(f"invalid port in target '{raw}'")
    else:
        host, port = raw, default_port

    host = host.strip("[]").rstrip(".")
    if not host:
        raise ValueError("target host is empty")
    if not 1 <= int(port) <= 65535:
        raise ValueError(f"invalid port {port}")
    try:
        ipaddress.ip_address(host)
        server_name = ""
    except ValueError:
        server_name = host
    address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return address, server_name


def _split_address(address: str) -> Tuple[str, int]:
    parsed = urllib.parse.urlsplit("//" + address)
    if not parsed.hostname or parsed.port is None:
        raise ValueError(f"invalid TLS address '{address}'")
    return parsed.hostname, parsed.port


def _version_info(version: int) -> Dict:
    availability = {
        TLS10: getattr(ssl, "HAS_TLSv1", False),
        TLS11: getattr(ssl, "HAS_TLSv1_1", False),
        TLS12: getattr(ssl, "HAS_TLSv1_2", False),
        TLS13: getattr(ssl, "HAS_TLSv1_3", False),
    }
    return {
        "id": version,
        "hex": _hex16(version),
        "name": VERSION_NAMES[version],
        "available": availability[version],
    }


def _is_insecure_cipher(cipher: Dict) -> bool:
    name = cipher["name"].upper()
    weak_markers = ("NULL", "EXPORT", "RC4", "3DES", "DES-CBC", "ANON", "MD5")
    return int(cipher.get("strength_bits") or 0) < 128 or any(marker in name for marker in weak_markers)


def _legacy_cipher_catalog(include_insecure: bool) -> List[Dict]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ciphers = []
    seen = set()
    for cipher in context.get_ciphers():
        cipher_id = int(cipher["id"]) & 0xFFFF
        if cipher_id in {item[0] for item in TLS13_CIPHERS} or cipher_id in seen:
            continue
        seen.add(cipher_id)
        insecure = _is_insecure_cipher(cipher)
        if insecure and not include_insecure:
            continue
        description = cipher.get("description", "")
        versions = ["TLS 1.2"] if " TLSv1.2 " in description else ["TLS 1.0", "TLS 1.1", "TLS 1.2"]
        ciphers.append({
            "id": cipher_id,
            "hex": _hex16(cipher_id),
            "name": cipher["name"],
            "insecure": insecure,
            "supported_versions": versions,
        })
    return sorted(ciphers, key=lambda item: item["id"])


def _tls13_cipher_catalog() -> List[Dict]:
    return [
        {"id": cipher_id, "hex": _hex16(cipher_id), "name": name, "insecure": False, "supported_versions": ["TLS 1.3"]}
        for cipher_id, name in TLS13_CIPHERS
    ]


# ─── X25519 key generation (RFC 7748) ──────────────────────────────────────

_X25519_PRIME = 2**255 - 19
_X25519_A24 = 121665


def _x25519(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """Compute X25519 scalar multiplication per RFC 7748."""
    k = int.from_bytes(scalar_bytes, "little")
    k &= (1 << 254) - 8
    k |= 1 << 254

    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)

    x1 = u
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = k_t

        a = (x2 + z2) % _X25519_PRIME
        aa = (a * a) % _X25519_PRIME
        b = (x2 - z2) % _X25519_PRIME
        bb = (b * b) % _X25519_PRIME
        e = (aa - bb) % _X25519_PRIME
        c = (x3 + z3) % _X25519_PRIME
        d = (x3 - z3) % _X25519_PRIME
        da = (d * a) % _X25519_PRIME
        cb = (c * b) % _X25519_PRIME
        x3 = ((da + cb) ** 2) % _X25519_PRIME
        z3 = (x1 * ((da - cb) ** 2)) % _X25519_PRIME
        x2 = (aa * bb) % _X25519_PRIME
        z2 = (e * (aa + _X25519_A24 * e)) % _X25519_PRIME

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    result = (x2 * pow(z2, _X25519_PRIME - 2, _X25519_PRIME)) % _X25519_PRIME
    return result.to_bytes(32, "little")


def _generate_x25519_key_share() -> bytes:
    """Generate a valid X25519 public key share."""
    private_key = os.urandom(32)
    base_point = bytes([9] + [0] * 31)
    return _x25519(private_key, base_point)


def _generate_classical_key_share(group_id: int, size: int) -> bytes:
    """Generate a key share for a classical ECDH group.

    For NIST curves, generates an uncompressed point with a random x-coordinate.
    The point may not be on the curve, but the server responds to ClientHello
    before validating the key share during key derivation.
    """
    if group_id == 0x001D:  # X25519
        return _generate_x25519_key_share()
    # NIST curves: uncompressed point format 0x04 || X || Y
    # Generate random bytes; first byte is the uncompressed point marker.
    share = bytearray(os.urandom(size))
    share[0] = 0x04
    return bytes(share)


def _generate_key_share(group: Dict) -> bytes:
    """Generate a key share of the correct size for any known group.

    For X25519, generates a cryptographically valid public key.
    For classical NIST curves, generates an uncompressed-point-shaped share.
    For PQC and hybrid groups, generates random bytes of the correct length.
    The server responds with ServerHello before validating key share content,
    so correct length is sufficient for ServerHello-level probing.
    """
    group_id = group["id"]
    size = group["key_share_size"]

    if group_id == 0x001D:  # X25519
        return _generate_x25519_key_share()

    if group["kind"] == "elliptic curve":
        return _generate_classical_key_share(group_id, size)

    # PQC and hybrid groups: random bytes of correct length.
    # A real ML-KEM/Kyber public key has internal structure that we cannot
    # generate without a PQC library. Most TLS servers respond to ClientHello
    # before validating the key share, so this is sufficient for detection.
    return os.urandom(size)


# ─── Group availability and info ───────────────────────────────────────────


def _group_available_via_openssl(group: Dict) -> bool:
    """Check if the local SSL library supports this group natively."""
    openssl_name = group.get("openssl_name")
    if not openssl_name:
        return False
    if not getattr(ssl, "HAS_TLSv1_3", False):
        return False
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.set_ecdh_curve(openssl_name)
        return True
    except (AttributeError, NotImplementedError, ValueError, ssl.SSLError):
        return False


def known_groups() -> List[Dict]:
    return [
        {
            "id": group["id"],
            "hex": _hex16(group["id"]),
            "name": group["name"],
            "kind": group["kind"],
            "hybrid_post_quantum": group["hybrid_post_quantum"],
            "post_quantum": group["post_quantum"],
            "key_share_size": group["key_share_size"],
            "provider": group["provider"],
            "available": _group_available_via_openssl(group),
        }
        for group in KNOWN_GROUPS
    ]


def known_signature_schemes() -> List[Dict]:
    return [
        {
            "id": scheme["id"],
            "hex": _hex16(scheme["id"]),
            "name": scheme["name"],
            "kind": scheme["kind"],
            "post_quantum": scheme["post_quantum"],
        }
        for scheme in SIGNATURE_SCHEMES
    ]


def local_capabilities(include_insecure: bool = True) -> Dict:
    versions = [_version_info(version) for version in supported_versions()]
    ciphers = _legacy_cipher_catalog(include_insecure) + _tls13_cipher_catalog()
    return {
        "runtime": f"Python {sys.version.split()[0]} / {ssl.OPENSSL_VERSION}",
        "versions": versions,
        "ciphers": sorted(ciphers, key=lambda item: item["id"]),
        "key_exchange_groups": known_groups(),
        "signature_schemes": known_signature_schemes(),
        "notes": [
            "TLS 1.3 cipher suites are probed with raw ClientHello messages because Python SSLContext cannot configure them individually.",
            "Groups natively supported by the local SSL library are probed with complete TLS handshakes.",
            "Groups not supported by the local SSL library (including all post-quantum groups on older OpenSSL/LibreSSL) are probed with raw TLS 1.3 ClientHello messages.",
            "X25519 key shares are generated with a pure-Python RFC 7748 implementation. PQC key shares use random bytes of the correct length; servers respond to ClientHello before validating key share content.",
            "Post-quantum groups include standardized ML-KEM hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), pure ML-KEM (MLKEM512/768/1024), and legacy draft Kyber hybrids.",
            "Post-quantum signature schemes advertised include ML-DSA (FIPS 204) and SLH-DSA (FIPS 205).",
        ],
    }


# ─── SSL context helpers ───────────────────────────────────────────────────


def _ssl_version(version: int):
    mapping = {
        TLS10: ssl.TLSVersion.TLSv1,
        TLS11: ssl.TLSVersion.TLSv1_1,
        TLS12: ssl.TLSVersion.TLSv1_2,
        TLS13: ssl.TLSVersion.TLSv1_3,
    }
    return mapping[version]


def _tls_context(options: TLSOptions, version: int) -> ssl.SSLContext:
    if options.verify_certificate:
        context = ssl.create_default_context()
        context.check_hostname = bool(options.server_name)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    selected = _ssl_version(version)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = selected
        context.maximum_version = selected
    return context


def _handshake(options: TLSOptions, context: ssl.SSLContext) -> Tuple[str, str]:
    host, port = _split_address(options.address)
    server_hostname = options.server_name or None
    with socket.create_connection((host, port), timeout=options.timeout) as connection:
        connection.settimeout(options.timeout)
        with context.wrap_socket(connection, server_hostname=server_hostname) as tls_socket:
            selected = tls_socket.cipher()
            return tls_socket.version() or "", selected[0] if selected else ""


def _probe_legacy_cipher(options: TLSOptions, version: int, cipher: Dict) -> Dict:
    result = {
        "id": cipher["id"], "hex": cipher["hex"], "name": cipher["name"],
        "insecure": cipher["insecure"], "supported": False, "probe": "full-handshake",
    }
    try:
        context = _tls_context(options, version)
        try:
            context.set_ciphers(cipher["name"] + ":@SECLEVEL=0")
        except ssl.SSLError:
            context.set_ciphers(cipher["name"])
        negotiated_version, negotiated_cipher = _handshake(options, context)
        result["supported"] = (
            negotiated_version == SSL_VERSION_NAMES[version]
            and negotiated_cipher == cipher["name"]
        )
    except Exception as error:
        result["error"] = str(error)
    return result


# ─── Raw TLS 1.3 ClientHello construction ──────────────────────────────────


def _u16(value: int) -> bytes:
    return struct.pack("!H", value)


def _u24(value: int) -> bytes:
    return bytes(((value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF))


def _extension(extension_type: int, value: bytes) -> bytes:
    return _u16(extension_type) + _u16(len(value)) + value


def _sni_name(server_name: str) -> str:
    name = server_name.strip().rstrip(".")
    if not name:
        return ""
    try:
        ipaddress.ip_address(name)
        return ""
    except ValueError:
        return name


def _build_tls13_client_hello(
    server_name: str,
    ciphers: Sequence[int],
    groups: Sequence[Dict],
) -> bytes:
    """Build a raw TLS 1.3 ClientHello offering specific ciphers and groups.

    Each group entry must have 'id' and 'key_share_size' keys. Key shares are
    generated with _generate_key_share(). The ClientHello advertises all known
    signature schemes including post-quantum ML-DSA and SLH-DSA.
    """
    extensions = b""

    # SNI (extension 0)
    sni = _sni_name(server_name)
    if sni:
        encoded_name = sni.encode("idna")
        name = b"\x00" + _u16(len(encoded_name)) + encoded_name
        extensions += _extension(0, _u16(len(name)) + name)

    # supported_groups (extension 10)
    group_ids = b"".join(_u16(group["id"]) for group in groups)
    extensions += _extension(10, _u16(len(group_ids)) + group_ids)

    # ec_point_formats (extension 11)
    extensions += _extension(11, b"\x01\x00")

    # signature_algorithms (extension 13) — includes PQC schemes
    sig_ids = b"".join(_u16(scheme["id"]) for scheme in SIGNATURE_SCHEMES)
    extensions += _extension(13, _u16(len(sig_ids)) + sig_ids)

    # supported_versions (extension 43) — TLS 1.3 only
    extensions += _extension(43, b"\x02\x03\x04")

    # psk_key_exchange_modes (extension 45)
    extensions += _extension(45, b"\x01\x01")

    # key_share (extension 51)
    shares = b""
    for group in groups:
        share = _generate_key_share(group)
        shares += _u16(group["id"]) + _u16(len(share)) + share
    extensions += _extension(51, _u16(len(shares)) + shares)

    # Cipher suites
    cipher_bytes = b"".join(_u16(cipher) for cipher in ciphers)

    session_id = os.urandom(32)
    body = (
        _u16(TLS12) + os.urandom(32) + bytes((len(session_id),)) + session_id
        + _u16(len(cipher_bytes)) + cipher_bytes
        + b"\x01\x00"  # compression: null
        + _u16(len(extensions)) + extensions
    )
    handshake = b"\x01" + _u24(len(body)) + body
    return b"\x16" + _u16(TLS10) + _u16(len(handshake)) + handshake


def _recv_exact(connection: socket.socket, length: int) -> bytes:
    chunks = []
    remaining = length
    while remaining:
        chunk = connection.recv(remaining)
        if not chunk:
            raise EOFError("unexpected EOF")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _raw_tls13_probe(
    options: TLSOptions,
    ciphers: Sequence[int],
    groups: Sequence[Dict],
) -> Dict:
    """Send a raw TLS 1.3 ClientHello and parse the ServerHello response."""
    host, port = _split_address(options.address)
    client_hello = _build_tls13_client_hello(options.server_name, ciphers, groups)
    with socket.create_connection((host, port), timeout=options.timeout) as connection:
        connection.settimeout(options.timeout)
        connection.sendall(client_hello)
        handshake = b""
        while len(handshake) < 4 or len(handshake) < 4 + int.from_bytes(handshake[1:4], "big"):
            header = _recv_exact(connection, 5)
            payload = _recv_exact(connection, int.from_bytes(header[3:5], "big"))
            if header[0] == 22:  # handshake
                handshake += payload
            elif header[0] == 21:  # alert
                alert_id = payload[1] if len(payload) > 1 else -1
                return {"alert": "TLS alert: " + ALERT_NAMES.get(alert_id, f"alert_{alert_id}")}
        if handshake[0] != 2:  # ServerHello
            raise ValueError(f"expected ServerHello, got handshake type {handshake[0]}")
        length = int.from_bytes(handshake[1:4], "big")
        return _parse_server_hello(handshake[4:4 + length])


def _parse_server_hello(data: bytes) -> Dict:
    """Parse a TLS 1.3 ServerHello with explicit bounds checking.

    Every field access is validated against the remaining data length,
    matching the defensive parsing in the Go implementation.
    """
    # Minimum: version(2) + random(32) + session_id_len(1) = 35 bytes
    if len(data) < 35:
        raise EOFError("unexpected EOF")

    position = 0
    legacy_version = int.from_bytes(data[position:position + 2], "big")
    position += 2

    random_bytes = data[position:position + 32]
    position += 32
    hello_retry = random_bytes == HELLO_RETRY_REQUEST_RANDOM

    # session_id length — bounds check before read
    if position >= len(data):
        raise EOFError("unexpected EOF")
    session_length = data[position]
    position += 1

    # session_id + cipher(2) + compression(1) + extensions_len(2) = session_length + 5
    if len(data) < position + session_length + 5:
        raise EOFError("unexpected EOF")
    position += session_length

    cipher = int.from_bytes(data[position:position + 2], "big")
    position += 2
    position += 1  # compression method (null)

    extensions_length = int.from_bytes(data[position:position + 2], "big")
    position += 2

    end = position + extensions_length
    if len(data) < end:
        raise EOFError("unexpected EOF")

    result = {
        "version": legacy_version,
        "cipher_suite": cipher,
        "hello_retry_request": hello_retry,
        "group": 0,
    }

    while position < end:
        # Each extension header is 4 bytes: type(2) + length(2)
        if end - position < 4:
            raise EOFError("unexpected EOF in extension header")
        extension_type = int.from_bytes(data[position:position + 2], "big")
        extension_length = int.from_bytes(data[position + 2:position + 4], "big")
        position += 4

        if end - position < extension_length:
            raise EOFError("unexpected EOF in extension data")
        extension = data[position:position + extension_length]
        position += extension_length

        if extension_type == 43 and len(extension) == 2:
            result["version"] = int.from_bytes(extension, "big")
        elif extension_type == 51:
            if hello_retry and len(extension) == 2:
                result["group"] = int.from_bytes(extension, "big")
            elif not hello_retry and len(extension) >= 4:
                result["group"] = int.from_bytes(extension[:2], "big")

    return result


# ─── TLS 1.3 probes ────────────────────────────────────────────────────────


def _probe_tls13_cipher(options: TLSOptions, cipher: Dict) -> Dict:
    result = {
        "id": cipher["id"], "hex": cipher["hex"], "name": cipher["name"],
        "insecure": False, "supported": False, "probe": "raw-clienthello",
    }
    try:
        # Offer one TLS 1.3 cipher with a broad set of key shares
        default_groups = [g for g in KNOWN_GROUPS if g["id"] in (0x001D, 0x0017, 0x0018, 0x0019, 0x11EC)]
        raw = _raw_tls13_probe(options, [cipher["id"]], default_groups)
        if raw.get("alert"):
            result["error"] = raw["alert"]
        elif raw.get("version") == TLS13 and raw.get("cipher_suite") == cipher["id"]:
            result["supported"] = True
            if raw.get("group"):
                result["key_exchange_group"] = _group_name(raw["group"])
            if raw.get("hello_retry_request"):
                result["notes"] = ["server answered with HelloRetryRequest"]
        else:
            result["error"] = "server did not select offered TLS 1.3 cipher"
    except Exception as error:
        result["error"] = str(error)
    return result


def _probe_tls13_group_openssl(options: TLSOptions, group: Dict) -> Dict:
    """Probe a group using a full handshake via the local SSL library."""
    result = {
        "id": group["id"], "hex": _hex16(group["id"]), "name": group["name"],
        "kind": group["kind"], "hybrid_post_quantum": group["hybrid_post_quantum"],
        "post_quantum": group["post_quantum"], "supported": False,
        "probe": "full-handshake",
    }
    try:
        context = _tls_context(options, TLS13)
        curve_name = group.get("openssl_name") or group["name"]
        context.set_ecdh_curve(curve_name)
        negotiated_version, negotiated_cipher = _handshake(options, context)
        if negotiated_version == "TLSv1.3":
            result["supported"] = True
            result["cipher"] = negotiated_cipher
    except Exception as error:
        result["error"] = str(error)
    return result


def _probe_tls13_group_raw(options: TLSOptions, group: Dict) -> Dict:
    """Probe a group using a raw TLS 1.3 ClientHello with a single key share."""
    result = {
        "id": group["id"], "hex": _hex16(group["id"]), "name": group["name"],
        "kind": group["kind"], "hybrid_post_quantum": group["hybrid_post_quantum"],
        "post_quantum": group["post_quantum"], "supported": False,
        "probe": "raw-clienthello",
    }
    try:
        raw = _raw_tls13_probe(options, [c[0] for c in TLS13_CIPHERS], [group])
        if raw.get("alert"):
            result["error"] = raw["alert"]
        elif raw.get("hello_retry_request"):
            result["error"] = "server answered with HelloRetryRequest"
        elif raw.get("version") == TLS13 and raw.get("group") == group["id"]:
            result["supported"] = True
            result["cipher"] = _cipher_name(raw.get("cipher_suite", 0))
        else:
            result["error"] = "server did not select offered group"
    except Exception as error:
        result["error"] = str(error)
    return result


def _probe_tls13_group(options: TLSOptions, group: Dict) -> Dict:
    """Probe a TLS 1.3 group, preferring full handshake when available."""
    if _group_available_via_openssl(group):
        return _probe_tls13_group_openssl(options, group)
    return _probe_tls13_group_raw(options, group)


def _group_name(group_id: int) -> str:
    for group in KNOWN_GROUPS:
        if group["id"] == group_id:
            return group["name"]
    return _hex16(group_id)


def _cipher_name(cipher_id: int) -> str:
    for cid, name in TLS13_CIPHERS:
        if cid == cipher_id:
            return name
    return _hex16(cipher_id)


# ─── Scan orchestration ────────────────────────────────────────────────────


def scan(options: TLSOptions) -> Dict:
    if not options.address:
        raise ValueError("address is required")
    if options.timeout <= 0:
        options.timeout = 5.0
    versions = list(options.versions) or supported_versions()
    report = {
        "target": {
            "address": options.address,
            "server_name": options.server_name,
            "verify_certificate": options.verify_certificate,
            "timeout": f"{options.timeout:g}s",
        },
        "local": local_capabilities(options.include_insecure),
        "scans": [],
        "notes": [
            "Legacy TLS cipher probes use complete TLS handshakes with one offered cipher suite at a time.",
            "TLS 1.3 cipher probes use a raw ClientHello with one offered TLS 1.3 cipher suite, then stop after ServerHello or HelloRetryRequest.",
            "TLS 1.3 key-exchange groups natively supported by the local SSL library are probed with complete handshakes; all other groups use raw ClientHello probes.",
            "Post-quantum groups (ML-KEM, hybrid ML-KEM, draft Kyber) are probed with raw ClientHello key shares of the correct length.",
        ],
    }
    legacy_ciphers = _legacy_cipher_catalog(options.include_insecure)
    tls13_ciphers = _tls13_cipher_catalog()
    for version in versions:
        version_scan = {**_version_info(version), "supported": False}
        if version == TLS13:
            ciphers = []
            groups = []
            if options.probe_tls13_ciphers:
                ciphers = [_probe_tls13_cipher(options, cipher) for cipher in tls13_ciphers]
            if options.probe_groups:
                groups = [_probe_tls13_group(options, group) for group in KNOWN_GROUPS]
            if ciphers:
                version_scan["ciphers"] = ciphers
            visible_groups = groups if options.include_all_groups else [
                group for group in groups if group["supported"]
            ]
            if visible_groups:
                version_scan["key_exchange_groups"] = visible_groups
            version_scan["supported"] = any(item["supported"] for item in ciphers + groups)
            errors = [item.get("error") for item in ciphers + groups if item.get("error")]
        else:
            candidates = [cipher for cipher in legacy_ciphers if VERSION_NAMES[version] in cipher["supported_versions"]]
            ciphers = [_probe_legacy_cipher(options, version, cipher) for cipher in candidates]
            version_scan["ciphers"] = ciphers
            version_scan["supported"] = any(item["supported"] for item in ciphers)
            errors = [item.get("error") for item in ciphers if item.get("error")]
        if not version_scan["supported"] and errors:
            version_scan["error"] = errors[0]
        report["scans"].append(version_scan)
    return report


# ─── Output formatting ─────────────────────────────────────────────────────


def format_local(local: Dict) -> str:
    lines = [f"Python TLS capabilities ({local['runtime']})", "", "TLS versions"]
    for version in local["versions"]:
        tag = "" if version["available"] else " [unavailable in linked TLS library]"
        lines.append(f"  {version['name']} ({version['hex']}){tag}")
    lines.extend(("", "Key exchange groups"))
    for group in local["key_exchange_groups"]:
        tags = []
        if group["hybrid_post_quantum"]:
            tags.append("hybrid post-quantum")
        elif group["post_quantum"]:
            tags.append("post-quantum")
        if not group["available"]:
            tags.append("raw ClientHello probe only")
        tag = f" [{'; '.join(tags)}]" if tags else ""
        lines.append(f"  {group['name']} ({group['hex']}) - {group['kind']}{tag}")
    if local.get("signature_schemes"):
        lines.extend(("", "Signature schemes"))
        for scheme in local["signature_schemes"]:
            tag = " [post-quantum]" if scheme["post_quantum"] else ""
            lines.append(f"  {scheme['name']} ({scheme['hex']}) - {scheme['kind']}{tag}")
    lines.extend(("", "Cipher suites"))
    for cipher in local["ciphers"]:
        status = "insecure" if cipher["insecure"] else "secure"
        lines.append(f"  {cipher['name']} ({cipher['hex']}) - {status} - {', '.join(cipher['supported_versions'])}")
    lines.extend(("", "Notes"))
    lines.extend(f"  - {note}" for note in local["notes"])
    return "\n".join(lines) + "\n"


def format_report(report: Dict) -> str:
    target = report["target"]
    lines = [f"TLS enumeration for {target['address']}"]
    if target.get("server_name"):
        lines.append(f"SNI: {target['server_name']}")
    lines.extend((
        f"Certificate verification: {str(target['verify_certificate']).lower()}",
        f"Timeout per probe: {target['timeout']}",
    ))
    for version in report["scans"]:
        status = "supported" if version["supported"] else "not supported"
        summary = f"\n{version['name']} ({version['hex']}): {status}"
        if not version["supported"] and version.get("error"):
            summary += " - " + version["error"]
        lines.append(summary)
        if version.get("ciphers"):
            lines.append("  Cipher suites")
            for cipher in version["ciphers"]:
                if cipher["supported"]:
                    group = f" via {cipher['key_exchange_group']}" if cipher.get("key_exchange_group") else ""
                    tag = " [insecure]" if cipher["insecure"] else ""
                    lines.append(f"    + {cipher['name']} ({cipher['hex']}){group}{tag}")
        if version.get("key_exchange_groups"):
            lines.append("  TLS 1.3 key exchange groups")
            for group in version["key_exchange_groups"]:
                marker = "+" if group["supported"] else "-"
                tags = []
                if group["hybrid_post_quantum"]:
                    tags.append("hybrid PQ")
                elif group["post_quantum"]:
                    tags.append("PQ")
                tag = f" [{'; '.join(tags)}]" if tags else ""
                probe_tag = f" ({group.get('probe', 'unknown')})" if group.get("probe") else ""
                detail = group.get("cipher") if group["supported"] else group.get("error")
                suffix = f" - {detail}" if detail else ""
                lines.append(f"    {marker} {group['name']} ({group['hex']}){tag}{probe_tag}{suffix}")
    lines.extend(("", "Notes"))
    lines.extend(f"  - {note}" for note in report["notes"])
    return "\n".join(lines) + "\n"


def to_json(value: Dict) -> str:
    return json.dumps(value, indent=2) + "\n"
