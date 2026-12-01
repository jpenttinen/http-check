"""TLS protocol, cipher-suite, and key-exchange group enumeration."""

import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import urllib.parse
import warnings
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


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

KNOWN_GROUPS = (
    {"id": 0x11EC, "name": "X25519MLKEM768", "kind": "hybrid post-quantum", "hybrid_post_quantum": True, "post_quantum": False},
    {"id": 0x001D, "name": "X25519", "kind": "elliptic curve", "hybrid_post_quantum": False, "post_quantum": False},
    {"id": 0x0017, "name": "CurveP256", "openssl_name": "prime256v1", "kind": "elliptic curve", "hybrid_post_quantum": False, "post_quantum": False},
    {"id": 0x0018, "name": "CurveP384", "openssl_name": "secp384r1", "kind": "elliptic curve", "hybrid_post_quantum": False, "post_quantum": False},
    {"id": 0x0019, "name": "CurveP521", "openssl_name": "secp521r1", "kind": "elliptic curve", "hybrid_post_quantum": False, "post_quantum": False},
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
        port = int(remainder[1:]) if remainder.startswith(":") else default_port
    elif raw.count(":") == 1:
        host, port_text = raw.rsplit(":", 1)
        port = int(port_text) if port_text else default_port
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


def known_groups() -> List[Dict]:
    return [
        {
            "id": group["id"], "hex": _hex16(group["id"]), "name": group["name"],
            "kind": group["kind"], "hybrid_post_quantum": group["hybrid_post_quantum"],
            "post_quantum": group["post_quantum"], "available": _group_available(group),
        }
        for group in KNOWN_GROUPS
    ]


def _group_available(group: Dict) -> bool:
    if not getattr(ssl, "HAS_TLSv1_3", False):
        return False
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.set_ecdh_curve(group.get("openssl_name", group["name"]))
        return True
    except (AttributeError, NotImplementedError, ValueError, ssl.SSLError):
        return False


def local_capabilities(include_insecure: bool = True) -> Dict:
    versions = [_version_info(version) for version in supported_versions()]
    ciphers = _legacy_cipher_catalog(include_insecure) + _tls13_cipher_catalog()
    return {
        "runtime": f"Python {sys.version.split()[0]} / {ssl.OPENSSL_VERSION}",
        "versions": versions,
        "ciphers": sorted(ciphers, key=lambda item: item["id"]),
        "key_exchange_groups": known_groups(),
        "notes": [
            "TLS 1.3 cipher suites are probed with raw ClientHello messages because Python SSLContext cannot configure them individually.",
            "Classical and hybrid TLS 1.3 groups are probed with one SSLContext ECDH curve at a time when the linked TLS library exposes that group.",
            "X25519MLKEM768 availability depends on the TLS library used by this Python runtime.",
        ],
    }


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


def _probe_tls13_cipher(options: TLSOptions, cipher: Dict) -> Dict:
    result = {
        "id": cipher["id"], "hex": cipher["hex"], "name": cipher["name"],
        "insecure": False, "supported": False, "probe": "raw-clienthello",
    }
    try:
        raw = _raw_tls13_cipher_probe(options, cipher["id"])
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


def _probe_tls13_group(options: TLSOptions, group: Dict) -> Dict:
    result = {
        "id": group["id"], "hex": _hex16(group["id"]), "name": group["name"],
        "kind": group["kind"], "hybrid_post_quantum": group["hybrid_post_quantum"],
        "post_quantum": group["post_quantum"], "supported": False,
    }
    try:
        context = _tls_context(options, TLS13)
        curve_name = group.get("openssl_name", group["name"])
        context.set_ecdh_curve(curve_name)
        negotiated_version, negotiated_cipher = _handshake(options, context)
        if negotiated_version == "TLSv1.3":
            result["supported"] = True
            result["cipher"] = negotiated_cipher
    except Exception as error:
        result["error"] = str(error)
    return result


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
            "TLS 1.3 key-exchange group probes use complete Python SSL handshakes with one ECDH curve configured at a time.",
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


def _build_tls13_client_hello(server_name: str, cipher: int) -> bytes:
    extensions = b""
    sni = _sni_name(server_name)
    if sni:
        encoded_name = sni.encode("idna")
        name = b"\x00" + _u16(len(encoded_name)) + encoded_name
        extensions += _extension(0, _u16(len(name)) + name)
    groups = (0x001D, 0x0017, 0x0018, 0x0019)
    extensions += _extension(10, _u16(len(groups) * 2) + b"".join(_u16(group) for group in groups))
    extensions += _extension(11, b"\x01\x00")
    signatures = (0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603, 0x0201, 0x0203)
    extensions += _extension(13, _u16(len(signatures) * 2) + b"".join(_u16(item) for item in signatures))
    extensions += _extension(43, b"\x02\x03\x04")
    extensions += _extension(45, b"\x01\x01")
    x25519_share = os.urandom(32)
    share = _u16(0x001D) + _u16(len(x25519_share)) + x25519_share
    extensions += _extension(51, _u16(len(share)) + share)

    session_id = os.urandom(32)
    body = (
        _u16(TLS12) + os.urandom(32) + bytes((len(session_id),)) + session_id
        + _u16(2) + _u16(cipher) + b"\x01\x00" + _u16(len(extensions)) + extensions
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


def _raw_tls13_cipher_probe(options: TLSOptions, cipher: int) -> Dict:
    host, port = _split_address(options.address)
    client_hello = _build_tls13_client_hello(options.server_name, cipher)
    with socket.create_connection((host, port), timeout=options.timeout) as connection:
        connection.settimeout(options.timeout)
        connection.sendall(client_hello)
        handshake = b""
        while len(handshake) < 4 or len(handshake) < 4 + int.from_bytes(handshake[1:4], "big"):
            header = _recv_exact(connection, 5)
            payload = _recv_exact(connection, int.from_bytes(header[3:5], "big"))
            if header[0] == 22:
                handshake += payload
            elif header[0] == 21:
                alert_id = payload[1] if len(payload) > 1 else -1
                return {"alert": "TLS alert: " + ALERT_NAMES.get(alert_id, f"alert_{alert_id}")}
        if handshake[0] != 2:
            raise ValueError(f"expected ServerHello, got handshake type {handshake[0]}")
        length = int.from_bytes(handshake[1:4], "big")
        return _parse_server_hello(handshake[4:4 + length])


def _parse_server_hello(data: bytes) -> Dict:
    if len(data) < 38:
        raise EOFError("unexpected EOF")
    position = 0
    legacy_version = int.from_bytes(data[position:position + 2], "big")
    position += 2
    random_bytes = data[position:position + 32]
    position += 32
    hello_retry = random_bytes == HELLO_RETRY_REQUEST_RANDOM
    session_length = data[position]
    position += 1 + session_length
    if len(data) < position + 5:
        raise EOFError("unexpected EOF")
    cipher = int.from_bytes(data[position:position + 2], "big")
    position += 3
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
        extension_type = int.from_bytes(data[position:position + 2], "big")
        extension_length = int.from_bytes(data[position + 2:position + 4], "big")
        position += 4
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


def _group_name(group_id: int) -> str:
    for group in KNOWN_GROUPS:
        if group["id"] == group_id:
            return group["name"]
    return _hex16(group_id)


def format_local(local: Dict) -> str:
    lines = [f"Python TLS capabilities ({local['runtime']})", "", "TLS versions"]
    for version in local["versions"]:
        tag = "" if version["available"] else " [unavailable in linked TLS library]"
        lines.append(f"  {version['name']} ({version['hex']}){tag}")
    lines.extend(("", "Key exchange groups"))
    for group in local["key_exchange_groups"]:
        tag = " [hybrid post-quantum]" if group["hybrid_post_quantum"] else ""
        if not group["available"]:
            tag += " [unavailable in linked TLS library]"
        lines.append(f"  {group['name']} ({group['hex']}) - {group['kind']}{tag}")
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
                tag = " [hybrid post-quantum]" if group["hybrid_post_quantum"] else ""
                detail = group.get("cipher") if group["supported"] else group.get("error")
                suffix = f" - {detail}" if detail else ""
                lines.append(f"    {marker} {group['name']} ({group['hex']}){tag}{suffix}")
    lines.extend(("", "Notes"))
    lines.extend(f"  - {note}" for note in report["notes"])
    return "\n".join(lines) + "\n"


def to_json(value: Dict) -> str:
    return json.dumps(value, indent=2) + "\n"
