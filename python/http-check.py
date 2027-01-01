#!/usr/bin/env python3
"""
OWASP HTTP Security Header Checker
Checks web service HTTP security headers against current OWASP recommendations.
Supports both HTTP and HTTPS.
"""

import argparse
import json
import requests
import sys
import urllib.parse
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import tls_enumerator

ValidationResult = Tuple[str, str]

# ──────────────────────────── Terminal Colors ────────────────────────────

class Colors:
    RESET  = "\033[0m"
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    GRAY   = "\033[90m"


def supports_color() -> bool:
    """Check if terminal supports color output."""
    if sys.platform == "win32":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            return kernel32.GetConsoleMode(kernel32.GetStdHandle(-11)) & 0x0004
        except Exception:
            return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


if not supports_color():
    for attr in list(Colors.__dict__.keys()):
        if not attr.startswith("_") and isinstance(getattr(Colors, attr), str):
            setattr(Colors, attr, "")


# ──────────────────────── Header Definitions ─────────────────────────────

SECURITY_HEADERS: Dict[str, dict] = {
    "Strict-Transport-Security": {
        "description": "Forces browsers to only use HTTPS for future requests",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#strict-transport-security",
        "severity_if_missing": "HIGH",
        "validate": lambda v: _validate_hsts(v),
        "recommendation": (
            "Set: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n"
            "  - max-age must be ≥ 31536000 (1 year)\n"
            "  - includeSubDomains protects all subdomains\n"
            "  - preload allows submission to the HSTS preload list"
        ),
    },
    "Content-Security-Policy": {
        "description": "Prevents XSS, clickjacking, and data injection attacks",
        "owasp_ref": "https://owasp.org/www-project-content-security-policy/",
        "severity_if_missing": "HIGH",
        "validate": lambda v: _validate_csp(v),
        "recommendation": (
            "Set a restrictive CSP, e.g.:\n"
            "  Content-Security-Policy: default-src 'self'; script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self';\n"
            "  frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        ),
    },
    "X-Content-Type-Options": {
        "description": "Prevents MIME-type sniffing by forcing declared content types",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#x-content-type-options",
        "severity_if_missing": "MEDIUM",
        "validate": lambda v: _validate_x_content_type_options(v),
        "recommendation": "Set: X-Content-Type-Options: nosniff",
    },
    "X-Frame-Options": {
        "description": "Protects against Clickjacking by controlling frame embedding",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#x-frame-options",
        "severity_if_missing": "MEDIUM",
        "validate": lambda v: _validate_xfo(v),
        "recommendation": (
            "Set: X-Frame-Options: DENY\n"
            "  or X-Frame-Options: SAMEORIGIN\n"
            "  Note: Fully superseded by CSP frame-ancestors directive"
        ),
    },
    "Referrer-Policy": {
        "description": "Controls how much referrer information is shared with other sites",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#referrer-policy",
        "severity_if_missing": "LOW",
        "validate": lambda v: _validate_referrer_policy(v),
        "recommendation": (
            "Recommended values (strongest to weakest):\n"
            "  Referrer-Policy: no-referrer\n"
            "  Referrer-Policy: strict-origin-when-cross-origin\n"
            "  Referrer-Policy: same-origin"
        ),
    },
    "Permissions-Policy": {
        "description": "Controls which browser features and APIs the page can use",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#permissions-policy",
        "severity_if_missing": "LOW",
        "validate": lambda v: _validate_permissions_policy(v),
        "recommendation": (
            "Set a restrictive policy, e.g.:\n"
            "  Permissions-Policy: camera=(), microphone=(), geolocation=(), "
            "payment=(), usb=(), magnetometer=(), gyroscope=()"
        ),
    },
    "Cross-Origin-Opener-Policy": {
        "description": "Isolates the browsing context to prevent cross-origin attacks",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#cross-origin-opener-policy",
        "severity_if_missing": "MEDIUM",
        "validate": lambda v: _validate_coop(v),
        "recommendation": "Set: Cross-Origin-Opener-Policy: same-origin",
    },
    "Cross-Origin-Resource-Policy": {
        "description": "Controls whether cross-origin requests can read the response",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#cross-origin-resource-policy",
        "severity_if_missing": "MEDIUM",
        "validate": lambda v: _validate_corp(v),
        "recommendation": "Set: Cross-Origin-Resource-Policy: same-origin",
    },
    "Cross-Origin-Embedder-Policy": {
        "description": "Controls which resources can be embedded cross-origin (required for COEP/COOP isolation)",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#cross-origin-embedder-policy",
        "severity_if_missing": "LOW",
        "validate": lambda v: _validate_coep(v),
        "recommendation": "Set: Cross-Origin-Embedder-Policy: require-corp",
    },
}

DEPRECATED_HEADERS: Dict[str, dict] = {
    "X-XSS-Protection": {
        "description": (
            "Deprecated — modern browsers (Chrome 78+, Edge 79+, Firefox 53+) have removed "
            "XSS Auditor. Enabling the legacy filter can introduce vulnerabilities and was used "
            "in some cases to bypass CSP via XSS Auditor trickery."
        ),
        "recommendation": (
            "Remove this header or explicitly disable the legacy filter with "
            "'X-XSS-Protection: 0'. Rely on Content-Security-Policy for XSS protection."
        ),
    },
    "X-Powered-By": {
        "description": "Discloses backend technology (e.g., Express, PHP, ASP.NET) to potential attackers.",
        "recommendation": "Remove this header. In Express: app.disable('x-powered-by').",
    },
    "Server": {
        "description": "May disclose server software and version (e.g., 'Apache/2.4.52', 'nginx/1.24.0').",
        "recommendation": "Remove or obfuscate version details (ServerTokens Prod in Apache, server_tokens off in nginx).",
    },
}


# ──────────────────────── Validation Functions ───────────────────────────

def _validate_hsts(value: str) -> ValidationResult:
    """Validate Strict-Transport-Security header value."""
    val = value.lower().strip()
    directives = [d.strip() for d in val.split(";")]

    max_age = None
    include_subdomains = False
    preload = False

    for directive in directives:
        if directive.startswith("max-age="):
            try:
                max_age = int(directive.split("=", 1)[1].strip())
            except ValueError:
                return "FAIL", f"Invalid max-age value: '{directive}'"
        elif directive == "includesubdomains":
            include_subdomains = True
        elif directive == "preload":
            preload = True

    if max_age is None:
        return "FAIL", "Missing required 'max-age' directive"

    issues = []
    if max_age < 31536000:
        issues.append(
            f"max-age={max_age}s is less than the recommended 31536000s (1 year)"
        )

    notes = []
    if not include_subdomains:
        notes.append("consider adding 'includeSubDomains'")
    if not preload:
        notes.append("consider adding 'preload'")

    if issues:
        return "FAIL", "; ".join(issues)

    msg = f"Valid (max-age={max_age}s)"
    if notes:
        msg += " — " + ", ".join(notes)
        return "WARN", msg
    return "PASS", msg


def _validate_csp(value: str) -> ValidationResult:
    """Validate Content-Security-Policy header value."""
    val = value.lower().strip()
    directives = [d.strip() for d in val.split(";") if d.strip()]

    directive_names = [d.split()[0] for d in directives if d.split()]

    enforcing_directives = {
        "default-src", "script-src", "script-src-elem", "script-src-attr",
        "style-src", "style-src-elem", "style-src-attr", "img-src",
        "connect-src", "font-src", "object-src", "media-src", "frame-src",
        "child-src", "worker-src", "manifest-src", "frame-ancestors",
        "base-uri", "form-action", "sandbox", "upgrade-insecure-requests",
        "block-all-mixed-content", "navigate-to", "trusted-types",
        "require-trusted-types-for",
    }

    if not directives:
        return "FAIL", "Empty policy does not enforce any restrictions"
    if not enforcing_directives.intersection(directive_names):
        return "FAIL", "Policy contains no recognized enforcing directives"

    errors = []
    warnings = []

    # Check for dangerously permissive values
    has_unsafe_inline = "'unsafe-inline'" in val
    has_unsafe_eval = "'unsafe-eval'" in val

    if has_unsafe_inline and has_unsafe_eval:
        errors.append(
            "Contains both 'unsafe-inline' and 'unsafe-eval' — effectively disables XSS protection"
        )
    elif has_unsafe_inline:
        warnings.append("Contains 'unsafe-inline' — weakens XSS protection for inline scripts/styles")
    elif has_unsafe_eval:
        warnings.append("Contains 'unsafe-eval' — allows eval() which is a common XSS vector")

    # Check for wildcard default-src
    for d in directives:
        parts = d.split()
        if parts[0] == "default-src" and "*" in parts:
            errors.append("Wildcard '*' in default-src effectively disables CSP protection")
            break

    # Check for http: or https: sources (weakens CSP)
    for d in directives:
        parts = d.split()
        for src in parts[1:]:
            if src in ("http:", "https:"):
                warnings.append(f"Scheme source '{src}' in '{parts[0]}' allows loading from any HTTP(S) origin")

    # Check for missing key directives
    if "default-src" not in directive_names:
        warnings.append("Missing 'default-src' — fallback behavior is unpredictable across browsers")

    if "script-src" not in directive_names and "default-src" not in directive_names:
        warnings.append("Missing 'script-src' — no explicit script source control")

    if "frame-ancestors" not in directive_names:
        warnings.append("Missing 'frame-ancestors' — needed to fully replace X-Frame-Options")

    if "base-uri" not in directive_names:
        warnings.append("Missing 'base-uri' — <base> tag can be used to hijack relative URLs")

    if "form-action" not in directive_names:
        warnings.append("Missing 'form-action' — no restriction on where forms can submit")

    if errors:
        return "FAIL", "; ".join(errors)

    msg = "Valid policy present"
    if warnings:
        msg += " — " + "; ".join(warnings)
        return "WARN", msg
    return "PASS", msg


def _validate_x_content_type_options(value: str) -> ValidationResult:
    """Validate X-Content-Type-Options header value."""
    if value.lower().strip() == "nosniff":
        return "PASS", "MIME sniffing disabled"
    return "FAIL", f"Invalid value: '{value}'. Must be nosniff"


def _validate_xfo(value: str) -> ValidationResult:
    """Validate X-Frame-Options header value."""
    val = value.lower().strip()
    if val == "deny":
        return "PASS", "Strongest setting — prevents all framing"
    if val == "sameorigin":
        return "PASS", "Allows framing from same origin only (sufficient for most sites)"
    if val.startswith("allow-from"):
        return "FAIL", (
            "'ALLOW-FROM' is obsolete and not supported by modern browsers. "
            "Use CSP 'frame-ancestors' instead."
        )
    return "FAIL", f"Invalid value: '{value}'. Must be DENY or SAMEORIGIN"


def _validate_referrer_policy(value: str) -> ValidationResult:
    """Validate Referrer-Policy header value."""
    val = value.lower().strip()
    valid_values = {
        "no-referrer":                    "Strongest — sends no referrer",
        "no-referrer-when-downgrade":     "Default browser behavior — no referrer on HTTPS→HTTP",
        "origin":                         "Sends only the origin (scheme+host+port)",
        "origin-when-cross-origin":       "Full URL for same-origin, origin for cross-origin",
        "same-origin":                    "Sends referrer only for same-origin requests",
        "strict-origin":                  "Like origin, but stripped on HTTPS→HTTP downgrade",
        "strict-origin-when-cross-origin":"Like origin-when-cross-origin, stripped on downgrade",
        "unsafe-url":                     "WEAK — sends full URL to all origins",
    }

    if val in valid_values:
        msg = valid_values[val]
        if val == "unsafe-url":
            return "FAIL", f"Weak policy: {msg}"
        return "PASS", msg
    return "FAIL", f"Invalid value: '{value}'"


def _validate_permissions_policy(value: str) -> ValidationResult:
    """Validate Permissions-Policy header value."""
    val = value.strip()
    if not val:
        return "FAIL", "Empty value"

    directives = [d.strip() for d in val.split(",") if d.strip()]
    count = len(directives)

    # Check for overly permissive wildcard
    for d in directives:
        parts = d.split("=", 1)
        if len(parts) != 2:
            return "FAIL", f"Invalid directive syntax: '{d}'"
        allowlist = parts[1].strip()
        inner_values = (
            allowlist[1:-1].split()
            if allowlist.startswith("(") and allowlist.endswith(")")
            else []
        )
        if allowlist == "*" or "*" in inner_values:
            return "FAIL", f"'{parts[0].strip()}' allows all origins (*)"

    if count == 0:
        return "FAIL", "No directives found"
    if count < 3:
        return "WARN", f"Policy present with {count} directive(s) — consider covering more features"
    return "PASS", f"Policy present with {count} directives"


def _validate_coop(value: str) -> ValidationResult:
    """Validate Cross-Origin-Opener-Policy header value."""
    val = value.lower().strip()
    if val == "same-origin":
        return "PASS", "Browsing context isolated to the same origin"
    if val == "same-origin-allow-popups":
        return "WARN", "Allows same-origin popups to retain their opener relationship"
    return "FAIL", f"Invalid value: '{value}'"


def _validate_corp(value: str) -> ValidationResult:
    """Validate Cross-Origin-Resource-Policy header value."""
    val = value.lower().strip()
    if val == "same-origin":
        return "PASS", "Resource access restricted to the same origin"
    if val == "same-site":
        return "WARN", "Resource access allowed to the same site"
    if val == "cross-origin":
        return "WARN", "Resource access allowed cross-origin"
    return "FAIL", f"Invalid value: '{value}'"


def _validate_coep(value: str) -> ValidationResult:
    """Validate Cross-Origin-Embedder-Policy header value."""
    val = value.lower().strip()
    if val == "require-corp":
        return "PASS", "Embedded resources must explicitly permit cross-origin use"
    if val == "credentialless":
        return "PASS", "Cross-origin no-CORS requests omit credentials"
    return "FAIL", f"Invalid value: '{value}'"


# ──────────────────────── Core Functions ─────────────────────────────────

def normalize_url(url: str) -> str:
    """Normalize URL, defaulting to https if no scheme is provided.

    Raises ValueError for schemes other than HTTP(S).
    """
    url = url.strip()
    lower = url.lower()
    if lower.startswith(("http://", "https://")):
        return url
    # Reject other explicit schemes (ftp://, file://, etc.)
    if "://" in url:
        scheme = url.split("://", 1)[0].lower()
        raise ValueError(f"unsupported URL scheme '{scheme}://' — only http:// and https:// are supported")
    return "https://" + url


def _positive_int(value: str) -> int:
    """Return a positive integer for argparse options."""
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return parsed


def _certificate_common_name(cert: Dict, field: str) -> Optional[str]:
    """Extract a common name from a certificate's nested RDN sequence."""
    for relative_distinguished_name in cert.get(field, ()):
        for attribute_type, attribute_value in relative_distinguished_name:
            if attribute_type == "commonName":
                return attribute_value
    return None


def _extract_certificate_info(response, url: str) -> Optional[Dict]:
    """Extract TLS certificate info from an HTTPS response.

    Tries multiple urllib3 internal attribute paths (which vary across
    versions), then falls back to a direct TLS connection if needed.
    Returns None if certificate info cannot be obtained.
    """
    cert = None

    # Try known urllib3 attribute paths for the underlying socket
    for path in (
        ("raw", "connection", "sock"),
        ("raw", "_connection", "sock"),
        ("raw", "_fp", "raw", "_sock"),
    ):
        try:
            obj = response
            for attr in path:
                obj = getattr(obj, attr, None)
                if obj is None:
                    break
            if obj is not None and hasattr(obj, "getpeercert"):
                cert = obj.getpeercert()
                if cert:
                    break
        except Exception:
            continue

    # Fallback: make a direct TLS connection to get the certificate
    if not cert:
        cert = _fetch_certificate_direct(url)

    if not cert:
        return None

    subject_cn = _certificate_common_name(cert, "subject")
    issuer_cn = _certificate_common_name(cert, "issuer")
    alt_names = cert.get("subjectAltName", [])
    return {
        "subject_cn": subject_cn,
        "issuer_cn": issuer_cn,
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "alt_names": [name for typ, name in alt_names if typ == "DNS"],
    }


def _fetch_certificate_direct(url: str) -> Optional[Dict]:
    """Fetch certificate info via a direct TLS connection.

    Used as a fallback when urllib3 internal attributes are unavailable.
    """
    import socket
    import ssl as ssl_module

    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname
        port = parsed.port or 443
        if not host:
            return None

        context = ssl_module.create_default_context()
        with socket.create_connection((host, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.getpeercert()
    except Exception:
        return None


def fetch_headers(url: str, timeout: int, follow_redirects: bool,
                  user_agent: str, method: str, verify_ssl: bool) -> Dict:
    """Fetch HTTP headers from a URL and return structured result."""
    headers = {"User-Agent": user_agent}
    original_scheme = urllib.parse.urlparse(url).scheme.upper()
    result = {
        "url": url,
        "original_scheme": original_scheme,
        "scheme": original_scheme,
        "status_code": None,
        "response_headers": {},
        "final_url": None,
        "redirect_chain": [],
        "error": None,
        "ssl_info": None,
        "response_time_ms": None,
    }

    if timeout <= 0:
        result["error"] = "Timeout must be greater than zero"
        return result

    try:
        import time
        start = time.monotonic()
        response = requests.request(
            method=method,
            url=url,
            headers=headers,
            timeout=timeout,
            allow_redirects=follow_redirects,
            verify=verify_ssl,
            stream=True,
        )
        elapsed_ms = (time.monotonic() - start) * 1000

        result["status_code"] = response.status_code
        result["response_headers"] = dict(response.headers)
        result["final_url"] = response.url
        result["scheme"] = urllib.parse.urlparse(response.url).scheme.upper()
        result["response_time_ms"] = round(elapsed_ms, 1)

        if follow_redirects and response.history:
            result["redirect_chain"] = [
                {"url": r.url, "status": r.status_code} for r in response.history
            ]

        # Extract SSL certificate info
        if verify_ssl and result["scheme"] == "HTTPS":
            result["ssl_info"] = _extract_certificate_info(response, url)

        response.close()

    except requests.exceptions.SSLError as e:
        result["error"] = f"SSL Error: {e.__class__.__name__}: {e}"
    except requests.exceptions.ConnectionError as e:
        result["error"] = f"Connection Error: {e.__class__.__name__}: {e}"
    except requests.exceptions.Timeout:
        result["error"] = f"Timeout after {timeout}s"
    except requests.exceptions.TooManyRedirects:
        result["error"] = "Too many redirects (possible redirect loop)"
    except requests.exceptions.RequestException as e:
        result["error"] = f"Request Error: {e.__class__.__name__}: {e}"

    return result


def analyze_headers(result: Dict) -> List[Dict]:
    """Analyze response headers against OWASP recommendations."""
    findings = []
    resp = {k.lower(): v for k, v in result["response_headers"].items()}

    # ── Check each recommended security header ──
    for header_name, info in SECURITY_HEADERS.items():
        value = resp.get(header_name.lower())
        finding = {
            "header": header_name,
            "status": "MISSING",
            "value": None,
            "message": "Header not present",
            "description": info["description"],
            "severity": info["severity_if_missing"],
            "owasp_ref": info["owasp_ref"],
            "recommendation": info["recommendation"],
        }

        if value is not None:
            finding["value"] = value
            try:
                if (
                    header_name == "Strict-Transport-Security"
                    and result.get("scheme", "").upper() == "HTTP"
                ):
                    validation_status = "FAIL"
                    msg = (
                        "Ignored by browsers because it was delivered over "
                        "insecure HTTP"
                    )
                else:
                    validation_status, msg = info["validate"](value)
                if validation_status not in ("PASS", "WARN", "FAIL"):
                    raise ValueError(f"Unknown validation status: {validation_status}")
                finding["status"] = validation_status
                finding["message"] = msg
                if validation_status == "PASS":
                    finding["severity"] = "NONE"
                elif validation_status == "WARN":
                    finding["severity"] = "LOW"
                else:
                    finding["severity"] = info["severity_if_missing"]
            except Exception as e:
                finding["status"] = "ERROR"
                finding["message"] = f"Validation error: {e}"
                finding["severity"] = "LOW"

        findings.append(finding)

    # ── Check for deprecated/problematic headers ──
    for header_name, info in DEPRECATED_HEADERS.items():
        value = resp.get(header_name.lower())
        if value is not None:
            if header_name == "X-XSS-Protection" and value.strip() == "0":
                findings.append({
                    "header": header_name,
                    "status": "INFO",
                    "value": value,
                    "message": "Legacy browser XSS filter explicitly disabled",
                    "severity": "NONE",
                    "recommendation": info["recommendation"],
                })
                continue
            findings.append({
                "header": header_name,
                "status": "DEPRECATED",
                "value": value,
                "message": info["description"],
                "severity": "LOW",
                "recommendation": info["recommendation"],
            })

    # ── Check Cache-Control ──
    cc = resp.get("cache-control")
    if cc is None:
        findings.append({
            "header": "Cache-Control",
            "status": "MISSING",
            "value": None,
            "message": "No caching directives — browsers may cache sensitive content",
            "severity": "LOW",
            "description": "Controls how responses are cached by browsers and intermediaries",
            "recommendation": "Set 'Cache-Control: no-store, no-cache, must-revalidate' for dynamic/sensitive content",
        })
    else:
        cache_directives = {
            name.lower(): argument
            for name, argument in requests.utils.parse_dict_header(cc).items()
        }
        caching_restricted = any(
            directive in cache_directives
            and cache_directives[directive] is None
            for directive in ("no-store", "no-cache")
        )
        if caching_restricted:
            findings.append({
                "header": "Cache-Control",
                "status": "PASS",
                "value": cc,
                "message": "Caching properly restricted",
                "severity": "NONE",
            })
        else:
            findings.append({
                "header": "Cache-Control",
                "status": "WARN",
                "value": cc,
                "message": "Present but may allow caching of sensitive content",
                "severity": "LOW",
                "recommendation": "Add 'no-store, no-cache' for sensitive pages",
            })

    # ── Pragma (legacy, informational) ──
    pragma = resp.get("pragma")
    if pragma and pragma.lower().strip() == "no-cache":
        findings.append({
            "header": "Pragma",
            "status": "INFO",
            "value": pragma,
            "message": "Legacy header (HTTP/1.0), superseded by Cache-Control",
            "severity": "NONE",
        })

    return findings


def exit_code_for(result: Dict, findings: List[Dict]) -> int:
    """Return the CLI exit code for a completed scan."""
    if result["error"]:
        return 2
    has_failures = any(
        finding["status"] in ("FAIL", "MISSING", "ERROR")
        for finding in findings
    )
    return 1 if has_failures else 0


# ──────────────────────── Report Printer ─────────────────────────────────

def _truncate(value: str, max_len: int) -> str:
    return value if len(value) <= max_len else value[: max_len - 3] + "..."


def print_report(result: Dict, findings: List[Dict], verbose: bool):
    """Print a formatted color-coded security header report."""
    c = Colors
    w = 72  # line width

    def line(char="─"):
        print(f"  {char * (w - 2)}")

    # ── Header ──
    print()
    print(f"  {c.BOLD}{'═' * (w - 2)}{c.RESET}")
    print(f"  {c.BOLD}  OWASP HTTP Security Header Checker{c.RESET}")
    print(f"  {c.BOLD}{'═' * (w - 2)}{c.RESET}")
    print(f"  Target:      {c.CYAN}{result['url']}{c.RESET}")

    if result["error"]:
        print(f"  Status:      {c.RED}ERROR{c.RESET}")
        print(f"  {c.RED}{result['error']}{c.RESET}")
        print(f"  {c.BOLD}{'═' * (w - 2)}{c.RESET}")
        print()
        return

    if result["final_url"] and result["final_url"] != result["url"]:
        print(f"  Final URL:   {c.CYAN}{result['final_url']}{c.RESET}")

    print(f"  HTTP Code:   {c.BLUE}{result['status_code']}{c.RESET}")
    print(f"  Protocol:    {c.BLUE}{result['scheme']}{c.RESET}")

    if result["response_time_ms"] is not None:
        print(f"  Response:    {result['response_time_ms']}ms")

    if result["redirect_chain"]:
        print(f"  Redirects:   ", end="")
        for i, redir in enumerate(result["redirect_chain"]):
            if i > 0:
                print(" → ", end="")
            print(f"{c.GRAY}{redir['status']} {redir['url']}{c.RESET}", end="")
        print(f" → {c.GRAY}{result['status_code']} {result['final_url']}{c.RESET}")

    # ── SSL Info ──
    if result["scheme"] == "HTTPS" and result.get("ssl_info"):
        si = result["ssl_info"]
        print(f"  SSL Subject: {si.get('subject_cn', 'N/A')}")
        print(f"  SSL Issuer:  {si.get('issuer_cn', 'N/A')}")
        print(f"  SSL Valid:   {si.get('not_before', '?')} — {si.get('not_after', '?')}")
        alts = si.get("alt_names", [])
        if alts:
            print(f"  SANs:        {', '.join(alts[:5])}{'...' if len(alts) > 5 else ''}")

    print(f"  Timestamp:   {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  {c.BOLD}{'═' * (w - 2)}{c.RESET}")

    # ── Summary ──
    passed  = sum(1 for f in findings if f["status"] == "PASS")
    failed  = sum(1 for f in findings if f["status"] in ("FAIL", "MISSING"))
    warned  = sum(1 for f in findings if f["status"] in ("WARN", "DEPRECATED"))
    errored = sum(1 for f in findings if f["status"] == "ERROR")
    scoreable = [f for f in findings if f["status"] != "INFO"]
    total   = len(scoreable)

    score = int((passed / total) * 100) if total > 0 else 0
    if failed == 0 and warned == 0:
        score_color = c.GREEN
    elif failed <= 2:
        score_color = c.YELLOW
    else:
        score_color = c.RED

    print()
    print(f"  {c.BOLD}SUMMARY{c.RESET}")
    line()
    print(f"  Score:         {score_color}{c.BOLD}{score}/100{c.RESET}  ({passed}/{total} passed)")
    print(f"  {c.GREEN}✓ Passed:       {passed:>3}{c.RESET}")
    print(f"  {c.RED}✗ Failed/Missing:{failed:>3}{c.RESET}")
    print(f"  {c.YELLOW}⚠ Warnings:     {warned:>3}{c.RESET}")
    if errored:
        print(f"  {c.RED}! Errors:       {errored:>3}{c.RESET}")

    # ── Detailed Findings ──
    print()
    print(f"  {c.BOLD}DETAILED FINDINGS{c.RESET}")
    line()

    status_style = {
        "PASS":       (f"{c.GREEN}✓ PASS {c.RESET}", c.GREEN),
        "FAIL":       (f"{c.RED}✗ FAIL {c.RESET}", c.RED),
        "MISSING":    (f"{c.RED}✗ MISS {c.RESET}", c.RED),
        "WARN":       (f"{c.YELLOW}⚠ WARN {c.RESET}", c.YELLOW),
        "DEPRECATED": (f"{c.YELLOW}⚠ DEPR {c.RESET}", c.YELLOW),
        "ERROR":      (f"{c.RED}! ERR  {c.RESET}", c.RED),
        "INFO":       (f"{c.GRAY}  INFO {c.RESET}", c.GRAY),
    }

    for f in findings:
        icon, color = status_style.get(f["status"], ("  ???? ", c.RESET))

        print()
        print(f"  {icon} {c.BOLD}{f['header']}{c.RESET}")

        if f.get("value"):
            max_len = 120 if verbose else 80
            print(f"       Value: {c.GRAY}{_truncate(f['value'], max_len)}{c.RESET}")

        print(f"       {color}{f['message']}{c.RESET}")

        if f["status"] != "PASS" and f.get("description"):
            print(f"       {c.GRAY}→ {f['description']}{c.RESET}")

        if f.get("recommendation") and f["status"] != "PASS":
            for rec_line in f["recommendation"].split("\n"):
                print(f"       {c.CYAN}  {rec_line}{c.RESET}")

        if f.get("owasp_ref") and f["status"] != "PASS":
            print(f"       {c.GRAY}  Ref: {f['owasp_ref']}{c.RESET}")

    # ── Critical Items ──
    critical = [f for f in findings if f.get("severity") == "HIGH" and f["status"] != "PASS"]
    if critical:
        print()
        print(f"  {c.BOLD}{c.RED}⚠ CRITICAL REMEDIATION ITEMS{c.RESET}")
        line()
        for f in critical:
            print(f"  {c.RED}• {f['header']}{c.RESET}: {f['message']}")

    # ── Footer ──
    print()
    print(f"  {c.BOLD}{'═' * (w - 2)}{c.RESET}")
    print(f"  {c.GRAY}References:{c.RESET}")
    print(f"  {c.GRAY}  • OWASP Secure Headers Project:  https://owasp.org/www-project-secure-headers/{c.RESET}")
    print(f"  {c.GRAY}  • OWASP CSP Cheat Sheet:        https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html{c.RESET}")
    print(f"  {c.GRAY}  • Security Headers Scanner:       https://securityheaders.com/{c.RESET}")
    print(f"  {c.GRAY}  • Mozilla Observatory:           https://observatory.mozilla.org/{c.RESET}")
    print()

    # ── HTTP Warning ──
    if result.get("original_scheme", result["scheme"]) == "HTTP":
        print(f"  {c.RED}{c.BOLD}⚠  WARNING: Target URL starts with HTTP{c.RESET}")
        if result["scheme"] == "HTTPS":
            print(f"  {c.RED}   The initial request is insecure before the HTTPS redirect.{c.RESET}")
        else:
            print(f"  {c.RED}   HSTS and many security features require HTTPS.{c.RESET}")
            print(f"  {c.RED}   All HTTP traffic should be redirected to HTTPS.{c.RESET}")
        print()


# ──────────────────────────── CLI Entry ──────────────────────────────────

def summarize_findings(findings: List[Dict]) -> Dict:
    passed = sum(1 for f in findings if f["status"] == "PASS")
    failed = sum(1 for f in findings if f["status"] in ("FAIL", "MISSING"))
    warned = sum(1 for f in findings if f["status"] in ("WARN", "DEPRECATED"))
    errored = sum(1 for f in findings if f["status"] == "ERROR")
    total = sum(1 for f in findings if f["status"] != "INFO")
    score = int((passed / total) * 100) if total else 0
    return {
        "score": score,
        "passed": passed,
        "failed": failed,
        "warned": warned,
        "errored": errored,
        "total": total,
    }


def build_json_report(result: Dict, findings: List[Dict], tls_report: Optional[Dict] = None) -> Dict:
    report = {
        "url": result["url"],
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    if result.get("original_scheme"):
        report["original_scheme"] = result["original_scheme"]
    if result.get("scheme"):
        report["scheme"] = result["scheme"]
    if result.get("final_url"):
        report["final_url"] = result["final_url"]
    if result.get("status_code") is not None:
        report["status_code"] = result["status_code"]
    if result.get("response_time_ms") is not None:
        report["response_time_ms"] = result["response_time_ms"]
    if result.get("redirect_chain"):
        report["redirect_chain"] = result["redirect_chain"]
    if result.get("ssl_info"):
        report["tls_info"] = result["ssl_info"]
    if result.get("response_headers"):
        report["response_headers"] = dict(result["response_headers"])
    if result.get("error"):
        report["error"] = result["error"]
    else:
        report["summary"] = summarize_findings(findings)
        report["findings"] = findings
    if tls_report is not None:
        report["tls"] = tls_report
    return report


def main():
    parser = argparse.ArgumentParser(
        description="Check web service HTTP security headers against OWASP recommendations. "
                    "Supports both HTTP and HTTPS.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Examples:
  %(prog)s https://example.com
  %(prog)s http://testsite.local:8080
  %(prog)s example.com                    # defaults to https
  %(prog)s https://example.com -v         # verbose (full header values)
  %(prog)s https://example.com --json     # full JSON output
  %(prog)s https://example.com -t 5       # 5-second timeout
  %(prog)s https://example.com --method GET
  %(prog)s http://example.com --no-verify-ssl
  %(prog)s https://example.com --no-redirects
  %(prog)s https://example.com --tls-enum --tls-versions tls1.2,tls1.3
  %(prog)s --tls-local --json
""",
    )
    parser.add_argument(
        "url",
        nargs="?",
        help="Target URL. Scheme is optional (defaults to https). "
             "Examples: https://example.com, http://host:8080, example.com",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=_positive_int, default=10,
        help="Request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show full header values (truncated by default)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the entire output as JSON",
    )
    parser.add_argument(
        "--no-redirects",
        action="store_true",
        help="Do not follow HTTP redirects (check the initial response only)",
    )
    parser.add_argument(
        "--no-verify-ssl",
        action="store_true",
        help="Disable SSL certificate verification (insecure, for testing only)",
    )
    parser.add_argument(
        "-m", "--method",
        default="HEAD",
        choices=["GET", "HEAD", "OPTIONS"],
        help="HTTP method to use (default: HEAD)",
    )
    parser.add_argument(
        "-u", "--user-agent",
        default="OWASP-Security-Header-Checker/1.0",
        help="Custom User-Agent string",
    )
    parser.add_argument(
        "--tls-enum",
        action="store_true",
        help="Enumerate TLS versions, cipher suites, and supported key-exchange groups",
    )
    parser.add_argument(
        "--tls-enum-all",
        "--tlsenum-all",
        dest="tls_enum_all",
        action="store_true",
        help="Enumerate TLS and include all tested key-exchange groups",
    )
    parser.add_argument(
        "--tls-local",
        action="store_true",
        help="Print local Python TLS capabilities and exit (URL not required)",
    )
    parser.add_argument(
        "--tls-versions",
        default="all",
        help="TLS versions: tls1.0,tls1.1,tls1.2,tls1.3 or all",
    )
    parser.add_argument(
        "--tls-timeout",
        type=_positive_int,
        default=5,
        help="Timeout per TLS probe in seconds (default: 5)",
    )
    parser.add_argument(
        "--tls-servername",
        default="",
        help="SNI and certificate name override for TLS probes",
    )
    parser.add_argument(
        "--tls-verify-cert",
        action="store_true",
        help="Verify server certificates during TLS probes",
    )
    parser.add_argument(
        "--tls-no-insecure",
        action="store_true",
        help="Exclude insecure legacy cipher suites from TLS probes",
    )
    parser.add_argument(
        "--no-tls13-ciphers",
        action="store_true",
        help="Skip raw TLS 1.3 cipher-suite probes",
    )
    parser.add_argument(
        "--no-tls-groups",
        action="store_true",
        help="Skip TLS 1.3 key-exchange group probes",
    )

    args = parser.parse_args()
    try:
        tls_versions = tls_enumerator.parse_versions(args.tls_versions)
    except ValueError as error:
        parser.error(str(error))

    if args.tls_local:
        local = tls_enumerator.local_capabilities(
            include_insecure=not args.tls_no_insecure,
        )
        output = (
            tls_enumerator.to_json(local)
            if args.json
            else tls_enumerator.format_local(local)
        )
        print(output, end="")
        return

    if args.url is None:
        parser.error("the following argument is required: url")

    try:
        url = normalize_url(args.url)
    except ValueError as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)

    # Validate hostname
    parsed = urllib.parse.urlparse(url)
    if not parsed.hostname:
        print(f"Error: Invalid URL '{args.url}'", file=sys.stderr)
        sys.exit(1)

    # Suppress InsecureRequestWarning if --no-verify-ssl
    if args.no_verify_ssl:
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # Fetch
    result = fetch_headers(
        url=url,
        timeout=args.timeout,
        follow_redirects=not args.no_redirects,
        user_agent=args.user_agent,
        method=args.method,
        verify_ssl=not args.no_verify_ssl,
    )

    # Analyze
    findings = analyze_headers(result)

    tls_report = None
    if args.tls_enum or args.tls_enum_all:
        tls_target = result["final_url"] or url
        target_scheme = urllib.parse.urlparse(tls_target).scheme.lower()
        default_port = 80 if target_scheme == "http" else 443
        try:
            address, inferred_server_name = tls_enumerator.normalize_target(
                tls_target,
                default_port=default_port,
            )
            tls_options = tls_enumerator.TLSOptions(
                address=address,
                server_name=args.tls_servername or inferred_server_name,
                timeout=float(args.tls_timeout),
                verify_certificate=args.tls_verify_cert,
                versions=tls_versions,
                include_insecure=not args.tls_no_insecure,
                probe_tls13_ciphers=not args.no_tls13_ciphers,
                probe_groups=not args.no_tls_groups,
                include_all_groups=args.tls_enum_all,
            )
            tls_report = tls_enumerator.scan(tls_options)
        except Exception as error:
            print(f"TLS enumeration error: {error}", file=sys.stderr)
            sys.exit(2)

    # Report
    if args.json:
        print(json.dumps(build_json_report(result, findings, tls_report), indent=2))
    else:
        print_report(result, findings, verbose=args.verbose)
        if tls_report is not None:
            print()
            print(tls_enumerator.format_report(tls_report), end="")

    # Exit code
    sys.exit(exit_code_for(result, findings))


if __name__ == "__main__":
    main()
