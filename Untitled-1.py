#!/usr/bin/env python3
"""
OWASP HTTP Security Header Checker
Checks web service HTTP security headers against current OWASP recommendations.
Supports both HTTP and HTTPS.
"""

import argparse
import requests
import sys
import urllib.parse
from datetime import datetime
from typing import Dict, List, Tuple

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
        "validate": lambda v: v.lower().strip() == "nosniff",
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
        "validate": lambda v: v.lower().strip() in (
            "same-origin", "same-origin-allow-popups",
        ),
        "recommendation": "Set: Cross-Origin-Opener-Policy: same-origin",
    },
    "Cross-Origin-Resource-Policy": {
        "description": "Controls whether cross-origin requests can read the response",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#cross-origin-resource-policy",
        "severity_if_missing": "MEDIUM",
        "validate": lambda v: v.lower().strip() in (
            "same-origin", "same-site", "cross-origin",
        ),
        "recommendation": "Set: Cross-Origin-Resource-Policy: same-origin",
    },
    "Cross-Origin-Embedder-Policy": {
        "description": "Controls which resources can be embedded cross-origin (required for COEP/COOP isolation)",
        "owasp_ref": "https://owasp.org/www-project-secure-headers/#cross-origin-embedder-policy",
        "severity_if_missing": "LOW",
        "validate": lambda v: v.lower().strip() in (
            "require-corp", "credentialless",
        ),
        "recommendation": "Set: Cross-Origin-Embedder-Policy: require-corp",
    },
}

DEPRECATED_HEADERS: Dict[str, dict] = {
    "X-XSS-Protection": {
        "description": (
            "Deprecated — modern browsers (Chrome 78+, Edge 79+, Firefox 53+) have removed "
            "XSS Auditor. Misconfiguration (e.g., '0') can actually introduce vulnerabilities. "
            "In some cases it was used to bypass CSP via XSS Auditor trickery."
        ),
        "recommendation": "Remove this header entirely. Rely on Content-Security-Policy for XSS protection.",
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

def _validate_hsts(value: str) -> Tuple[bool, str]:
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
                return False, f"Invalid max-age value: '{directive}'"
        elif directive == "includesubdomains":
            include_subdomains = True
        elif directive == "preload":
            preload = True

    if max_age is None:
        return False, "Missing required 'max-age' directive"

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
        return False, "; ".join(issues)

    msg = f"Valid (max-age={max_age}s)"
    if notes:
        msg += " — " + ", ".join(notes)
    return True, msg


def _validate_csp(value: str) -> Tuple[bool, str]:
    """Validate Content-Security-Policy header value."""
    val = value.lower().strip()
    directives = [d.strip() for d in val.split(";") if d.strip()]

    directive_names = [d.split()[0] for d in directives if d.split()]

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
        return False, "; ".join(errors)

    msg = "Valid policy present"
    if warnings:
        msg += " — " + "; ".join(warnings)
    return True, msg


def _validate_xfo(value: str) -> Tuple[bool, str]:
    """Validate X-Frame-Options header value."""
    val = value.lower().strip()
    if val == "deny":
        return True, "Strongest setting — prevents all framing"
    if val == "sameorigin":
        return True, "Allows framing from same origin only (sufficient for most sites)"
    if val == "allow-from":
        return False, (
            "'ALLOW-FROM' is obsolete and not supported by modern browsers. "
            "Use CSP 'frame-ancestors' instead."
        )
    return False, f"Invalid value: '{value}'. Must be DENY or SAMEORIGIN"


def _validate_referrer_policy(value: str) -> Tuple[bool, str]:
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
            return False, f"Weak policy: {msg}"
        return True, msg
    return False, f"Invalid value: '{value}'"


def _validate_permissions_policy(value: str) -> Tuple[bool, str]:
    """Validate Permissions-Policy header value."""
    val = value.strip()
    if not val:
        return False, "Empty value"

    directives = [d.strip() for d in val.split(",") if d.strip()]
    count = len(directives)

    # Check for overly permissive wildcard
    for d in directives:
        parts = d.split("=")
        if len(parts) == 2 and parts[1].strip() == "*":
            return False, f"'{parts[0].strip()}' allows all origins (*)"

    if count == 0:
        return False, "No directives found"
    if count < 3:
        return True, f"Policy present with {count} directive(s) — consider covering more features"
    return True, f"Policy present with {count} directives"


# ──────────────────────── Core Functions ─────────────────────────────────

def normalize_url(url: str) -> str:
    """Normalize URL, defaulting to https if no scheme is provided."""
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def fetch_headers(url: str, timeout: int, follow_redirects: bool,
                  user_agent: str, method: str, verify_ssl: bool) -> Dict:
    """Fetch HTTP headers from a URL and return structured result."""
    headers = {"User-Agent": user_agent}
    result = {
        "url": url,
        "scheme": urllib.parse.urlparse(url).scheme.upper(),
        "status_code": None,
        "response_headers": {},
        "final_url": None,
        "redirect_chain": [],
        "error": None,
        "ssl_info": None,
        "response_time_ms": None,
    }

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
        )
        elapsed_ms = (time.monotonic() - start) * 1000

        result["status_code"] = response.status_code
        result["response_headers"] = dict(response.headers)
        result["final_url"] = response.url
        result["response_time_ms"] = round(elapsed_ms, 1)

        if follow_redirects and response.history:
            result["redirect_chain"] = [
                {"url": r.url, "status": r.status_code} for r in response.history
            ]

        # Extract SSL certificate info
        if verify_ssl and urllib.parse.urlparse(url).scheme == "https":
            try:
                raw_sock = response.raw.connection.sock
                if raw_sock and hasattr(raw_sock, "getpeercert"):
                    cert = raw_sock.getpeercert()
                    if cert:
                        subject_cn = next(
                            (val for typ, val in cert.get("subject", ())
                             if typ == "commonName"), None
                        )
                        issuer_cn = next(
                            (val for typ, val in cert.get("issuer", ())
                             if typ == "commonName"), None
                        )
                        alt_names = cert.get("subjectAltName", [])
                        result["ssl_info"] = {
                            "subject_cn": subject_cn,
                            "issuer_cn": issuer_cn,
                            "not_before": cert.get("notBefore"),
                            "not_after": cert.get("notAfter"),
                            "alt_names": [name for typ, name in alt_names if typ == "DNS"],
                        }
            except Exception:
                pass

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
                is_valid, msg = info["validate"](value)
                if is_valid:
                    finding["status"] = "PASS"
                    finding["message"] = msg
                    finding["severity"] = "NONE"
                else:
                    # Distinguish warnings from failures
                    if any(kw in msg for kw in ("consider", "directive", "present with")):
                        finding["status"] = "WARN"
                        finding["severity"] = "LOW"
                    else:
                        finding["status"] = "FAIL"
                        finding["severity"] = info["severity_if_missing"]
                    finding["message"] = msg
            except Exception as e:
                finding["status"] = "ERROR"
                finding["message"] = f"Validation error: {e}"
                finding["severity"] = "LOW"

        findings.append(finding)

    # ── Check for deprecated/problematic headers ──
    for header_name, info in DEPRECATED_HEADERS.items():
        value = resp.get(header_name.lower())
        if value is not None:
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
        cc_lower = cc.lower()
        if "no-store" in cc_lower or "no-cache" in cc_lower:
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
    total   = len(findings)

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
    if result["scheme"] == "HTTP":
        print(f"  {c.RED}{c.BOLD}⚠  WARNING: Target uses HTTP (not HTTPS){c.RESET}")
        print(f"  {c.RED}   HSTS and many security features require HTTPS.{c.RESET}")
        print(f"  {c.RED}   All HTTP traffic should be redirected to HTTPS.{c.RESET}")
        print()


# ──────────────────────────── CLI Entry ──────────────────────────────────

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
  %(prog)s https://example.com -t 5       # 5-second timeout
  %(prog)s https://example.com --method GET
  %(prog)s http://example.com --no-verify-ssl
  %(prog)s https://example.com --no-redirects
""",
    )
    parser.add_argument(
        "url",
        help="Target URL. Scheme is optional (defaults to https). "
             "Examples: https://example.com, http://host:8080, example.com",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=int, default=10,
        help="Request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show full header values (truncated by default)",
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

    args = parser.parse_args()
    url = normalize_url(args.url)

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

    # Report
    print_report(result, findings, verbose=args.verbose)

    # Exit code
    if result["error"]:
        sys.exit(2)
    has_failures = any(f["status"] in ("FAIL", "MISSING") for f in findings)
    sys.exit(1 if has_failures else 0)


if __name__ == "__main__":
    main()