# http-check

`http-check` inspects a web service's HTTP response headers against current
OWASP security-header recommendations and can optionally enumerate its TLS
protocol versions, cipher suites, and key-exchange groups.

The repository contains matching Go and Python command-line implementations,
plus ready-to-run Go binaries for Windows, macOS, and Linux.

## Features

- Checks security headers and explains missing or unsafe values.
- Reports a score, detailed findings, remediation guidance, and OWASP links.
- Follows redirects by default and reports the complete redirect chain.
- Supports `HEAD`, `GET`, and `OPTIONS` requests.
- Displays HTTPS certificate subject, issuer, validity, and subject alternative
  names when certificate verification is enabled.
- Enumerates TLS 1.0 through TLS 1.3 support on demand.
- Probes legacy and TLS 1.3 cipher suites individually.
- Probes TLS 1.3 key-exchange groups, including standardized hybrid post-quantum
  groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), pure
  ML-KEM groups (`MLKEM512`, `MLKEM768`, `MLKEM1024`), and legacy draft Kyber
  hybrids (`X25519Kyber768Draft00`, `SecP256r1Kyber768Draft00`,
  `X25519Kyber512Draft00`) in the Go implementation via `crypto/tls` and
  `cloudflare/circl`.
- Reports post-quantum TLS 1.3 signature scheme capabilities (`ML-DSA` and
  `SLH-DSA` in Go).
- Produces human-readable or full JSON output (`--json`).
- Uses the same command-line options in the Go and Python versions.

## Checked headers

The scanner evaluates these security controls:

| Header | Severity when missing |
| --- | --- |
| `Strict-Transport-Security` | High |
| `Content-Security-Policy` | High |
| `X-Content-Type-Options` | Medium |
| `X-Frame-Options` | Medium |
| `Referrer-Policy` | Low |
| `Permissions-Policy` | Low |
| `Cross-Origin-Opener-Policy` | Medium |
| `Cross-Origin-Resource-Policy` | Medium |
| `Cross-Origin-Embedder-Policy` | Low |
| `Cache-Control` | Low |

It also reports deprecated or information-disclosing headers such as
`X-XSS-Protection`, `X-Powered-By`, and `Server`. A legacy
`Pragma: no-cache` header is shown as informational because `Cache-Control`
supersedes it.

## Quick start

URLs without a scheme default to HTTPS.

### Prebuilt Go binaries

macOS on Apple silicon, including M1 through M4:

```console
./binaries/http-check-macos-arm64 https://example.com
```

Linux x86-64:

```console
./binaries/http-check-linux-amd64 https://example.com
```

Windows x86-64 in PowerShell:

```powershell
.\binaries\http-check-windows-amd64.exe https://example.com
```

If a Unix executable loses its executable bit after being copied, restore it
with `chmod +x binaries/http-check-*`.

### Python

Python 3.9 or newer and the `requests` package are recommended.

```console
python3 -m pip install requests
python3 python/http-check.py https://example.com
```

### Go source

The Go module requires Go 1.27 or newer and uses
`github.com/cloudflare/circl` for extended post-quantum TLS probes.

```console
cd go
go run . https://example.com
```

## Common examples

Run a standard HTTPS header scan:

```console
./binaries/http-check-macos-arm64 example.com
```

Scan an HTTP service on a custom port:

```console
./binaries/http-check-macos-arm64 http://localhost:8080
```

Use `GET`, preserve the initial redirect response, and show longer values:

```console
./binaries/http-check-macos-arm64 https://example.com \
  --method GET --no-redirects --verbose
```

Scan selected TLS versions after the HTTP header check (prints supported
key-exchange groups by default; use `--tls-enum-all` to include all tested
groups in both text and JSON output):

```console
./binaries/http-check-macos-arm64 https://example.com \
  --tls-enum --tls-versions tls1.2,tls1.3
./binaries/http-check-macos-arm64 https://example.com \
  --tls-enum-all --tls-versions tls1.3
```

Emit the full HTTP and TLS report as a single valid JSON document:

```console
./binaries/http-check-macos-arm64 https://example.com --json
./binaries/http-check-macos-arm64 https://example.com \
  --tls-enum --json
```

Show only the local runtime's TLS capabilities; no URL is required:

```console
./binaries/http-check-macos-arm64 --tls-local
./binaries/http-check-macos-arm64 --tls-local --json
```

The same arguments work with `python3 python/http-check.py` and `go run .`.

## Command-line reference

Usage:

```text
http-check [options] url
```

### HTTP options

| Option | Description |
| --- | --- |
| `-h`, `--help` | Show command help and exit. |
| `-t`, `--timeout SECONDS` | Set the HTTP request timeout. Default: `10`. |
| `-v`, `--verbose` | Show longer header values in the report. |
| `--json` | Print the entire output as a single valid JSON document (works for HTTP checks, `--tls-enum`, and `--tls-local`). |
| `--no-redirects` | Inspect the initial response instead of following redirects. |
| `--no-verify-ssl` | Disable HTTPS certificate verification. This is insecure and intended only for testing. |
| `-m`, `--method METHOD` | Use `GET`, `HEAD`, or `OPTIONS`. Default: `HEAD`. |
| `-u`, `--user-agent VALUE` | Override the request's User-Agent header. |

### TLS options

TLS scanning is opt-in. Use `--tls-enum` (supported key-exchange groups only),
`--tls-enum-all` (all tested key-exchange groups), or `--tls-local` (local
capability report).

| Option | Description |
| --- | --- |
| `--tls-enum` | Enumerate supported TLS versions, ciphers, and supported key-exchange groups (text and JSON). |
| `--tls-enum-all` | Enumerate TLS and include all tested key-exchange groups, including unsupported ones (text and JSON). Also accepted as `--tlsenum-all`. |
| `--tls-local` | Print local TLS capabilities and exit without requiring a URL. |
| `--tls-versions LIST` | Probe a comma-separated list of `tls1.0`, `tls1.1`, `tls1.2`, and `tls1.3`, or `all`. Default: `all`. |
| `--tls-timeout SECONDS` | Set the timeout for each TLS probe. Default: `5`. |
| `--tls-servername NAME` | Override the SNI and certificate hostname used by TLS probes. |
| `--tls-verify-cert` | Verify server certificates during TLS enumeration. Enumeration does not verify them by default. |
| `--tls-no-insecure` | Exclude insecure legacy cipher suites from the probe catalog. |
| `--no-tls13-ciphers` | Skip raw TLS 1.3 cipher-suite probes. |
| `--no-tls-groups` | Skip TLS 1.3 key-exchange group probes. |

The regular HTTPS request verifies certificates by default. Its
`--no-verify-ssl` setting is separate from TLS enumeration's
`--tls-verify-cert` setting.

When redirects are enabled, TLS enumeration targets the final response URL.
Use `--tls-servername` when connecting by IP address or when the desired SNI
name differs from the target host.

## Understanding results

Header findings use these statuses:

| Status | Meaning |
| --- | --- |
| `PASS` | The header is present and its value meets the implemented checks. |
| `FAIL` | The header is present but has an unsafe or invalid value. |
| `MISSING` | A recommended header is absent. |
| `WARN` | The value works but is weaker than recommended. |
| `DEPRECATED` | A legacy header should generally be removed or disabled. |
| `INFO` | Informational finding that does not reduce the score. |
| `ERROR` | The check could not be completed. |

The score is the percentage of scoreable findings with `PASS` status.
Informational findings are excluded. Warnings affect the score but do not by
themselves cause exit code `1`.

Exit codes are suitable for shell scripts and CI:

| Code | Meaning |
| --- | --- |
| `0` | The command succeeded and no failing or missing header finding was produced. |
| `1` | A completed header scan found a failing or missing control. The Go CLI also uses this code for an invalid target URL. |
| `2` | Command-line parsing, HTTP transport, or TLS enumeration failed. |

## TLS enumeration details

TLS 1.0 through TLS 1.2 cipher checks use complete handshakes with one offered
cipher at a time. TLS 1.3 ciphers cannot be selected individually through the
standard Go or Python TLS configuration APIs, so the scanner sends a raw
ClientHello offering one cipher and stops after ServerHello or
HelloRetryRequest.

For TLS 1.3 key-exchange groups, groups natively supported by the local TLS
stack (such as `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`,
`MLKEM1024`, and classical ECDH curves in Go) are probed with complete
handshakes one group at a time. In the Go implementation, additional
post-quantum groups (`MLKEM512`, `MLKEM768`, `X25519Kyber768Draft00`,
`SecP256r1Kyber768Draft00`, and `X25519Kyber512Draft00`) are probed using raw
TLS 1.3 ClientHello key shares generated with `github.com/cloudflare/circl`.
The Go ClientHello also advertises post-quantum `ML-DSA` (`crypto/tls`) and
`SLH-DSA` (`cloudflare/circl`) signature schemes.

Local TLS-library policy can disable older versions or ciphers before a remote
probe is attempted. Python results depend on the OpenSSL-compatible library
linked to that Python runtime. Go capabilities depend on the Go toolchain used
to build the executable. The output records unavailable features and probe
errors rather than treating every local limitation as remote server behavior.

TLS enumeration creates multiple network connections. Run it only against
systems you own or are authorized to test.

## Build from source

Build the native Go binary:

```console
cd go
go build -trimpath -o http-check .
```

Cross-compile the shipped targets from the `go/` directory:

```console
mkdir -p ../binaries

GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -o ../binaries/http-check-windows-amd64.exe .

GOOS=darwin GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -o ../binaries/http-check-macos-arm64 .

GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -o ../binaries/http-check-linux-amd64 .
```

The Python version runs directly and does not require a build step.

## Tests

Run the Python suite from the repository root:

```console
python3 -m unittest discover -v
```

Run the Go tests and static checks:

```console
cd go
go test ./...
go vet ./...
```

Some Go tests create temporary HTTP and TLS listeners on the loopback
interface, so the test environment must allow local sockets.

## Repository layout

```text
.
├── README.md
├── binaries/                 Prebuilt Go executables
├── go/                       Go command and module
│   └── internal/tlsenum/     Go TLS enumeration package
└── python/                   Python command and TLS module
    └── tests/                Python unit tests
```
