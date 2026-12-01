package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"http-check/internal/tlsenum"
)

type validator func(string) validationResult

type headerDefinition struct {
	Name              string
	Description       string
	OWASPRef          string
	SeverityIfMissing string
	Recommendation    string
	Validate          validator
}

type deprecatedHeaderDefinition struct {
	Name           string
	Description    string
	Recommendation string
}

type finding struct {
	Header         string `json:"header"`
	Status         string `json:"status"`
	Value          string `json:"value,omitempty"`
	Message        string `json:"message"`
	Description    string `json:"description,omitempty"`
	Severity       string `json:"severity"`
	OWASPRef       string `json:"owasp_ref,omitempty"`
	Recommendation string `json:"recommendation,omitempty"`
}

type redirect struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
}

type tlsInfo struct {
	SubjectCN string   `json:"subject_cn,omitempty"`
	IssuerCN  string   `json:"issuer_cn,omitempty"`
	NotBefore string   `json:"not_before,omitempty"`
	NotAfter  string   `json:"not_after,omitempty"`
	AltNames  []string `json:"alt_names,omitempty"`
}

type reportSummary struct {
	Score   int `json:"score"`
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Warned  int `json:"warned"`
	Errored int `json:"errored"`
	Total   int `json:"total"`
}

type jsonReport struct {
	URL              string          `json:"url"`
	OriginalScheme   string          `json:"original_scheme,omitempty"`
	Scheme           string          `json:"scheme,omitempty"`
	FinalURL         string          `json:"final_url,omitempty"`
	StatusCode       int             `json:"status_code,omitempty"`
	ResponseTimeMsec float64         `json:"response_time_ms,omitempty"`
	RedirectChain    []redirect      `json:"redirect_chain,omitempty"`
	TLSInfo          *tlsInfo        `json:"tls_info,omitempty"`
	ResponseHeaders  http.Header     `json:"response_headers,omitempty"`
	Error            string          `json:"error,omitempty"`
	Timestamp        string          `json:"timestamp"`
	Summary          *reportSummary  `json:"summary,omitempty"`
	Findings         []finding       `json:"findings,omitempty"`
	TLS              *tlsenum.Report `json:"tls,omitempty"`
}

type fetchResult struct {
	URL              string
	OriginalScheme   string
	Scheme           string
	StatusCode       int
	ResponseHeaders  http.Header
	FinalURL         string
	RedirectChain    []redirect
	Error            string
	TLSInfo          *tlsInfo
	ResponseTimeMsec float64
}

type fetchOptions struct {
	URL             string
	Timeout         time.Duration
	FollowRedirects bool
	UserAgent       string
	Method          string
	VerifyTLS       bool
}

type cliOptions struct {
	Fetch               fetchOptions
	Verbose             bool
	JSON                bool
	TLSEnumerate        bool
	TLSIncludeAllGroups bool
	TLSLocal            bool
	TLSVersions         string
	TLSTimeout          time.Duration
	TLSServerName       string
	TLSVerifyCert       bool
	TLSIncludeInsecure  bool
	TLSProbeCiphers     bool
	TLSProbeGroups      bool
}

var securityHeaders = []headerDefinition{
	{
		Name:              "Strict-Transport-Security",
		Description:       "Forces browsers to only use HTTPS for future requests",
		OWASPRef:          "https://owasp.org/www-project-secure-headers/#strict-transport-security",
		SeverityIfMissing: "HIGH",
		Validate:          validateHSTS,
		Recommendation: "Set: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\n" +
			"  - max-age must be ≥ 31536000 (1 year)\n" +
			"  - includeSubDomains protects all subdomains\n" +
			"  - preload allows submission to the HSTS preload list",
	},
	{
		Name:              "Content-Security-Policy",
		Description:       "Prevents XSS, clickjacking, and data injection attacks",
		OWASPRef:          "https://owasp.org/www-project-content-security-policy/",
		SeverityIfMissing: "HIGH",
		Validate:          validateCSP,
		Recommendation: "Set a restrictive CSP, e.g.:\n" +
			"  Content-Security-Policy: default-src 'self'; script-src 'self'; " +
			"style-src 'self' 'unsafe-inline'; img-src 'self'; font-src 'self';\n" +
			"  frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
	},
	{
		Name:              "X-Content-Type-Options",
		Description:       "Prevents MIME-type sniffing by forcing declared content types",
		OWASPRef:          "https://owasp.org/www-project-secure-headers/#x-content-type-options",
		SeverityIfMissing: "MEDIUM",
		Validate:          validateXContentTypeOptions,
		Recommendation:    "Set: X-Content-Type-Options: nosniff",
	},
	{
		Name:              "X-Frame-Options",
		Description:       "Protects against Clickjacking by controlling frame embedding",
		OWASPRef:          "https://owasp.org/www-project-secure-headers/#x-frame-options",
		SeverityIfMissing: "MEDIUM",
		Validate:          validateXFrameOptions,
		Recommendation: "Set: X-Frame-Options: DENY\n" +
			"  or X-Frame-Options: SAMEORIGIN\n" +
			"  Note: Fully superseded by CSP frame-ancestors directive",
	},
	{
		Name:              "Referrer-Policy",
		Description:       "Controls how much referrer information is shared with other sites",
		OWASPRef:          "https://owasp.org/www-project-secure-headers/#referrer-policy",
		SeverityIfMissing: "LOW",
		Validate:          validateReferrerPolicy,
		Recommendation: "Recommended values (strongest to weakest):\n" +
			"  Referrer-Policy: no-referrer\n" +
			"  Referrer-Policy: strict-origin-when-cross-origin\n" +
			"  Referrer-Policy: same-origin",
	},
	{
		Name:              "Permissions-Policy",
		Description:       "Controls which browser features and APIs the page can use",
		OWASPRef:          "https://owasp.org/www-project-secure-headers/#permissions-policy",
		SeverityIfMissing: "LOW",
		Validate:          validatePermissionsPolicy,
		Recommendation: "Set a restrictive policy, e.g.:\n" +
			"  Permissions-Policy: camera=(), microphone=(), geolocation=(), " +
			"payment=(), usb=(), magnetometer=(), gyroscope=()",
	},
	{
		Name:              "Cross-Origin-Opener-Policy",
		Description:       "Isolates the browsing context to prevent cross-origin attacks",
		OWASPRef:          "https://owasp.org/www-project-secure-headers/#cross-origin-opener-policy",
		SeverityIfMissing: "MEDIUM",
		Validate:          validateCOOP,
		Recommendation:    "Set: Cross-Origin-Opener-Policy: same-origin",
	},
	{
		Name:              "Cross-Origin-Resource-Policy",
		Description:       "Controls whether cross-origin requests can read the response",
		OWASPRef:          "https://owasp.org/www-project-secure-headers/#cross-origin-resource-policy",
		SeverityIfMissing: "MEDIUM",
		Validate:          validateCORP,
		Recommendation:    "Set: Cross-Origin-Resource-Policy: same-origin",
	},
	{
		Name:              "Cross-Origin-Embedder-Policy",
		Description:       "Controls which resources can be embedded cross-origin (required for COEP/COOP isolation)",
		OWASPRef:          "https://owasp.org/www-project-secure-headers/#cross-origin-embedder-policy",
		SeverityIfMissing: "LOW",
		Validate:          validateCOEP,
		Recommendation:    "Set: Cross-Origin-Embedder-Policy: require-corp",
	},
}

var deprecatedHeaders = []deprecatedHeaderDefinition{
	{
		Name: "X-XSS-Protection",
		Description: "Deprecated — modern browsers (Chrome 78+, Edge 79+, Firefox 53+) have removed " +
			"XSS Auditor. Enabling the legacy filter can introduce vulnerabilities and was used " +
			"in some cases to bypass CSP via XSS Auditor trickery.",
		Recommendation: "Remove this header or explicitly disable the legacy filter with " +
			"'X-XSS-Protection: 0'. Rely on Content-Security-Policy for XSS protection.",
	},
	{
		Name:           "X-Powered-By",
		Description:    "Discloses backend technology (e.g., Express, PHP, ASP.NET) to potential attackers.",
		Recommendation: "Remove this header. In Express: app.disable('x-powered-by').",
	},
	{
		Name:           "Server",
		Description:    "May disclose server software and version (e.g., 'Apache/2.4.52', 'nginx/1.24.0').",
		Recommendation: "Remove or obfuscate version details (ServerTokens Prod in Apache, server_tokens off in nginx).",
	},
}

var errTooManyRedirects = errors.New("too many redirects")

func normalizeURL(rawURL string) string {
	rawURL = strings.TrimSpace(rawURL)
	lower := strings.ToLower(rawURL)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return "https://" + rawURL
	}
	return rawURL
}

func fetchHeaders(options fetchOptions) fetchResult {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
	}
	transport.TLSClientConfig.InsecureSkipVerify = !options.VerifyTLS
	return fetchHeadersWithClient(options, &http.Client{Transport: transport})
}

func fetchHeadersWithClient(options fetchOptions, baseClient *http.Client) fetchResult {
	parsedOriginal, _ := url.Parse(options.URL)
	originalScheme := ""
	if parsedOriginal != nil {
		originalScheme = strings.ToUpper(parsedOriginal.Scheme)
	}
	result := fetchResult{
		URL:             options.URL,
		OriginalScheme:  originalScheme,
		Scheme:          originalScheme,
		ResponseHeaders: make(http.Header),
		RedirectChain:   make([]redirect, 0),
	}

	if options.Timeout <= 0 {
		result.Error = "Timeout must be greater than zero"
		return result
	}

	request, err := http.NewRequest(options.Method, options.URL, nil)
	if err != nil {
		result.Error = "Request Error: " + err.Error()
		return result
	}
	request.Header.Set("User-Agent", options.UserAgent)

	client := *baseClient
	client.Timeout = options.Timeout
	client.CheckRedirect = func(nextRequest *http.Request, previous []*http.Request) error {
		if !options.FollowRedirects {
			return http.ErrUseLastResponse
		}
		if len(previous) >= 10 {
			return errTooManyRedirects
		}
		if nextRequest.Response != nil && nextRequest.Response.Request != nil {
			result.RedirectChain = append(result.RedirectChain, redirect{
				URL:    nextRequest.Response.Request.URL.String(),
				Status: nextRequest.Response.StatusCode,
			})
		}
		return nil
	}

	started := time.Now()
	response, err := client.Do(request)
	result.ResponseTimeMsec = float64(time.Since(started).Microseconds()) / 1000
	if err != nil {
		result.Error = classifyRequestError(err, options.Timeout)
		return result
	}
	defer response.Body.Close()

	result.StatusCode = response.StatusCode
	result.ResponseHeaders = response.Header.Clone()
	result.FinalURL = response.Request.URL.String()
	if parsedFinal, parseErr := url.Parse(result.FinalURL); parseErr == nil {
		result.Scheme = strings.ToUpper(parsedFinal.Scheme)
	}

	if options.VerifyTLS && result.Scheme == "HTTPS" && response.TLS != nil && len(response.TLS.PeerCertificates) > 0 {
		certificate := response.TLS.PeerCertificates[0]
		result.TLSInfo = &tlsInfo{
			SubjectCN: certificate.Subject.CommonName,
			IssuerCN:  certificate.Issuer.CommonName,
			NotBefore: certificate.NotBefore.Format("Jan 02 15:04:05 2006 MST"),
			NotAfter:  certificate.NotAfter.Format("Jan 02 15:04:05 2006 MST"),
			AltNames:  append([]string(nil), certificate.DNSNames...),
		}
	}

	return result
}

func classifyRequestError(err error, timeout time.Duration) string {
	if errors.Is(err, errTooManyRedirects) {
		return "Too many redirects (possible redirect loop)"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("Timeout after %s", timeout)
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return fmt.Sprintf("Timeout after %s", timeout)
	}

	var unknownAuthority x509.UnknownAuthorityError
	var hostnameError x509.HostnameError
	var invalidCertificate x509.CertificateInvalidError
	var tlsRecordError tls.RecordHeaderError
	if errors.As(err, &unknownAuthority) || errors.As(err, &hostnameError) ||
		errors.As(err, &invalidCertificate) || errors.As(err, &tlsRecordError) {
		return "SSL Error: " + err.Error()
	}

	var dnsError *net.DNSError
	var operationError *net.OpError
	if errors.As(err, &dnsError) || errors.As(err, &operationError) {
		return "Connection Error: " + err.Error()
	}
	return "Request Error: " + err.Error()
}

func analyzeHeaders(result fetchResult) []finding {
	findings := make([]finding, 0, len(securityHeaders)+len(deprecatedHeaders)+2)
	for _, definition := range securityHeaders {
		values := result.ResponseHeaders.Values(definition.Name)
		value := strings.Join(values, ", ")
		current := finding{
			Header:         definition.Name,
			Status:         "MISSING",
			Message:        "Header not present",
			Description:    definition.Description,
			Severity:       definition.SeverityIfMissing,
			OWASPRef:       definition.OWASPRef,
			Recommendation: definition.Recommendation,
		}

		if len(values) > 0 {
			current.Value = value
			validation := validationResult{}
			if definition.Name == "Strict-Transport-Security" && strings.EqualFold(result.Scheme, "HTTP") {
				validation = validationResult{
					Status:  "FAIL",
					Message: "Ignored by browsers because it was delivered over insecure HTTP",
				}
			} else {
				validation = definition.Validate(value)
			}

			current.Status = validation.Status
			current.Message = validation.Message
			switch validation.Status {
			case "PASS":
				current.Severity = "NONE"
			case "WARN":
				current.Severity = "LOW"
			case "FAIL":
				current.Severity = definition.SeverityIfMissing
			default:
				current.Status = "ERROR"
				current.Message = "Validation error: unknown validation status " + validation.Status
				current.Severity = "LOW"
			}
		}
		findings = append(findings, current)
	}

	for _, definition := range deprecatedHeaders {
		values := result.ResponseHeaders.Values(definition.Name)
		if len(values) == 0 {
			continue
		}
		value := strings.Join(values, ", ")
		if definition.Name == "X-XSS-Protection" && strings.TrimSpace(value) == "0" {
			findings = append(findings, finding{
				Header:         definition.Name,
				Status:         "INFO",
				Value:          value,
				Message:        "Legacy browser XSS filter explicitly disabled",
				Severity:       "NONE",
				Recommendation: definition.Recommendation,
			})
			continue
		}
		findings = append(findings, finding{
			Header:         definition.Name,
			Status:         "DEPRECATED",
			Value:          value,
			Message:        definition.Description,
			Severity:       "LOW",
			Recommendation: definition.Recommendation,
		})
	}

	cacheValues := result.ResponseHeaders.Values("Cache-Control")
	if len(cacheValues) == 0 {
		findings = append(findings, finding{
			Header:         "Cache-Control",
			Status:         "MISSING",
			Message:        "No caching directives — browsers may cache sensitive content",
			Severity:       "LOW",
			Description:    "Controls how responses are cached by browsers and intermediaries",
			Recommendation: "Set 'Cache-Control: no-store, no-cache, must-revalidate' for dynamic/sensitive content",
		})
	} else {
		cacheControl := strings.Join(cacheValues, ", ")
		if cacheControlRestrictsCaching(cacheControl) {
			findings = append(findings, finding{
				Header:   "Cache-Control",
				Status:   "PASS",
				Value:    cacheControl,
				Message:  "Caching properly restricted",
				Severity: "NONE",
			})
		} else {
			findings = append(findings, finding{
				Header:         "Cache-Control",
				Status:         "WARN",
				Value:          cacheControl,
				Message:        "Present but may allow caching of sensitive content",
				Severity:       "LOW",
				Recommendation: "Add 'no-store, no-cache' for sensitive pages",
			})
		}
	}

	pragmaValues := result.ResponseHeaders.Values("Pragma")
	if len(pragmaValues) > 0 {
		pragma := strings.Join(pragmaValues, ", ")
		if strings.EqualFold(strings.TrimSpace(pragma), "no-cache") {
			findings = append(findings, finding{
				Header:   "Pragma",
				Status:   "INFO",
				Value:    pragma,
				Message:  "Legacy header (HTTP/1.0), superseded by Cache-Control",
				Severity: "NONE",
			})
		}
	}

	return findings
}

func cacheControlRestrictsCaching(value string) bool {
	for _, directive := range splitCommaSeparated(value) {
		directive = strings.TrimSpace(directive)
		if strings.Contains(directive, "=") {
			continue
		}
		if strings.EqualFold(directive, "no-store") || strings.EqualFold(directive, "no-cache") {
			return true
		}
	}
	return false
}

func splitCommaSeparated(value string) []string {
	parts := make([]string, 0)
	start := 0
	inQuotes := false
	escaped := false
	for index, character := range value {
		if escaped {
			escaped = false
			continue
		}
		if character == '\\' && inQuotes {
			escaped = true
			continue
		}
		if character == '"' {
			inQuotes = !inQuotes
			continue
		}
		if character == ',' && !inQuotes {
			parts = append(parts, value[start:index])
			start = index + 1
		}
	}
	return append(parts, value[start:])
}

func exitCodeFor(result fetchResult, findings []finding) int {
	if result.Error != "" {
		return 2
	}
	for _, current := range findings {
		if current.Status == "FAIL" || current.Status == "MISSING" || current.Status == "ERROR" {
			return 1
		}
	}
	return 0
}

func parseCLI(args []string) (cliOptions, bool, error) {
	options := cliOptions{
		Fetch: fetchOptions{
			Timeout:         10 * time.Second,
			FollowRedirects: true,
			UserAgent:       "OWASP-Security-Header-Checker/1.0",
			Method:          http.MethodHead,
			VerifyTLS:       true,
		},
		TLSVersions:        "all",
		TLSTimeout:         tlsenum.DefaultTimeout,
		TLSIncludeInsecure: true,
		TLSProbeCiphers:    true,
		TLSProbeGroups:     true,
	}
	target := ""

	for index := 0; index < len(args); index++ {
		argument := args[index]
		nextValue := func(name string) (string, error) {
			if index+1 >= len(args) {
				return "", fmt.Errorf("argument %s: expected one value", name)
			}
			index++
			return args[index], nil
		}

		switch {
		case argument == "-h" || argument == "--help":
			return options, true, nil
		case argument == "-v" || argument == "--verbose":
			options.Verbose = true
		case argument == "--no-redirects":
			options.Fetch.FollowRedirects = false
		case argument == "--no-verify-ssl":
			options.Fetch.VerifyTLS = false
		case argument == "--tls-enum":
			options.TLSEnumerate = true
		case argument == "--tls-enum-all" || argument == "--tlsenum-all":
			options.TLSEnumerate = true
			options.TLSIncludeAllGroups = true
		case argument == "--tls-local":
			options.TLSLocal = true
		case argument == "--json":
			options.JSON = true
		case argument == "--tls-verify-cert":
			options.TLSVerifyCert = true
		case argument == "--tls-no-insecure":
			options.TLSIncludeInsecure = false
		case argument == "--no-tls13-ciphers":
			options.TLSProbeCiphers = false
		case argument == "--no-tls-groups":
			options.TLSProbeGroups = false
		case argument == "-t" || argument == "--timeout":
			value, err := nextValue(argument)
			if err != nil {
				return options, false, err
			}
			seconds, err := parsePositiveInt(value)
			if err != nil {
				return options, false, fmt.Errorf("argument %s: %w", argument, err)
			}
			options.Fetch.Timeout = time.Duration(seconds) * time.Second
		case strings.HasPrefix(argument, "--timeout=") || strings.HasPrefix(argument, "-t="):
			seconds, err := parsePositiveInt(strings.SplitN(argument, "=", 2)[1])
			if err != nil {
				return options, false, fmt.Errorf("argument timeout: %w", err)
			}
			options.Fetch.Timeout = time.Duration(seconds) * time.Second
		case argument == "--tls-timeout":
			value, err := nextValue(argument)
			if err != nil {
				return options, false, err
			}
			seconds, err := parsePositiveInt(value)
			if err != nil {
				return options, false, fmt.Errorf("argument %s: %w", argument, err)
			}
			options.TLSTimeout = time.Duration(seconds) * time.Second
		case strings.HasPrefix(argument, "--tls-timeout="):
			seconds, err := parsePositiveInt(strings.SplitN(argument, "=", 2)[1])
			if err != nil {
				return options, false, fmt.Errorf("argument tls-timeout: %w", err)
			}
			options.TLSTimeout = time.Duration(seconds) * time.Second
		case argument == "--tls-versions":
			value, err := nextValue(argument)
			if err != nil {
				return options, false, err
			}
			options.TLSVersions = value
		case strings.HasPrefix(argument, "--tls-versions="):
			options.TLSVersions = strings.SplitN(argument, "=", 2)[1]
		case argument == "--tls-servername":
			value, err := nextValue(argument)
			if err != nil {
				return options, false, err
			}
			options.TLSServerName = value
		case strings.HasPrefix(argument, "--tls-servername="):
			options.TLSServerName = strings.SplitN(argument, "=", 2)[1]
		case argument == "-m" || argument == "--method":
			value, err := nextValue(argument)
			if err != nil {
				return options, false, err
			}
			if !validMethod(value) {
				return options, false, fmt.Errorf("argument %s: invalid choice: %s", argument, value)
			}
			options.Fetch.Method = value
		case strings.HasPrefix(argument, "--method=") || strings.HasPrefix(argument, "-m="):
			value := strings.SplitN(argument, "=", 2)[1]
			if !validMethod(value) {
				return options, false, fmt.Errorf("argument method: invalid choice: %s", value)
			}
			options.Fetch.Method = value
		case argument == "-u" || argument == "--user-agent":
			value, err := nextValue(argument)
			if err != nil {
				return options, false, err
			}
			options.Fetch.UserAgent = value
		case strings.HasPrefix(argument, "--user-agent=") || strings.HasPrefix(argument, "-u="):
			options.Fetch.UserAgent = strings.SplitN(argument, "=", 2)[1]
		case strings.HasPrefix(argument, "-"):
			return options, false, fmt.Errorf("unrecognized argument: %s", argument)
		default:
			if target != "" {
				return options, false, fmt.Errorf("unexpected positional argument: %s", argument)
			}
			target = argument
		}
	}

	if target == "" && !options.TLSLocal {
		return options, false, errors.New("the following argument is required: url")
	}
	if target != "" {
		options.Fetch.URL = normalizeURL(target)
	}
	if _, err := tlsenum.ParseVersions(options.TLSVersions); err != nil {
		return options, false, fmt.Errorf("argument --tls-versions: %w", err)
	}
	return options, false, nil
}

func parsePositiveInt(value string) (int, error) {
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid integer value: %s", value)
	}
	if parsed <= 0 {
		return 0, errors.New("must be greater than zero")
	}
	return parsed, nil
}

func validMethod(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func printUsage(writer io.Writer, program string) {
	fmt.Fprintf(writer, `Usage: %s [options] url

Check web service HTTP security headers against OWASP recommendations.
Supports both HTTP and HTTPS.

Options:
  -h, --help                 Show this help message and exit
  -t, --timeout SECONDS      Request timeout in seconds (default: 10)
  -v, --verbose              Show full header values (truncated by default)
      --json                 Print the entire output as JSON
      --no-redirects         Do not follow HTTP redirects
      --no-verify-ssl        Disable TLS certificate verification (insecure)
  -m, --method METHOD        HTTP method: GET, HEAD, or OPTIONS (default: HEAD)
  -u, --user-agent VALUE     Custom User-Agent string

TLS enumeration (opt-in):
      --tls-enum             Enumerate TLS versions, ciphers, and supported groups
      --tls-enum-all         Enumerate TLS and include all tested key-exchange groups
      --tls-local            Print local TLS capabilities and exit
      --tls-versions LIST    Versions: tls1.0,tls1.1,tls1.2,tls1.3 or all
      --tls-timeout SECONDS  Timeout per TLS probe (default: 5)
      --tls-servername NAME  SNI and certificate name override
      --tls-verify-cert      Verify certificates during TLS probes
      --tls-no-insecure      Exclude insecure legacy cipher suites
      --no-tls13-ciphers     Skip raw TLS 1.3 cipher probes
      --no-tls-groups        Skip TLS 1.3 key-exchange group probes

Examples:
  %[1]s https://example.com
  %[1]s http://testsite.local:8080
  %[1]s example.com
  %[1]s https://example.com -v
  %[1]s https://example.com --json
  %[1]s https://example.com -t 5
  %[1]s https://example.com --method GET
  %[1]s http://example.com --no-verify-ssl
  %[1]s https://example.com --no-redirects
  %[1]s https://example.com --tls-enum --tls-versions tls1.2,tls1.3
  %[1]s --tls-local --json
`, program)
}

func run(args []string, stdout, stderr io.Writer, program string) int {
	options, help, err := parseCLI(args)
	if help {
		printUsage(stdout, program)
		return 0
	}
	if err != nil {
		printUsage(stderr, program)
		fmt.Fprintf(stderr, "\nError: %v\n", err)
		return 2
	}
	if options.TLSLocal {
		if err := printTLSValue(stdout, tlsenum.Local(options.TLSIncludeInsecure), options.JSON); err != nil {
			fmt.Fprintf(stderr, "TLS enumeration error: %v\n", err)
			return 2
		}
		return 0
	}

	parsed, parseErr := url.Parse(options.Fetch.URL)
	if parseErr != nil || parsed.Hostname() == "" {
		fmt.Fprintf(stderr, "Error: Invalid URL '%s'\n", options.Fetch.URL)
		return 1
	}

	result := fetchHeaders(options.Fetch)
	findings := analyzeHeaders(result)
	exitCode := exitCodeFor(result, findings)

	var tlsReport *tlsenum.Report
	if options.TLSEnumerate {
		target := options.Fetch.URL
		if result.FinalURL != "" {
			target = result.FinalURL
		}
		var scanErr error
		tlsReport, scanErr = enumerateTLS(target, options)
		if scanErr != nil {
			fmt.Fprintf(stderr, "TLS enumeration error: %v\n", scanErr)
			return 2
		}
	}

	if options.JSON {
		if err := writeJSON(stdout, buildJSONReport(result, findings, tlsReport)); err != nil {
			fmt.Fprintf(stderr, "JSON output error: %v\n", err)
			return 2
		}
		return exitCode
	}

	printReport(stdout, result, findings, options.Verbose)
	if tlsReport != nil {
		fmt.Fprintln(stdout)
		if err := printTLSValue(stdout, tlsReport, false); err != nil {
			fmt.Fprintf(stderr, "TLS enumeration error: %v\n", err)
			return 2
		}
	}
	return exitCode
}

func enumerateTLS(target string, options cliOptions) (*tlsenum.Report, error) {
	parsed, _ := url.Parse(target)
	defaultPort := 443
	if parsed != nil && strings.EqualFold(parsed.Scheme, "http") {
		defaultPort = 80
	}
	address, inferredServerName, err := tlsenum.NormalizeTarget(target, defaultPort)
	if err != nil {
		return nil, err
	}
	serverName := options.TLSServerName
	if serverName == "" {
		serverName = inferredServerName
	}
	versions, err := tlsenum.ParseVersions(options.TLSVersions)
	if err != nil {
		return nil, err
	}
	scanOptions := tlsenum.DefaultOptions(address, serverName)
	scanOptions.Timeout = options.TLSTimeout
	scanOptions.VerifyCertificate = options.TLSVerifyCert
	scanOptions.Versions = versions
	scanOptions.IncludeInsecure = options.TLSIncludeInsecure
	scanOptions.ProbeTLS13Ciphers = options.TLSProbeCiphers
	scanOptions.ProbeGroups = options.TLSProbeGroups
	scanOptions.IncludeAllGroups = options.TLSIncludeAllGroups
	return tlsenum.Scan(context.Background(), scanOptions)
}

func printTLSValue(writer io.Writer, value any, jsonOutput bool) error {
	if !jsonOutput {
		switch typed := value.(type) {
		case tlsenum.LocalCapabilities:
			_, err := io.WriteString(writer, tlsenum.FormatLocal(typed))
			return err
		case *tlsenum.Report:
			_, err := io.WriteString(writer, tlsenum.FormatReport(typed))
			return err
		}
	}
	return writeJSON(writer, value)
}

func writeJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func main() {
	program := filepath.Base(os.Args[0])
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, program))
}
